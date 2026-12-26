"""Fetch explicit public Go releases in a disposable, checkout-free Docker container.

The binary stream consists of a receipt file and then each requested .mod and
.zip in argument order. Each frame is its ASCII byte count, LF, and that many
bytes. Limit stdout to 74 MiB including framing (8 MiB receipts and 64 MiB
artifacts). The receiver still verifies the receipts, identities and contents.
"""
import os
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

from scripts import go_contract, isolated_tests
from scripts.discovery import check_path, declaration_bytes


_SUPPORTED = sys.platform == "linux" and platform.machine() == "x86_64"
_OUTPUT_LIMIT = 74 * 1024 * 1024
_ENV = (
    "PATH=/usr/local/go/bin:/usr/bin:/bin", "HOME=/tmp", "GOMODCACHE=/tmp/modules",
    "GOTOOLCHAIN=local", "GOFLAGS=", "GOENV=off", "GOWORK=off", "CGO_ENABLED=0",
    "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOVCS=*:off",
    "GOAUTH=off", "GOMAXPROCS=2",
)
# No path in the JSON stream is used to locate files. The lowercase module
# subset has an unescaped cache spelling and contains no literal '@'.
_SCRIPT = (
    "mkdir -p /tmp/.config/go/telemetry\n"
    "printf 'off\\n' >/tmp/.config/go/telemetry/mode\n"
    f'test "$(go version)" = "go version go{isolated_tests.GO_VERSION} linux/amd64"\n'
) + r"""
go mod download -json "$@" >/tmp/receipts
send() {
    test -f "$1"
    test ! -L "$1"
    size=$(stat -c %s -- "$1")
    test "$size" -gt 0
    test "$size" -le "$2"
    total=$((total + size))
    test "$total" -le 67108864
    printf '%s\n' "$size"
    cat -- "$1"
}
total=0
send /tmp/receipts 8388608
total=0
for module in "$@"; do
    prefix="/tmp/modules/cache/download/${module%@*}/@v/${module##*@}"
    send "$prefix.mod" 1048576
    send "$prefix.zip" 16777216
done
"""


class _OutputLimit(Exception):
    pass


def _capture(args, private, timeout):
    """Keep process execution and pipe drain inside one monotonic deadline."""
    deadline = time.monotonic() + timeout
    read_fd, write_fd = os.pipe()
    result = []

    def consume():
        with os.fdopen(read_fd, "rb") as reader:
            result.append(reader.read(_OUTPUT_LIMIT + 1))

    thread = threading.Thread(target=consume, daemon=True)
    with os.fdopen(write_fd, "wb", buffering=0) as writer:
        thread.start()
        code = isolated_tests._invoke(args, private, timeout, stdout=writer)
    thread.join(max(0, deadline - time.monotonic()))
    if thread.is_alive() or time.monotonic() > deadline:
        raise subprocess.TimeoutExpired(args, timeout)
    if result and len(result[0]) > _OUTPUT_LIMIT:
        raise _OutputLimit
    if code != 0 or not result or not result[0]:
        raise ValueError("go_download_failed")
    return result[0]


def _run(docker, private, modules, timeout):
    local = [docker, "--host", "unix:///var/run/docker.sock"]
    name = "depreach-download-" + uuid.uuid4().hex
    cid = private / "container.id"
    args = [*local, "run", "--rm", "--name", name, "--cidfile", str(cid), "--pull=never", "--platform=linux/amd64",
            "--network", "bridge", "--no-healthcheck", "--log-driver=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534",
            "--pids-limit=128", "--cpus=1", "--memory=1g", "--memory-swap=1g",
            "--ulimit", "nofile=1024:1024", "--workdir=/tmp",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777",
            "--entrypoint", "/usr/bin/env", isolated_tests.GO_IMAGE,
            "-i", *_ENV, "/bin/sh", "-euc", _SCRIPT, "depreach", *modules]
    try:
        return _capture(args, private, timeout)
    except subprocess.TimeoutExpired:
        reason = "go_download_timeout"
    except _OutputLimit:
        reason = "go_download_limit"
    # Killing the host CLI does not guarantee that the daemon stopped the job.
    # Allow ten additional seconds for cleanup by the full daemon-issued ID.
    # The fresh private directory is never mounted or visible to the container.
    try:
        identity = declaration_bytes(cid, 65).removesuffix(b"\n")
        cleaned = (re.fullmatch(rb"[0-9a-f]{64}", identity) and cid.lstat().st_nlink == 1
                   and isolated_tests._invoke([*local, "rm", "--force", identity.decode("ascii")], private, 10) == 0)
    except (OSError, ValueError, subprocess.SubprocessError):
        cleaned = False
    raise ValueError(reason if cleaned else "go_download_cleanup_failed")


def fetch(root: Path, requests: tuple[tuple[str, str], ...], *, timeout: int) -> bytes:
    """Download 1..64 exact releases. Timeout is in seconds, from 1 to 3600."""
    if (type(timeout) is not int or not 1 <= timeout <= 3600 or not isinstance(root, Path)
            or type(requests) is not tuple or not 1 <= len(requests) <= 64
            or any(type(pair) is not tuple or len(pair) != 2 or not go_contract._valid(*pair)
                   for pair in requests) or len(set(requests)) != len(requests)):
        raise ValueError("go_download_invalid_request")
    if not _SUPPORTED:
        raise ValueError("go_download_unsupported_platform")
    modules = [f"{name}@{version}" for name, version in requests]
    try:
        root = root.absolute()
        check_path(root)
        root = root.resolve(strict=True)
        base = Path(tempfile.gettempdir()).resolve(strict=True)
        if not root.is_dir() or base.is_relative_to(root):
            raise ValueError
        docker = isolated_tests._docker(root)
    except (OSError, ValueError, RuntimeError, isolated_tests._Blocked):
        raise ValueError("go_download_unavailable") from None
    try:
        with tempfile.TemporaryDirectory(prefix="depreach-download-", dir=base) as folder:
            return _run(docker, Path(folder), modules, timeout)
    except (OSError, subprocess.SubprocessError, RuntimeError):
        raise ValueError("go_download_failed") from None
