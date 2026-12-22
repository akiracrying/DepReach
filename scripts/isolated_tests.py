"""Compare offline checks in independent Linux containers using a trusted local image.

The image supplies /bin/sh, cp and /usr/local/bin/depreach-check. The checker
must build and test using preloaded dependencies, returning zero on success.
Use a secret-free checkout on a dedicated local Docker worker. Filename
exclusions cannot detect credentials embedded in arbitrary project sources.
"""
import hashlib
import os
import re
import stat
import subprocess
import tempfile
import uuid
from pathlib import Path

from scripts.discovery import EXCLUDED, check_path, redirected


_NAME = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
_IMAGE = re.compile(rf"(?:{_NAME}(?::[0-9]{{1,5}})?/)?(?:{_NAME}/)*{_NAME}@sha256:[0-9a-f]{{64}}")
_LOCAL_ID = re.compile(r"sha256:[0-9a-f]{64}")
_EXCLUDE = EXCLUDED | {"reports", "coverage", "secrets", "credentials", "id_rsa", "id_ecdsa",
                       "id_ed25519", "id_dsa", "kubeconfig", "auth.json", "service-account.json"}
_PRIVATE = (".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".gpg", ".env", ".pyc")
_LIMIT = 128 * 1024 * 1024
_FILE_LIMIT = 16 * 1024 * 1024
_COMMAND = ("/bin/sh", "-ec", "cp -R /input/. /work/ && exec /usr/local/bin/depreach-check")


class _Blocked(Exception):
    """Only internal, fixed reason codes may be returned in reports."""


def excluded_name(name):
    name = name.lower()
    return (name in _EXCLUDE or name.endswith(_PRIVATE)
            or name.startswith((".", "credentials.", "secrets.", "secret.", "service-account.")))


def git_blob(data):
    """Git object identity for comparing with a recursive tree response."""
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


def file_set_digest(entries):
    """Commit to all tested file paths, executable bits and object IDs, in stable order."""
    value = hashlib.sha256()
    for path, mode, oid in sorted(entries):
        value.update(path.encode("utf-8") + b"\0" + mode.encode("ascii") + bytes.fromhex(oid))
    return value.hexdigest()


def _docker(root):
    # Never resolve a "docker" wrapper from the scanned repository or current
    # directory. On Windows only an executable is acceptable, never a batch file.
    for folder in os.get_exec_path():
        if not Path(folder).is_absolute():
            continue
        path = Path(folder) / ("docker.exe" if os.name == "nt" else "docker")
        if path.is_relative_to(root):
            continue
        if path.is_file() and os.access(path, os.X_OK):
            executable = path.resolve(strict=True)
            if not executable.is_relative_to(root):
                return str(executable)
    raise _Blocked("docker_unavailable")


def _read_file(path, expected):
    if not stat.S_ISREG(expected.st_mode) or expected.st_nlink != 1:
        raise _Blocked("unsafe_file")
    if expected.st_size > _FILE_LIMIT:
        raise _Blocked("snapshot_size_limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not os.path.samestat(info, expected) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise _Blocked("snapshot_drift")
        raw = stream.read(_FILE_LIMIT + 1)
        if len(raw) != expected.st_size or os.fstat(stream.fileno()).st_mtime_ns != expected.st_mtime_ns:
            raise _Blocked("snapshot_drift")
    return raw


def _snapshots(root, updates, directories, exclude):
    """Read each ordinary file once. Only validated substitutions may differ."""
    check_path(root)
    pending = {}
    for path, before, after in updates:
        path = path if path.is_absolute() else root / path
        if (not path.is_relative_to(root) or ".." in path.parts or path in pending
                or not isinstance(before, bytes) or not isinstance(after, bytes)
                or before == after or len(after) > _FILE_LIMIT):
            raise _Blocked("invalid_update")
        pending[path] = before, after
    if not pending:
        raise _Blocked("no_updates")
    digests = [hashlib.sha256(), hashlib.sha256()]
    tracked = [[], []]
    for directory in directories:
        if directory is not None:
            directory.mkdir()
            directory.chmod(0o755)
    size = entries = excluded = 0

    def visit(folder, depth):
        nonlocal size, entries, excluded
        if depth > 48:
            raise _Blocked("snapshot_depth_limit")
        children = []
        with os.scandir(folder) as listing:
            for entry in listing:
                entries += 1
                if entries > 25000:
                    raise _Blocked("snapshot_file_limit")
                children.append(Path(entry.path))
        for path in sorted(children, key=lambda child: child.name):
            if path in exclude:
                excluded += 1
                continue
            info = path.lstat()
            if redirected(info):
                raise _Blocked("linked_input")
            if excluded_name(path.name):
                excluded += 1
                continue
            relative = path.relative_to(root)
            key = relative.as_posix().encode("utf-8") + b"\0"
            if stat.S_ISDIR(info.st_mode):
                for directory, digest in zip(directories, digests):
                    if directory is not None:
                        dest = directory / relative
                        dest.mkdir()
                        dest.chmod(0o755)
                    digest.update(b"d" + key)
                visit(path, depth + 1)
                continue
            raw = _read_file(path, info)
            original, changed = pending.pop(path, (raw, raw))
            if original != raw:
                raise _Blocked("stale_update")
            size += max(len(raw), len(changed))
            if size > _LIMIT:
                raise _Blocked("snapshot_size_limit")
            executable = bool(info.st_mode & 0o111)
            for directory, digest, entries_for_side, content in zip(directories, digests, tracked, (raw, changed)):
                if directory is not None:
                    dest = directory / relative
                    with dest.open("xb") as stream:
                        stream.write(content)
                    dest.chmod(0o755 if executable else 0o644)
                entries_for_side.append((relative.as_posix(), "100755" if executable else "100644", git_blob(content)))
                digest.update((b"x" if executable else b"f") + key + hashlib.sha256(content).digest())

    visit(root, 0)
    if pending:
        raise _Blocked("missing_or_excluded_update")
    inputs = {side: file_set_digest(files) for side, files in zip(("before", "after"), tracked)}
    return [digest.hexdigest() for digest in digests], excluded, inputs


def confirm(root, updates, report, *, image, timeout, exclude):
    """Rebuild the two fingerprints from the live checkout just before use."""
    if (report.get("status") != "passed" or report.get("schema_version") != 1
            or report.get("image") != image or report.get("timeout_seconds") != timeout
            or report.get("reasons") != []):
        return None
    try:
        hashes, _, inputs = _snapshots(root.resolve(strict=True), updates, (None, None),
                                       {p.absolute() for p in exclude})
    except (_Blocked, OSError, ValueError):
        return None
    if report.get("verified_inputs") != inputs or hashes[0] == hashes[1]:
        return None
    for side, digest in zip(("before", "after"), hashes):
        result = report.get(side)
        if (not isinstance(result, dict) or result.get("status") != "passed"
                or type(result.get("exit_code")) is not int or result["exit_code"] != 0
                or result.get("command") != list(_COMMAND) or result.get("snapshot_sha256") != digest):
            return None
    return inputs


def _invoke(args, cwd, timeout, *, stdout=subprocess.DEVNULL):
    # A fresh HOME and Docker config also avoid forwarding registry credentials,
    # client proxy settings or remote Docker contexts.
    env = {"HOME": str(cwd), "DOCKER_CONFIG": str(cwd)}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return subprocess.run(args, shell=False, env=env, cwd=cwd, timeout=timeout, check=False,
                          stdin=subprocess.DEVNULL, stdout=stdout,
                          stderr=subprocess.DEVNULL).returncode


def _inspect_id(docker, image, cwd, timeout):
    # A full config ID is distinct from a repository manifest digest. Require
    # an exact local lookup, and only retain the fixed-length ID field.
    args = [docker, "image", "inspect", "--format", "{{.Id}}", image]
    with tempfile.TemporaryFile(dir=cwd) as output:
        try:
            code = _invoke(args, cwd, min(timeout, 10), stdout=output)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise _Blocked("image_inspection_failed") from exc
        output.seek(0)
        if code != 0 or output.read(74) not in ((image + "\n").encode(), (image + "\r\n").encode()):
            raise _Blocked("image_id_mismatch")


def _run(docker, snapshot, image, timeout, outcome):
    name = "depreach-" + uuid.uuid4().hex
    private = snapshot.parent / name
    private.mkdir(mode=0o700)
    if _LOCAL_ID.fullmatch(image):
        _inspect_id(docker, image, private, timeout)
    args = [docker, "run", "--rm", "--name", name, "--pull=never", "--network", "none",
            "--no-healthcheck", "--log-driver=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user=65534:65534", "--pids-limit=128",
            "--cpus=1", "--memory=1g", "--memory-swap=1g", "--ulimit", "nofile=1024:1024",
            "--mount", f"type=bind,source={snapshot},target=/input,readonly",
            "--tmpfs", "/work:rw,exec,nosuid,nodev,size=512m,mode=1777",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777",
            "--env", "HOME=/tmp", "--workdir=/work", "--entrypoint", _COMMAND[0], image, *_COMMAND[1:]]
    try:
        code = _invoke(args, private, timeout)
    except subprocess.TimeoutExpired:
        # Killing the host CLI on timeout does not necessarily stop the container.
        outcome["status"] = "timeout"
        try:
            cleanup = _invoke([docker, "rm", "--force", "--volumes", name], private, 10)
            outcome["cleanup_confirmed"] = cleanup == 0
        except (OSError, subprocess.TimeoutExpired):
            outcome["cleanup_confirmed"] = False
        return
    except OSError:
        outcome["status"] = "runtime_error"
        return
    outcome["exit_code"] = code
    if code == 0:
        outcome["status"] = "passed"
    elif code in (125, 126, 127) or code < 0:
        outcome["status"] = "runtime_error"
    else:
        outcome["status"] = "failed"


def run_checks(root: Path, updates: list[tuple[Path, bytes, bytes]], *, image: str,
               timeout: int = 300, exclude=()) -> dict:
    """Return bounded evidence, never output from a target or Docker daemon."""
    report = {"schema_version": 1, "image": None, "status": "blocked", "reasons": []}
    for side in ("before", "after"):
        report[side] = {"status": "not_run", "snapshot_sha256": None, "command": list(_COMMAND),
                        "exit_code": None}
    try:
        if (not isinstance(image, str) or len(image) > 320
                or not (_IMAGE.fullmatch(image) or _LOCAL_ID.fullmatch(image))):
            raise _Blocked("invalid_image_reference")
        report["image"] = image
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            raise _Blocked("invalid_timeout")
        report["timeout_seconds"] = timeout
        root = root.absolute()
        check_path(root)
        root = root.resolve(strict=True)
        docker = _docker(root)
        base = Path(tempfile.gettempdir()).resolve()
        if base.is_relative_to(root.resolve()) or any(char in str(base) for char in ',"\r\n'):
            raise _Blocked("unsafe_temporary_directory")
        with tempfile.TemporaryDirectory(prefix="depreach-check-", dir=base) as folder:
            directories = [Path(folder) / side for side in ("before", "after")]
            hashes, omitted, inputs = _snapshots(root, updates, directories, {p.absolute() for p in exclude})
            report["excluded_entries"] = omitted
            for side, digest in zip(("before", "after"), hashes):
                report[side]["snapshot_sha256"] = digest
            for side, directory in zip(("before", "after"), directories):
                outcome = report[side]
                _run(docker, directory, image, timeout, outcome)
                if outcome["status"] != "passed":
                    report["reasons"].append(f"{side}_{outcome['status']}")
                    if outcome.get("cleanup_confirmed") is False:
                        report["reasons"].append("container_cleanup_unconfirmed")
                    if side == "after" and outcome["status"] == "failed":
                        report["status"] = "failed"
                    return report
        report.update(status="passed", verified_inputs=inputs)
    except _Blocked as exc:
        report["reasons"].append(str(exc))
    except (OSError, ValueError):
        report.update(status="blocked", reasons=["snapshot_error"])
    return report
