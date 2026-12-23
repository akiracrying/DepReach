"""Compare DepReach with read-only Bun lockfile queries on a two-package graph."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

import pytest

from scripts import isolated_tests
from scripts.discovery import DependencyPaths


_IMAGE = "docker.io/oven/bun@sha256:50317d83cd5a5ae1d8b35b3379c69f57ce1a0dbf4def91f0965653d767851834"


def _integrity(name):
    digest = hashlib.sha512(name.encode("ascii")).digest()
    return "sha512-" + base64.b64encode(digest).decode("ascii")


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "fixture"
    root.mkdir()
    app = {"name": "app", "dependencies": {"bridge": "^1.0.0"}}
    lock = {
        "lockfileVersion": 1, "configVersion": 1,
        "workspaces": {"": app},
        "packages": {
            "bridge": ["bridge@1.2.3", "", {"dependencies": {"leaf": "^1.0.0"}}, _integrity("bridge")],
            "leaf": ["leaf@1.2.3", "", {}, _integrity("leaf")],
        },
    }
    (root / "package.json").write_text(json.dumps(app), encoding="utf-8")
    # Bun writes JSONC with trailing commas.
    (root / "bun.lock").write_text(json.dumps(lock, indent=2)[:-1].rstrip() + ",\n}\n", encoding="utf-8")
    root.chmod(0o755)
    for path in root.iterdir():
        path.chmod(0o644)
    return root


def _inventory(project):
    from scripts.bun_lock import read_bun_lock

    bom = read_bun_lock(project / "bun.lock", include_dev=True)
    assert bom["depreach"]["provider"] == "bun"
    paths = DependencyPaths(bom, provider="bun")
    result = {}
    for component in bom["components"]:
        purl = component["purl"]
        assert purl.startswith("pkg:npm/") and purl not in result
        path = paths.path(component["bom-ref"])
        assert path["status"] == "resolved" and path["steps"][-1]["purl"] == purl
        assert all(not step["alternate_parents"] and not step["omitted_parent_count"] for step in path["steps"])
        result[purl] = [step["purl"].removeprefix("pkg:npm/") for step in path["steps"]]
    return {purl.removeprefix("pkg:npm/"): chain for purl, chain in result.items()}


def _versions(raw):
    text = re.sub(rb"\x1b\[[0-9;]*m", b"", raw).decode("utf-8")
    return sorted(re.findall(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+@[0-9][0-9a-zA-Z.+_-]*", text))


# Bun 1.3.14 opens package.json read-write even for "pm ls".
# https://github.com/oven-sh/bun/blob/bun-v1.3.14/src/install/PackageManager.zig#L610-L631
# Only these two synthetic files enter the disposable tmpfs. The host mount stays read-only.
_QUERY = """umask 077
mkdir /tmp/example
cd /tmp/example
cp /work/package.json /work/bun.lock .
before="$(sha256sum package.json bun.lock)"
/usr/local/bin/bun pm ls "$@"
after="$(sha256sum package.json bun.lock)"
test "$before" = "$after"
test ! -e node_modules
"""


def _listing(project, client, *, all_packages):
    docker = isolated_tests._docker(Path(__file__).resolve().parents[1])
    assert not any(c in str(project) for c in ',\r\n"')
    name = "depreach-bun-" + uuid.uuid4().hex
    command = [
        docker, "run", "--rm", "--name", name, "--platform", "linux/amd64", "--pull=never",
        "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user", "65534:65534", "--pids-limit", "64", "--cpus", "1", "--memory", "256m",
        "--memory-swap", "256m", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
        "--mount", f"type=bind,source={project},target=/work,readonly", "--workdir", "/work",
        "--env", "HOME=/tmp", "--env", "BUN_INSTALL_CACHE_DIR=/tmp/cache",
        "--env", "NO_COLOR=1", "--env", "DO_NOT_TRACK=1",
        "--entrypoint", "/bin/sh", _IMAGE, "-ec", _QUERY, "list",
    ]
    if all_packages:
        command.append("--all")
    with tempfile.TemporaryFile(dir=client) as output:
        try:
            # Keep both streams in the fresh host-side folder outside the fixture.
            proc = subprocess.run(command, env={"HOME": str(client), "DOCKER_CONFIG": str(client)},
                                  cwd=client, shell=False, stdin=subprocess.DEVNULL,
                                  stdout=output, stderr=subprocess.STDOUT, timeout=30, check=False)
        except subprocess.TimeoutExpired:
            isolated_tests._invoke([docker, "rm", "-f", name], client, 10)
            raise
        output.seek(0)
        result = output.read(65537)
        assert proc.returncode == 0, repr(result[:2048])
        assert 0 < len(result) <= 65536
    return _versions(result)


def test_synthetic_lock_has_one_unambiguous_transitive_edge(project):
    assert _inventory(project) == {
        "bridge@1.2.3": ["bridge@1.2.3"],
        "leaf@1.2.3": ["bridge@1.2.3", "leaf@1.2.3"],
    }


def test_listing_uses_only_the_fixture_and_a_noninteractive_read_only_command(project, tmp_path, monkeypatch):
    client = tmp_path / "synthetic-client"
    client.mkdir()
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fake-docker")

    def invoke(args, **opts):
        assert args[:3] == ["fake-docker", "run", "--rm"]
        assert {"--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"} <= set(args)
        assert args[args.index("--network") + 1] == "none"
        assert args[args.index("--user") + 1] == "65534:65534"
        assert args.count("--mount") == 1
        assert args[args.index("--mount") + 1] == f"type=bind,source={project},target=/work,readonly"
        invocation = args[args.index("--entrypoint"):]
        assert invocation == ["--entrypoint", "/bin/sh", _IMAGE, "-ec", _QUERY, "list", "--all"]
        assert args[args.index("--tmpfs") + 1].startswith("/tmp:rw,noexec,nosuid,nodev,")
        assert "cd /tmp/example" in _QUERY and "cp /work/package.json /work/bun.lock ." in _QUERY
        assert _QUERY.count("sha256sum package.json bun.lock") == 2
        assert _QUERY.count("/usr/local/bin/bun ") == 1 and '/usr/local/bin/bun pm ls "$@"' in _QUERY
        assert opts["shell"] is False and opts["stdin"] == subprocess.DEVNULL
        assert opts["env"] == {"HOME": str(client), "DOCKER_CONFIG": str(client)} and opts["cwd"] == client
        opts["stdout"].write("/work node_modules (2)\n├── bridge@1.2.3\n└── leaf@1.2.3\n".encode())
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", invoke)
    assert _listing(project, client, all_packages=True) == ["bridge@1.2.3", "leaf@1.2.3"]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv("DEPREACH_BUN_IMAGE"),
                    reason="requires the pinned Bun image in a Linux Docker daemon")
def test_native_bun_distinguishes_direct_and_transitive_packages(project, tmp_path):
    assert os.environ["DEPREACH_BUN_IMAGE"] == _IMAGE
    original = {file.name: file.read_bytes() for file in project.iterdir()}
    client = tmp_path / "empty-client-home"
    client.mkdir()
    direct = _listing(project, client, all_packages=False)
    packages = _listing(project, client, all_packages=True)
    assert direct == ["bridge@1.2.3"] and packages == ["bridge@1.2.3", "leaf@1.2.3"]
    # With one direct package and exactly one other package, only one
    # transitive path can explain the difference between the two listings.
    parent, = direct
    child, = set(packages) - set(direct)
    assert _inventory(project) == {parent: [parent], child: [parent, child]}
    assert {file.name: file.read_bytes() for file in project.iterdir()} == original
