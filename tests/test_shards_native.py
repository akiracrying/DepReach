"""Compare synthetic Shards metadata with the frozen production checker and tree."""
import os
from pathlib import Path
import subprocess

import pytest

from scripts import shards_lock


_SHARDS = Path(os.environ.get("DEPREACH_SHARDS_BINARY", ""))
pytestmark = pytest.mark.skipif(not _SHARDS.is_absolute(), reason="requires explicitly provisioned Shards 0.20.0")
_COMMIT = "a" * 40


def _run(root, *args, valid=True):
    env = {"HOME": str(root), "USERPROFILE": str(root), "PATH": "", "NO_COLOR": "1",
           "SHARDS_INSTALL_PATH": str(root / "lib"), "SHARDS_CACHE_PATH": str(root / "cache"),
           "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_TERMINAL_PROMPT": "0", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    result = subprocess.run([_SHARDS, "--local", "--no-color", "--without-development",
                             "--skip-executables", "--skip-postinstall", *args],
                            cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    output = (result.stdout + result.stderr).decode("utf-8")
    assert result.returncode == (0 if valid else 1), output
    if not valid:
        assert "Dependencies aren't satisfied" in output
    return output.splitlines()


def _spec(name, dependencies=(), *, version="1.0.0", selector="version: 1.0.0"):
    data = f"name: {name}\nversion: {version}\ncrystal: '>= 1.0.0'\n"
    if dependencies:
        data += "dependencies:\n"
        for child in dependencies:
            data += f"  {child}:\n    github: acme/{child}\n    {selector}\n"
    return data


def _stage(root, *, parents=("kit",), dev=False, selector="version: 1.3.1", commit=None):
    assert _run(root, "--version")[0].split()[:2] == ["Shards", "0.20.0"]
    app = _spec("app", parents)
    if dev:
        app += "development_dependencies:\n  tools:\n    github: acme/tools\n    version: 1.0.0\n"
    (root / "shard.yml").write_bytes(app.encode())
    locked = "version: 2.0\nshards:\n"
    for name in sorted((*parents, "leaf")):
        folder = root / "lib" / name
        folder.mkdir(parents=True)
        if name == "leaf":
            spec = _spec(name, version="1.3.1")
            version = "1.3.1" + (f"+git.commit.{commit}" if commit else "")
        else:
            spec = _spec(name, ["leaf"], selector=selector)
            version = "1.0.0"
        (folder / "shard.yml").write_bytes(spec.encode())
        locked += f"  {name}:\n    git: https://github.com/acme/{name}.git\n    version: {version}\n\n"
    (root / "lib" / ".shards.info").write_bytes(locked.encode())
    path = root / "shard.lock"
    path.write_bytes(locked.encode())
    return path


@pytest.mark.parametrize("parents,dev", [(("kit",), False), (("kit", "other"), False), (("kit",), True)])
def test_native_shards_production_tree(tmp_path, parents, dev):
    lock = _stage(tmp_path, parents=parents, dev=dev)
    entries = shards_lock.read(lock.read_bytes())
    root = shards_lock.manifest((tmp_path / "shard.yml").read_bytes())
    assert set(root["development_dependencies"]) == ({"tools"} if dev else set())
    assert tuple(root["dependencies"]) == parents
    assert set(entries) == {*parents, "leaf"}
    _run(tmp_path, "check", "--frozen")
    tree = ["Shards installed:"]
    for parent, requirement in root["dependencies"].items():
        assert requirement["git"] == entries[parent]["git"]
        spec = shards_lock.manifest((tmp_path / "lib" / parent / "shard.yml").read_bytes())
        assert spec["version"] == entries[parent]["version"]
        tree.append(f"  * {parent} ({spec['version']})")
        for name, child in spec["dependencies"].items():
            assert child["git"] == entries[name]["git"]
            tree.append(f"    * {name} ({entries[name]['version']})")
    assert _run(tmp_path, "list", "--tree") == tree


@pytest.mark.parametrize("requirement,accepted", [
    ("1.3.1", True), ("1.3.0", False), ("~> 1.2", True), ("~> 1.2.0", False),
    ("~> 1.3.0", True), ("~> 1.3.2", False), (">= 1.3.1, < 2.0.0", True),
    (">= 1.0.0, < 1.3.1", False), ("!= 1.3.1", False), ("<= 1.3.1", True),
    ("> 1.3.1", False), ("*", True),
])
def test_native_shards_transitive_constraints(tmp_path, requirement, accepted):
    lock = _stage(tmp_path, selector=f"version: '{requirement}'")
    _run(tmp_path, "check", "--frozen", valid=accepted)
    leaf = shards_lock.read(lock.read_bytes())["leaf"]
    dep = shards_lock.manifest((tmp_path / "lib/kit/shard.yml").read_bytes())["dependencies"]["leaf"]
    assert dep["kind"] == "version" and dep["value"] == requirement
    assert shards_lock.matches(leaf["version"], dep["value"]) is accepted


@pytest.mark.parametrize("kind,value,commit,accepted", [
    ("branch", "stable", _COMMIT, True), ("branch", "stable", None, False),
    ("commit", _COMMIT, _COMMIT, True), ("commit", "b" * 40, _COMMIT, False),
    ("commit", _COMMIT, None, False), ("tag", "v1.3.1", _COMMIT, True), ("tag", "v1.3.1", None, True),
])
def test_native_shards_git_selectors(tmp_path, kind, value, commit, accepted):
    lock = _stage(tmp_path, selector=f"{kind}: {value}", commit=commit)
    _run(tmp_path, "check", "--frozen", valid=accepted)
    # Frozen checks can accept a tag without a commit. Keep that gap explicit.
    leaf = shards_lock.read(lock.read_bytes())["leaf"]
    dep = shards_lock.manifest((tmp_path / "lib/kit/shard.yml").read_bytes())["dependencies"]["leaf"]
    assert (dep["kind"], dep["value"]) == (kind, value)
    assert (leaf["version"], leaf["commit"]) == ("1.3.1", commit)
    suffix = f" at {commit[:7]}" if commit else ""
    assert _run(tmp_path, "list", "--tree")[-1] == f"    * leaf (1.3.1{suffix})"


@pytest.mark.parametrize("change", ["lock_origin", "required_origin", "version", "missing"])
def test_native_shards_inconsistent_selection(tmp_path, change):
    lock = _stage(tmp_path)
    parent = tmp_path / "lib/kit/shard.yml"
    if change == "required_origin":
        parent.write_bytes(parent.read_bytes().replace(b"acme/leaf", b"other/leaf"))
    elif change == "lock_origin":
        lock.write_bytes(lock.read_bytes().replace(b"acme/leaf", b"other/leaf"))
    elif change == "version":
        lock.write_bytes(lock.read_bytes().replace(b"1.3.1", b"1.3.2"))
    else:
        lock.write_bytes(lock.read_bytes().split(b"  leaf:")[0])
    _run(tmp_path, "check", "--frozen", valid=False)
    entries = shards_lock.read(lock.read_bytes())
    dep = shards_lock.manifest(parent.read_bytes())["dependencies"]["leaf"]
    if change == "missing":
        assert "leaf" not in entries
    elif change == "version":
        assert not shards_lock.matches(entries["leaf"]["version"], dep["value"])
    else:
        assert entries["leaf"]["git"] != dep["git"]
