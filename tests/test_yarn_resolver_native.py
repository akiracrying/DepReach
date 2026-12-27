"""Exercise an explicitly provisioned Yarn Classic using authored metadata and no registry."""
import base64
import hashlib
import os
from pathlib import Path

import pytest

from scripts import yarn_resolver


_BINARY = os.environ.get("DEPREACH_YARN_NODE_BINARY")
_CLI = os.environ.get("DEPREACH_YARN_CLI")
pytestmark = pytest.mark.skipif(_BINARY is None or _CLI is None, reason="requires trusted Node and Yarn Classic")


@pytest.fixture(scope="module")
def runtime():
    return yarn_resolver.Runtime.pin(Path(_BINARY), Path(_CLI))


def _package(name, version="1.0.0", deps=None):
    raw = f"{name}@{version}".encode()
    return {"name": name, "version": version, "dependencies": deps or {},
            "sha256": hashlib.sha256(raw).hexdigest(),
            "shasum": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()}


def _verify(runtime, deps, records):
    root = {"name": "private-root", "version": "0.0.0", "dependencies": deps}
    result = yarn_resolver.verify(runtime, root, records)
    assert result.keys() == {"node_version", "yarn_version"}
    assert result["node_version"].startswith(("22.", "24.")) and result["yarn_version"] == "1.22.22"


def _diamond(runtime, version, left, right, direct=False):
    deps = {"left": "1.0.0", "right": "~1.0.0"}
    if direct:
        deps["codec"] = version
    _verify(runtime, deps, [_package("left", deps={"codec": left}), _package("right", deps={"codec": right}),
                            _package("codec", version)])


@pytest.mark.parametrize("version,left,right,direct", [
    ("1.2.0", "1.2.0", "^1.2.0", False),
    ("1.2.1", "^1.2.0", "~1.2.0", False),
    ("1.2.10", "~1.2.9", "^1.0.0", True),
    ("1.2.1", "~1.2.0", "~1.2.0", False),
    ("0.1.1", "^0.1.0", "0.1.1", False),
    ("0.0.2", "~0.0.1", "^0.0.2", True),
])
def test_native_reproduces_all_direct_and_transitive_descriptors(runtime, version, left, right, direct):
    _diamond(runtime, version, left, right, direct)


@pytest.mark.parametrize("version,left,right", [
    ("1.2.1", "^1.2.0", "1.2.0"),
    ("1.3.0", "~1.2.0", "^1.2.0"),
    ("0.2.0", "0.2.0", "^0.1.0"),
    ("0.0.2", "^0.0.1", "0.0.2"),
    ("1.2.2", "^1.2.10", "~1.2.1"),
])
def test_native_solver_rejects_one_conflicting_parent(runtime, version, left, right):
    with pytest.raises(ValueError, match="^yarn_resolution_failed$"):
        _diamond(runtime, version, left, right)


@pytest.mark.parametrize("missing", [True, False])
def test_native_mirror_must_be_complete_and_intact(runtime, monkeypatch, missing):
    original = yarn_resolver._populate

    def change(project, packages):
        result = original(project, packages)
        mirror = project / "mirror/dep-002-1.2.1.tgz"
        if missing:
            mirror.unlink()
        else:
            mirror.write_bytes(yarn_resolver._archive(b'{"name":"dep-002","version":"1.2.1"}'))
        return result

    monkeypatch.setattr(yarn_resolver, "_populate", change)
    with pytest.raises(ValueError, match="^yarn_resolution_failed$"):
        _diamond(runtime, "1.2.1", "^1.2.0", "~1.2.0")


def test_native_ignores_ambient_workspace_cache_and_configuration(runtime, tmp_path, monkeypatch):
    for variable in ("YARN_CACHE_FOLDER", "YARN_GLOBAL_FOLDER", "HOME", "USERPROFILE", "APPDATA",
                     "YARN_RC_FILENAME", "NPM_CONFIG_USERCONFIG", "NODE_PATH"):
        monkeypatch.setenv(variable, str(tmp_path / "fake-cache"))
    monkeypatch.setenv("NODE_OPTIONS", "--invalid-test-option")
    monkeypatch.setenv("YARN_PATH", "invalid-test-binary")
    monkeypatch.chdir(tmp_path)
    for name in ("package.json", ".yarnrc", ".npmrc"):
        (tmp_path / name).write_bytes(b"invalid fixture")
    _diamond(runtime, "1.2.1", "1.2.1", "^1.0.0")
    assert sorted(item.name for item in tmp_path.iterdir()) == [".npmrc", ".yarnrc", "package.json"]


def test_native_requires_the_whole_selection(runtime):
    with pytest.raises(ValueError, match="^yarn_resolver_input$"):
        _verify(runtime, {"selected": "1.0.0"}, [_package("selected"), _package("extra")])


def test_native_reproduces_a_full_length_chain(runtime):
    records = [_package(f"p{i}", deps={f"p{i-1}": "1.0.0"} if i else {}) for i in range(128)]
    _verify(runtime, {"p127": "^1.0.0"}, records)
