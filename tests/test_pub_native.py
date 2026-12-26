"""Verify Dart exports using only authored package metadata in a private offline cache."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import polyglot, pub_build, pub_graph, pub_lock
from tests.test_fleet import offline


_DART = Path(os.environ.get("DEPREACH_DART_BINARY", ""))
pytestmark = pytest.mark.skipif(not _DART.is_absolute(), reason="requires explicitly provisioned Dart SDK")


def _package(path, name, extra="", version="1.0.0"):
    path.mkdir(parents=True)
    release = f"version: {version}\n" if version else ""
    (path / "pubspec.yaml").write_text(
        f"name: {name}\n{release}environment:\n  sdk: ^3.6.0\n{extra}", encoding="utf-8")


@pytest.fixture(scope="module", params=["path", "hosted"])
def selection(request, tmp_path_factory):
    root = tmp_path_factory.mktemp("dart-offline")
    home = root / "home"
    home.mkdir()
    cache = root / "cache"
    env = {key: str(home) for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR")}
    env.update({key: os.environ[key] for key in ("SYSTEMROOT", "SYSTEMDRIVE") if key in os.environ})
    env.update(PATH=str(_DART.parent), DART_SUPPRESS_ANALYTICS="true", CI="true", PUB_ENVIRONMENT="bot",
               PUB_CACHE=str(cache), LANG="C.UTF-8", https_proxy="http://127.0.0.1:1", http_proxy="http://127.0.0.1:1")
    if request.param == "hosted":
        # Pretend a public package is already cached, with no executable files or network requests.
        _package(cache / "hosted/pub.dev/public_codec-1.2.3", "public_codec", version="1.2.3")
        sha = cache / "hosted-hashes/pub.dev/public_codec-1.2.3.sha256"
        sha.parent.mkdir(parents=True)
        sha.write_text("a" * 64, encoding="ascii")
        leaf = "public_codec: ^1.2.0"
    else:
        _package(root / "leaf", "private_leaf")
        leaf = "private_leaf:\n    path: ../leaf"
    for folder, name in (("prod", "private_prod"), ("tests", "private_dev")):
        _package(root / folder, name, f"dependencies:\n  {leaf}\n")
    app = root / "app"
    _package(app, "private_app", "dependencies:\n  private_prod:\n    path: ../prod\n"
             "dev_dependencies:\n  private_dev:\n    path: ../tests\n", version=None)

    def pub(*args):
        return subprocess.run([_DART, "pub", *args], cwd=app, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, check=True, timeout=60).stdout

    pub("get", "--offline", "--no-example")
    path = app / "pubspec.lock"
    raw = path.read_bytes()
    deps = json.loads(pub("deps", "--json"))
    assert path.read_bytes() == raw
    manifest = pub_build._manifest((app / "pubspec.yaml").read_bytes())
    return pub_lock._parse(raw.decode("utf-8")), manifest, deps, polyglot.read_lock(path)


def test_native_export_preserves_two_scopes_and_hides_non_public_nodes(selection, offline):
    lock, manifest, deps, bom = selection
    graph = pub_graph.select(lock, manifest, deps, bom)
    assert graph["sdks"] == deps["sdks"]
    assert len(graph["packages"]) == 3 and len(graph["edges"]) == 4
    assert "private_" not in json.dumps(graph) and "../" not in json.dumps(graph)
    shared, = [pkg for pkg in graph["packages"] if set(pkg["scopes"]) == {"main", "dev"}]
    if "public_codec" in lock["packages"]:
        node, = bom["components"]
        assert shared["source"] == "hosted" and shared["ref"] == node["bom-ref"]
        assert shared["purl"] == node["purl"] == "pkg:pub/public_codec@1.2.3"
    else:
        assert shared["source"] == "path" and bom["components"] == []
    parents = pub_graph.paths(graph)
    for scope in ("main", "dev"):
        parent = parents[shared["ref"], scope]
        connector, = [pkg for pkg in graph["packages"] if pkg["ref"] == parent]
        assert connector["source"] == "path" and "purl" not in connector and connector["scopes"] == [scope]
        assert parents[parent, scope] == polyglot._ROOT


@pytest.mark.parametrize("damage", ["version", "source", "missing_edge", "duplicate"])
def test_native_export_must_still_match_the_lock_and_root(selection, damage, offline):
    lock, manifest, deps, bom = selection
    changed = deepcopy(deps)
    rows = changed["packages"]
    leaf, = [p for p in rows if p["kind"] == "transitive"]
    if damage == "version":
        leaf["version"] = "1.2.4"
    elif damage == "source":
        leaf["source"] = "path" if leaf["source"] == "hosted" else "hosted"
    elif damage == "missing_edge":
        root, = [p for p in rows if p["kind"] == "root"]
        root["dependencies"] = root["directDependencies"]
        root["devDependencies"] = []
        root.get("dependencyConstraints", {}).pop("private_dev", None)
    else:
        rows.append(leaf)
    with pytest.raises(ValueError):
        pub_graph.select(lock, manifest, changed, bom)
