"""Verify SwiftPM's offline path graph, then replay it with synthetic GitHub pins."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import polyglot, swift_graph
from tests.test_fleet import offline


_SWIFT = Path(os.environ.get("DEPREACH_SWIFT_BINARY", ""))
pytestmark = pytest.mark.skipif(not _SWIFT.is_absolute(), reason="requires explicitly provisioned Swift SDK")


def _package(root, identity, children):
    # Keep every display name, library product and source module distinct from the package identity.
    module = identity.title() + "Module"
    source = root / identity / "Sources" / module
    source.mkdir(parents=True)
    (source / "Empty.swift").write_text('#error("Only package metadata should be loaded")\n', encoding="utf-8")
    paths = ", ".join(f'.package(path: "../{name}")' for name in children)
    products = ", ".join(f'.product(name: "{name.title()}API", package: "{name}")' for name in children)
    (root / identity / "Package.swift").write_text(f"""// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "Private{identity.title()}",
    products: [.library(name: "{identity.title()}API", targets: ["{module}"])],
    dependencies: [{paths}],
    targets: [.target(name: "{module}", dependencies: [{products}])]
)
""", encoding="utf-8")


@pytest.fixture(scope="module")
def selection(tmp_path_factory):
    root = tmp_path_factory.mktemp("swift-offline")
    home = root / "home"
    home.mkdir()
    _package(root, "codec", [])
    for parent in ("viewer", "writer"):
        _package(root, parent, ["codec"])
    _package(root, "mobile", ["viewer", "writer"])
    env = {
        "HOME": str(home), "TMPDIR": str(home), "PATH": os.pathsep.join((str(_SWIFT.parent), "/usr/bin", "/bin")),
        "LANG": "C.UTF-8", "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        "https_proxy": "http://127.0.0.1:1", "http_proxy": "http://127.0.0.1:1",
    }
    data = subprocess.run([_SWIFT, "package", "show-dependencies", "--format", "json"], cwd=root / "mobile",
                          env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120, check=True)
    native = json.loads(data.stdout)
    assert native["identity"] == "mobile" and native["name"] == "PrivateMobile"
    assert sorted(node["identity"] for node in native["dependencies"]) == ["viewer", "writer"]
    for parent in native["dependencies"]:
        leaf, = parent["dependencies"]
        assert leaf["identity"] == "codec" and leaf["name"] == "PrivateCodec" and leaf["dependencies"] == []
        assert leaf["version"] == parent["version"] == "unspecified"

    # Path dependencies do not produce release pins. Supply only simulated release data
    # after SwiftPM exits, retaining its actual identities, paths, names and adjacency.
    revisions = {"viewer": "a" * 40, "writer": "b" * 40, "codec": "c" * 40}
    urls = {key: f"https://github.com/Example/{key}.git" for key in revisions}
    pins = [{"identity": key, "kind": "remoteSourceControl", "location": urls[key],
             "state": {"version": "1.2.3", "revision": revision}} for key, revision in revisions.items()]
    lock = {"version": 2, "pins": pins}
    path = root / "Package.resolved"
    path.write_text(json.dumps(lock), encoding="utf-8")
    replay = deepcopy(native)
    for parent in replay["dependencies"]:
        for node in (parent, *parent["dependencies"]):
            node.update(url=urls[node["identity"]], version="1.2.3")
    return native, replay, lock, revisions, polyglot.read_lock(path)


def test_native_local_packages_cannot_claim_public_releases(selection, offline):
    native, _, lock, revisions, bom = selection
    with pytest.raises(ValueError):
        swift_graph.select(lock, native, revisions, bom)


def test_replay_preserves_both_parents_for_one_pinned_package(selection, offline):
    _, replay, lock, revisions, bom = selection
    graph = swift_graph.select(lock, replay, revisions, bom)
    assert len(graph["packages"]) == 3 and len(graph["edges"]) == 4
    refs = {item["name"]: item["bom-ref"] for item in bom["components"]}
    assert {node["ref"]: node["revision"] for node in graph["packages"]} == {
        refs[key]: revision for key, revision in revisions.items()
    }
    assert {(edge["from"], edge["to"]) for edge in graph["edges"]} == {
        (polyglot._ROOT, refs["viewer"]), (polyglot._ROOT, refs["writer"]),
        (refs["viewer"], refs["codec"]), (refs["writer"], refs["codec"]),
    }
    assert all(value not in json.dumps(graph) for value in ("Private", "mobile", replay["path"]))


@pytest.mark.parametrize("damage", ["revision", "version", "display", "path", "identity"])
def test_replay_rejects_conflicting_copies_or_unverified_checkouts(selection, damage, offline):
    _, replay, lock, revisions, bom = selection
    changed = deepcopy(replay)
    leaf = changed["dependencies"][1]["dependencies"][0]
    if damage == "revision":
        revisions = dict(revisions, codec="d" * 40)
    elif damage == "version":
        leaf["version"] = "1.2.4"
    elif damage == "display":
        leaf["name"] = "AnotherCodec"
    elif damage == "path":
        leaf["path"] += "-other"
    else:
        leaf["identity"] = leaf["name"].lower()
    with pytest.raises(ValueError):
        swift_graph.select(lock, changed, revisions, bom)
