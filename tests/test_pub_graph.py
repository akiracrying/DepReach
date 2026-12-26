"""Offline reconciliation of authored Dart selections. No registry or SDK required."""
from copy import deepcopy
import json

import pytest

from scripts import polyglot, pub_graph, pub_lock
from tests.test_pub_lock import _hosted, forbid_external_io


def _row(name, source, kind, version, children=(), **extras):
    return {"name": name, "source": source, "kind": kind, "version": version,
            "dependencies": list(children) + extras.get("devDependencies", []),
            "directDependencies": list(children), **extras}


@pytest.fixture
def selection():
    git = {"url": "https://private.invalid/repo.git", "ref": "private_branch", "path": "sub"}
    manifest = {
        "name": "private_root",
        "dependencies": {
            "private_path": {"path": "../private_location"},
            "private_sdk": {"sdk": "flutter"},
            "gateway": {"version": "^1.2.0", "hosted": {"name": "gateway", "url": "https://pub.dev"}},
        },
        "dev_dependencies": {"private_git": {"git": git}, "support": "any"},
    }
    private = {"version": "7.8.9", "dependency": "direct main"}
    lock = {
        "packages": {
            "private_path": {**private, "source": "path",
                             "description": {"path": "../private_location", "relative": True}},
            "private_sdk": {**private, "source": "sdk", "description": "flutter"},
            "gateway": _hosted("gateway"),
            "private_git": {**private, "source": "git", "dependency": "direct dev",
                            "description": {**git, "resolved-ref": "a" * 40}},
            "codec": _hosted("codec", "transitive", "1.2.3-beta.1+9"),
            "support": _hosted("support", "direct dev"),
        },
        "sdks": {"dart": ">=3.0.0 <4.0.0", "flutter": ">=3.0.0"},
    }
    deps = {
        "root": "private_root",
        "sdks": [{"name": "Flutter", "version": "3.20.1"}, {"name": "Dart", "version": "3.6.1"}],
        "executables": ["private_bin"],
        "packages": [
            _row("private_root", "root", "root", "0.0.0", manifest["dependencies"],
                 devDependencies=list(manifest["dev_dependencies"])),
            _row("private_path", "path", "direct", "7.8.9", ["codec"]),
            _row("private_sdk", "sdk", "direct", "7.8.9", ["codec"]),
            _row("gateway", "hosted", "direct", "1.2.3", ["private_path"]),
            _row("private_git", "git", "dev", "7.8.9", ["gateway", "codec"],
                 dependencyConstraints={"gateway": "any", "codec": "^1.2.3-beta.1"}),
            _row("codec", "hosted", "transitive", "1.2.3-beta.1+9"),
            _row("support", "hosted", "dev", "1.2.3"),
        ],
    }
    text = json.dumps(lock)
    inventory = polyglot._Inventory("pub", include_dev=True)
    pub_lock.read_pub(inventory, text)
    return pub_lock._parse(text), manifest, deps, inventory.export(text.encode())


def test_scopes_and_shortest_paths_use_exact_sbom_refs_without_disclosing_connectors(selection):
    _, _, deps, bom = selection
    original = deepcopy(selection)
    graph = pub_graph.select(*selection)
    assert original == selection
    assert "pub_transitive_paths_unknown" in bom["depreach"]["reasons"]
    assert [s["name"] for s in graph["sdks"]] == ["Dart", "Flutter"]
    assert all(value not in json.dumps(graph) for value in ("private", "7.8.9", "https:", "../", "a" * 40))
    gateway, codec, support = (c["bom-ref"] for c in bom["components"])
    assert graph["packages"] == [
        {"ref": gateway, "source": "hosted", "purl": "pkg:pub/gateway@1.2.3", "scopes": ["dev", "main"]},
        {"ref": codec, "source": "hosted", "purl": "pkg:pub/codec@1.2.3-beta.1%2B9", "scopes": ["dev", "main"]},
        {"ref": support, "source": "hosted", "purl": "pkg:pub/support@1.2.3", "scopes": ["dev"]},
        {"ref": "git:1", "source": "git", "scopes": ["dev"]},
        {"ref": "path:1", "source": "path", "scopes": ["dev", "main"]},
        {"ref": "sdk:1", "source": "sdk", "scopes": ["main"]},
    ]
    root = polyglot._ROOT
    assert pub_graph.paths(graph) == {
        (gateway, "main"): root, (gateway, "dev"): "git:1", (support, "dev"): root,
        (codec, "main"): "path:1", (codec, "dev"): "git:1", ("git:1", "dev"): root,
        ("path:1", "main"): root, ("path:1", "dev"): gateway, ("sdk:1", "main"): root,
    }
    assert len(graph["edges"]) == 10
    assert not any(e["from"] == root and e["to"] == codec for e in graph["edges"])
    deps["packages"].reverse()
    for package in deps["packages"]:
        for key in ("dependencies", "directDependencies", "devDependencies"):
            package.get(key, []).reverse()
    assert pub_graph.select(*selection) == graph


@pytest.mark.parametrize("change", [
    lambda lock, manifest, deps, rows, bom: lock.pop("codec"),
    lambda lock, manifest, deps, rows, bom: lock["private_path"]["description"].update(path="other"),
    lambda lock, manifest, deps, rows, bom: lock["private_path"]["description"].update(relative="false"),
    lambda lock, manifest, deps, rows, bom: lock["private_git"]["description"].update({"resolved-ref": "main"}),
    lambda lock, manifest, deps, rows, bom: lock["private_sdk"].update(description="unknown"),
    lambda lock, manifest, deps, rows, bom: lock["gateway"].update(dependency="direct overridden"),
    lambda lock, manifest, deps, rows, bom: lock["codec"]["description"].update(url="https://private.invalid"),
    lambda lock, manifest, deps, rows, bom: manifest.update(workspace=[]),
    lambda lock, manifest, deps, rows, bom: manifest.update(resolution="workspace"),
    lambda lock, manifest, deps, rows, bom: manifest.update(dependency_overrides={}),
    lambda lock, manifest, deps, rows, bom: manifest.update(name="other"),
    lambda lock, manifest, deps, rows, bom: manifest.update(version="1.0.0"),
    lambda lock, manifest, deps, rows, bom: manifest["dev_dependencies"].update(gateway="any"),
    lambda lock, manifest, deps, rows, bom: manifest["dev_dependencies"]["private_git"]["git"].update(ref="main"),
    lambda lock, manifest, deps, rows, bom: manifest["dependencies"].update(private_path="any"),
    lambda lock, manifest, deps, rows, bom: manifest["dependencies"]["gateway"].update(hosted="https://private.invalid"),
    lambda lock, manifest, deps, rows, bom: deps["sdks"].pop(0),
    lambda lock, manifest, deps, rows, bom: deps["sdks"][0].update(version="3.x"),
    lambda lock, manifest, deps, rows, bom: deps.update(extra={}),
    lambda lock, manifest, deps, rows, bom: rows.pop(),
    lambda lock, manifest, deps, rows, bom: rows[0].pop("devDependencies"),
    lambda lock, manifest, deps, rows, bom: rows[0]["dependencies"].pop(),
    lambda lock, manifest, deps, rows, bom: rows[0]["directDependencies"].append("support"),
    lambda lock, manifest, deps, rows, bom: rows[1].update(dependencies=["ghost"], directDependencies=["ghost"]),
    lambda lock, manifest, deps, rows, bom: rows[1]["dependencies"].append("codec"),
    lambda lock, manifest, deps, rows, bom: rows[2].update(dependencies=["private_sdk"], directDependencies=["private_sdk"]),
    lambda lock, manifest, deps, rows, bom: rows[2].update(source="hosted"),
    lambda lock, manifest, deps, rows, bom: rows[3].update(kind="dev"),
    lambda lock, manifest, deps, rows, bom: rows[4]["dependencyConstraints"].pop("codec"),
    lambda lock, manifest, deps, rows, bom: rows[5].update(version="1.2.3-beta.1+8"),
    lambda lock, manifest, deps, rows, bom: rows[5].update(rows[6]),
    lambda lock, manifest, deps, rows, bom: rows[6].update(devDependencies=[]),
    lambda lock, manifest, deps, rows, bom: bom["components"][1].update(purl="pkg:pub/codec@1.2.3"),
    lambda lock, manifest, deps, rows, bom: bom["components"].reverse(),
    lambda lock, manifest, deps, rows, bom: bom["dependencies"][0]["dependsOn"].pop(),
])
def test_unverified_selection_is_rejected_without_private_details(selection, change):
    lock, manifest, deps, bom = selection
    change(lock["packages"], manifest, deps, deps["packages"], bom)
    with pytest.raises(ValueError, match="^Invalid Dart package selection$"):
        pub_graph.select(*selection)


def test_closed_world_rejects_an_orphan_even_when_declared_children_agree(selection):
    for row in selection[2]["packages"]:
        for field in ("dependencies", "directDependencies"):
            if "codec" in row[field]:
                row[field].remove("codec")
        row.get("dependencyConstraints", {}).pop("codec", None)
    with pytest.raises(ValueError):
        pub_graph.select(*selection)


def test_path_comparison_is_lexical_and_does_not_follow_links(selection):
    lock, manifest, _, _ = selection
    lock["packages"]["private_path"]["description"].update(path="C:/private_location", relative="false")
    manifest["dependencies"]["private_path"]["path"] = r"C:\.\private_location"
    assert "private" not in json.dumps(pub_graph.select(*selection))
    manifest["dependencies"]["private_path"]["path"] = "C:/link/../private_location"
    with pytest.raises(ValueError):
        pub_graph.select(*selection)


@pytest.mark.parametrize("limit,allowed", [("_MAX_DEPTH", 3), ("_MAX_PACKAGES", 6), ("_MAX_EDGES", 10)])
def test_limits_reject_entire_graph_instead_of_truncating_scopes(selection, monkeypatch, limit, allowed):
    monkeypatch.setattr(pub_graph, limit, allowed)
    assert pub_graph.select(*selection)
    monkeypatch.setattr(pub_graph, limit, allowed - 1)
    with pytest.raises(ValueError):
        pub_graph.select(*selection)
