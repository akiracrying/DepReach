"""Replay a Bun lock projection without a checkout or an installed dependency tree."""
import hashlib

import pytest

from scripts import watch
from scripts.bun_lock import graph_digest
from scripts.polyglot import _ROOT
from tests.test_bun_ci import _advisory, _project, _registry, _save, _scan, app
from tests.test_ci import read, write
from tests.test_ci_profile import forbid_side_effects
from tests.test_fleet import offline
from tests.test_watch import recheck


def _edit(folder, mutate, *, rebind=True):
    """Recompute the file hash and optionally the projection hash after an inconsistent edit."""
    location = folder / "project-0001/sbom.json"
    bom = read(location)
    summary = read(folder / "summary.json")
    project, = summary["projects"]
    mutate(summary, project, bom)
    write(location, bom)
    project["sbom_sha256"] = hashlib.sha256(location.read_bytes()).hexdigest()
    if rebind:
        project["bun_graph_sha256"] = graph_digest(bom, dict(project, include_dev=summary["include_dev"]))
    write(folder / "summary.json", summary)


def _reject(folder, monkeypatch):
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("unexpected advisory lookup"))
    output, state = recheck(folder, [], "rejected", code=4)
    assert state["error"]["stage"] == "previous_report" and not state["events"]
    assert not (output / "summary.json").exists()


@pytest.fixture
def saved(app):
    _project(app)
    return _scan(app, records=[])[0]


def test_scoped_alias_and_another_slot_share_purl_but_keep_separate_paths(app):
    manifest = {"dependencies": {"@org/bridge": "1", "leaf": "1"}}
    write(app / "package.json", manifest)
    _save(app, manifest, {
        "@org/bridge": _registry("@org/bridge", "1.0.0", dependencies={"alias": "npm:leaf@1"}),
        "@org/bridge/alias": _registry("leaf", "1.2.3"), "leaf": _registry("leaf", "1.2.3")})
    folder, summary = _scan(app, records=[])
    initial, = summary["projects"]
    app.rename(app.parent / "removed")
    for iteration in ("first", "second"):
        folder, _ = recheck(folder, [_advisory()], iteration)
        project, = read(folder / "summary.json")["projects"]
        assert project["installed_tree_verified"] is False
        assert project["bun_graph_sha256"] == initial["bun_graph_sha256"]
        finding, = read(folder / "findings.json")
        paths = finding["dependency_paths"]
        assert sorted(len(path["steps"]) for path in paths) == [1, 2]
        assert len({path["component_ref"] for path in paths}) == 2
        assert finding["reachability"]["is_reachable"] is None


@pytest.mark.parametrize("reason", [
    "bun_manifest_invalid", "bun_manifest_missing", "bun_manifest_mismatch",
    "bun_workspaces_unconfirmed", "bun_resolution_unsupported",
])
def test_unconfirmed_manifest_cannot_acquire_a_root_even_with_fresh_checksums(app, reason, monkeypatch):
    _project(app)
    manifest = app / "package.json"
    if reason == "bun_manifest_invalid":
        manifest.write_bytes(b'{invalid')
    elif reason == "bun_manifest_missing":
        manifest.unlink()
    else:
        marker = {"bun_manifest_mismatch": {"name": "other"},
                  "bun_workspaces_unconfirmed": {"workspaces": ["apps/*"]},
                  "bun_resolution_unsupported": {"overrides": {"bridge": "2"}}}[reason]
        write(manifest, {**read(manifest), **marker})
    initial, summary = _scan(app, records=[])
    assert reason in summary["projects"][0]["inventory_reasons"]
    output, _ = recheck(initial, [_advisory()])
    finding, = read(output / "findings.json")
    path, = finding["dependency_paths"]
    assert path["status"] == "unknown" and not path["steps"]

    def invent_root(summary, project, bom):
        bridge, = (c["bom-ref"] for c in bom["components"] if c["name"] == "bridge")
        bom["dependencies"].append({"ref": _ROOT, "dependsOn": [bridge]})

    _edit(output, invent_root)
    _reject(output, monkeypatch)


@pytest.mark.parametrize("change", ["lock", "manifest", "scope", "graph", "reason", "edge"])
def test_projection_binds_declarations_selection_reasons_and_graph(saved, change, monkeypatch):
    def alter(summary, project, bom):
        if change == "scope":
            summary["include_dev"] = False
        elif change == "reason":
            project["inventory_reasons"].append("bun_platform_unmodeled")
        elif change == "edge":
            edge, = (item for item in bom["dependencies"] if item["ref"] == _ROOT)
            edge["dependsOn"].pop()
        else:
            key = {"lock": "input_sha256", "manifest": "manifest_sha256", "graph": "bun_graph_sha256"}[change]
            project[key] = "f" * 64

    _edit(saved, alter, rebind=False)
    _reject(saved, monkeypatch)


@pytest.mark.parametrize("changes", [
    {"provider": "pnpm"}, {"manifest": "package-lock.json"}, {"manifest_sha256": None},
    {"installed_tree_verified": True}, {"installed_tree_verified": 0}, {"inventory_reasons": []},
    {"completeness": "complete"}, {"update": "proposed"},
])
def test_inconsistent_project_claims_even_after_rebinding(saved, changes, monkeypatch):
    _edit(saved, lambda summary, project, bom: project.update(changes))
    _reject(saved, monkeypatch)


@pytest.mark.parametrize("change", ["wrong_type", "qualifier", "self", "back_to_root", "foreign", "upper", "short"])
def test_only_canonical_npm_identities_and_bun_edges_survive(saved, change, monkeypatch):
    def alter(summary, project, bom):
        component = bom["components"][0]
        old = component["bom-ref"]
        if change in ("wrong_type", "qualifier"):
            purl = component["purl"]
            component["purl"] = purl.replace("pkg:npm/", "pkg:pypi/") if change == "wrong_type" else purl + "?os=linux"
            project["packages"] = sorted(row["purl"] for row in bom["components"])
        elif change in ("self", "back_to_root"):
            edge, = (item for item in bom["dependencies"] if item["ref"] != _ROOT)
            edge["dependsOn"] = [edge["ref"] if change == "self" else _ROOT]
        else:
            new = {"foreign": "depreach:pnpm:" + "a" * 64, "upper": "depreach:bun:" + "A" * 64,
                   "short": "depreach:bun:" + "a" * 63}[change]
            component["bom-ref"] = new
            for edge in bom["dependencies"]:
                if edge["ref"] == old:
                    edge["ref"] = new
                edge["dependsOn"] = sorted(new if ref == old else ref for ref in edge["dependsOn"])

    _edit(saved, alter)
    _reject(saved, monkeypatch)
