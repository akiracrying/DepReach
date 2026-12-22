"""Check Maven and NuGet advice through the scanner, saved inventory and fix command."""
import hashlib
import sys

import pytest

import depreach
from scripts import ci, watch
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_resolved_exports import (
    _CLR_LEAF, _CLR_NEW, _CLR_PARENT, _JAVA_LEAF, _JAVA_PARENT,
    _assets, _jar, _private_data_absent, _tree,
)
from tests.test_fleet import offline
from tests.test_osv import interval, record


_CURRENT = {"Maven": "pkg:maven/org.example/codec@1.2.4", "NuGet": _CLR_NEW}
_PARENT = {"Maven": _JAVA_PARENT, "NuGet": _CLR_PARENT}
_MAKE = {"Maven": _tree, "NuGet": _assets}
_ADVISORY = {"Maven": "org.example:codec", "NuGet": "SAMPLE.codec"}


def _hint(ecosystem, fix="1.2.5", *, identifier="TEST-LEAF", parent=False):
    name = _ADVISORY[ecosystem].replace("codec", "gateway") if parent else _ADVISORY[ecosystem]
    return record(identifier, ecosystem=ecosystem, name=name,
                  ranges=[interval(("introduced", "0"), ("fixed", fix))])


def _scan(root, records):
    previous = snapshot(root)
    db = write(root.parent / "advisories.json", records)
    output = root.parent / "scan"
    assert ci.main([str(root), "--offline", "--advisories", str(db), "-o", str(output)]) == 0
    assert previous == snapshot(root)
    _private_data_absent(output, root)
    return output


def _actions(run):
    summary = read(run / "summary.json")
    project, = summary["projects"]
    assert not summary["applied"] and project["update"] == "not_requested"
    assert not list(run.rglob("proposal.json")) and not (run / "verification.json").exists()
    directory = run / project["artifacts"]
    plan = read(directory / "plan.json")
    assert plan["mode"] == "dry_run" and plan["candidate_source"] == "unverified_osv_fix_version"
    actions = {a["purl"]: a for a in plan["actions"]}
    assert actions and len(actions) == len(plan["actions"])
    findings = read(run / "findings.json")
    assert len(findings) == sum(len(a["advisories"]) for a in actions.values())
    for row in findings:
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        item = actions[row["purl"]]
        assert item["verification"] == "not_run" and "pin_preview" not in item
        assert sorted(x["component_ref"] for x in item["instances"]) == sorted(row["component_refs"])
    risks = read(directory / "open-risks.json")
    assert len(risks) == len(findings)
    for risk in risks:
        item = actions[risk["purl"]]
        assert risk["status"] == "open" and risk["plan_status"] == item["status"]
        assert risk["candidate_version"] == item["candidate_version"]
        assert (risk["fix_status"] == "candidate") == (item["status"] == "review_candidate")
    return actions


def _preview(monkeypatch, path):
    original = path.read_bytes()
    output = path.parent / "preview.json"
    monkeypatch.setattr(sys, "argv", ["depreach", "fix", "--dry-run", "-i", str(path), "-o", str(output)])
    assert depreach.main() == 0
    assert path.read_bytes() == original
    plan = read(output)
    assert plan["mode"] == "dry_run" and plan["report_sha256"] == hashlib.sha256(original).hexdigest()
    return {action["purl"]: action for action in plan["actions"]}


@pytest.mark.parametrize("ecosystem", _MAKE)
def test_direct_and_transitive_context_survives_cli_replay_and_watch(tmp_path, monkeypatch, ecosystem):
    root = tmp_path / "private-source"
    _MAKE[ecosystem](root, "1.2.4")
    parent, leaf = _PARENT[ecosystem], _CURRENT[ecosystem]
    gateway = _hint(ecosystem, "2.0.1", identifier="TEST-GATEWAY", parent=True)
    scan = _scan(root, [_hint(ecosystem), gateway])
    actions = _actions(scan)
    assert set(actions) == {parent, leaf}
    for key, relationship, candidate in ((parent, "direct", "2.0.1"), (leaf, "transitive", "1.2.5")):
        action = actions[key]
        assert action["status"] == "review_candidate" and action["candidate_version"] == candidate
        instances = action["instances"]
        assert all(i["relationship"] == relationship and i["root_dependency"] == parent for i in instances)
        if ecosystem == "Maven":
            instance, = instances
            assert instance["scope"] == ("compile" if key == parent else "runtime")
        else:
            assert sorted(i["target"] for i in instances) == ["net8.0", "net9.0", "net9.0/linux-x64"]
    before = snapshot(scan)
    root.rename(tmp_path / "retired")
    saved = write(tmp_path / "saved.json", read(scan / "findings.json"))
    assert _preview(monkeypatch, saved) == actions

    updated = write(tmp_path / "updated.json", [_hint(ecosystem, "1.2.6"), gateway])
    again = tmp_path / "again"
    assert watch.main([str(scan), "--offline", "--advisories", str(updated),
                       "--fail-on-event", "fix_hints_changed", "-o", str(again)]) == 1
    assert snapshot(scan) == before
    changed = _actions(again)
    assert changed[parent] == actions[parent] and changed[leaf]["instances"] == actions[leaf]["instances"]
    assert changed[leaf]["status"] == "review_candidate" and changed[leaf]["candidate_version"] == "1.2.6"
    replay = read(again / "watch.json")
    assert not replay["release_checks"]
    event, = replay["events"]
    assert event["kind"] == "fix_hints_changed" and event["purl"] == leaf
    _private_data_absent(again, root)


@pytest.mark.parametrize("ecosystem", _MAKE)
@pytest.mark.parametrize("fix", ["2", "1.3", "1.2.4.1", "1.2.5-RC1"])
def test_only_numeric_release_hints_are_for_review(tmp_path, ecosystem, fix):
    root = tmp_path / "private-source"
    _MAKE[ecosystem](root, "1.2.4")
    action = _actions(_scan(root, [_hint(ecosystem, fix)]))[_CURRENT[ecosystem]]
    if "RC" in fix:
        assert action["status"] == "no_version_evidence" and action["candidate_version"] is None
    else:
        assert action["status"] == "review_candidate" and action["candidate_version"] == fix


@pytest.mark.parametrize("ecosystem", _MAKE)
@pytest.mark.parametrize("conflict", ["same_advisory", "mixed_prerelease", "two_advisories", "missing_hint"])
def test_never_select_a_version_from_conflicting_or_incomplete_advice(tmp_path, ecosystem, conflict):
    root = tmp_path / "private-source"
    _MAKE[ecosystem](root, "1.2.4")
    records = [_hint(ecosystem)]
    if conflict in ("same_advisory", "mixed_prerelease"):
        other = "1.2.6" if conflict == "same_advisory" else "1.2.5-RC1"
        records[0]["affected"][0]["ranges"].append(interval(("introduced", "0"), ("fixed", other)))
    elif conflict == "two_advisories":
        records.append(_hint(ecosystem, "1.2.6", identifier="TEST-SECOND"))
    else:
        records.append(record("TEST-SECOND", ecosystem=ecosystem, name=_ADVISORY[ecosystem], versions=["1.2.4"]))
    item = _actions(_scan(root, records))[_CURRENT[ecosystem]]
    assert item["status"] == ("no_version_evidence" if conflict == "missing_hint" else "conflicting_versions")
    assert len(item["advisories"]) == len(records) and item["candidate_version"] is None


@pytest.mark.parametrize(("ecosystem", "target"), [
    ("Maven", "codec/1.2.4"), ("NuGet", "Sample.Codec/1.2.4"),
    ("NuGet", "sample.CODEC/1.2.4"), ("NuGet", "sample.CODEC/1.2.4.0"),
])
def test_another_finding_on_the_proposed_version_blocks_that_hint(tmp_path, ecosystem, target):
    root = tmp_path / "private-source"
    path = _MAKE[ecosystem](root)
    data = read(path)
    if ecosystem == "Maven":
        data["children"].append(_jar(*target.split("/")))
    else:
        for entries in (data["libraries"], data["targets"]["net9.0"], data["targets"]["net9.0/linux-x64"]):
            entries[target] = entries.pop("Sample.Codec/1.2.4")
    write(path, data)
    second = record("TEST-TARGET", ecosystem=ecosystem, name=_ADVISORY[ecosystem], versions=["1.2.4"])
    actions = _actions(_scan(root, [_hint(ecosystem, "1.2.4"), second]))
    current = actions[_JAVA_LEAF if ecosystem == "Maven" else _CLR_LEAF]
    assert len(actions) == 2 and current["status"] == "candidate_has_findings"
    assert all(item["candidate_version"] is None for item in actions.values())


@pytest.mark.parametrize("ecosystem", _MAKE)
def test_unconnected_export_nodes_never_gain_a_root_dependency(tmp_path, ecosystem):
    root = tmp_path / "private-source"
    path = _MAKE[ecosystem](root)
    data = read(path)
    if ecosystem == "Maven":
        data["children"][0]["version"] = "2.0.0-SNAPSHOT"
    else:
        data["targets"]["net8.0"]["Sample.Gateway/2.0.0"].pop("dependencies")
    write(path, data)
    scan = _scan(root, [_hint(ecosystem, "1.2.4")])
    row, = read(scan / "findings.json")
    route, = row["dependency_paths"]
    assert route["status"] == "unknown" and not route["steps"]
    action = _actions(scan)[row["purl"]]
    assert action["candidate_version"] == "1.2.4"
    assert action["instances"] == [{"component_ref": route["component_ref"], "relationship": "unknown"}]


@pytest.mark.parametrize("ecosystem", _MAKE)
def test_declarations_and_legacy_locks_do_not_gain_the_context_of_a_build_export(tmp_path, ecosystem):
    root = tmp_path / "private-source"
    root.mkdir()
    if ecosystem == "Maven":
        (root / "pom.xml").write_bytes(b"""<project><dependencies><dependency>
          <groupId>org.example</groupId><artifactId>codec</artifactId><version>[1.2.4]</version>
        </dependency></dependencies></project>""")
    else:
        write(root / "packages.lock.json", {"version": 2, "dependencies": {"net8.0": {
            "Sample.Codec": {"type": "Direct", "requested": "[1.2.4]", "resolved": "1.2.4"}}}})
    scan = _scan(root, [_hint(ecosystem)])
    row, = read(scan / "findings.json")
    route, = row["dependency_paths"]
    assert route["status"] == "resolved"
    action = _actions(scan)[_CURRENT[ecosystem]]
    assert action["candidate_version"] == "1.2.5"
    assert action["instances"] == [{"component_ref": route["component_ref"], "relationship": "unknown"}]


@pytest.mark.parametrize("ecosystem", _MAKE)
@pytest.mark.parametrize("case", ["missing_context", "different_context", "broken_chain", "stale_version",
                                  "other_reference"])
def test_fix_does_not_infer_a_parent_from_stale_path_data(tmp_path, monkeypatch, ecosystem, case):
    root = tmp_path / "private-source"
    _MAKE[ecosystem](root, "1.2.4")
    scan = _scan(root, [_hint(ecosystem)])
    finding, = read(scan / "findings.json")
    route = finding["dependency_paths"][0]
    ref = route["component_ref"]
    if case == "missing_context":
        route.pop("scope" if ecosystem == "Maven" else "target")
    elif case == "different_context":
        if ecosystem == "Maven":
            route["scope"] = "compile"
        else:
            route["target"] = "net7.0"
    elif case == "broken_chain":
        route["steps"][-1]["from"] = "depreach:root"
    elif case == "stale_version":
        route["steps"][-1]["purl"] = finding["purl"].replace("1.2.4", "1.2.3")
    else:
        route["component_ref"] = route["steps"][0]["to"]
    action = _preview(monkeypatch, write(tmp_path / "stale.json", [finding]))[finding["purl"]]
    assert action["candidate_version"] == "1.2.5" and action["verification"] == "not_run"
    contexts = {item["component_ref"]: item for item in action["instances"]}
    assert contexts.keys() == set(finding["component_refs"])
    assert contexts.pop(ref) == {"component_ref": ref, "relationship": "unknown"}
    if case == "other_reference":
        # A foreign path in this finding invalidates the association for the entire row.
        assert all(item == {"component_ref": key, "relationship": "unknown"} for key, item in contexts.items())
    else:
        assert all(item["root_dependency"] == _PARENT[ecosystem] for item in contexts.values())
