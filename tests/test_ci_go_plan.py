"""A suggested version is a review lead. Go package inputs remain read only."""
import json

import pytest

from scripts import ai_review, ci, ci_explain, watch
from tests import test_ci_go_list as go
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_go_list import offline as offline


_FIX = "v1.2.4"


def _hint(version="1.2.4", *, identifier="TEST-GO-1"):
    record = go._advisory(interval=True)
    record["id"] = identifier
    record["affected"][0]["ranges"][0]["events"][-1] = {"fixed": version}
    return record


def _scan(root, records, *, expected=0, flags=()):
    before = snapshot(root)
    output = root.parent / "scan"
    source = []
    if records is not None:
        source = ["--advisories", str(write(root.parent / "advisories.json", records))]
    code = ci.main([str(root), "--offline", *source, *flags, "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == expected and not summary["errors"]
    assert not summary["applied"] and snapshot(root) == before
    assert all(project["update"] == "not_requested" for project in summary["projects"])
    assert not list(output.rglob("proposal.json")) and not (output / "verification.json").exists()
    for row in read(output / "findings.json"):
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    return output


def _action(output, *, status="review_candidate", count=1, version=_FIX):
    folder = output / "project-0001"
    plan = read(folder / "plan.json")
    assert plan["mode"] == "dry_run"
    action, = plan["actions"]
    assert action["purl"] == go._LEAF and action["status"] == status and action["verification"] == "not_run"
    assert len(action["advisories"]) == count and "pin_preview" not in action
    candidate = version if status == "review_candidate" else None
    assert action["candidate_version"] == candidate
    risks = read(folder / "open-risks.json")
    assert len(risks) == count
    for risk in risks:
        assert risk["status"] == "open" and risk["plan_status"] == status and risk["purl"] == go._LEAF
        assert risk["candidate_version"] == candidate
        assert (risk["fix_status"] == "candidate") == (candidate is not None)
    return action


@pytest.mark.parametrize("source", ["osv", "vdb"])
@pytest.mark.parametrize("hint", ["1.2.4", "v1.2.4"])
def test_offline_hints_normalize_without_invoking_a_resolver(tmp_path, monkeypatch, source, hint):
    root = tmp_path / "source"
    go._save(root, go._records())
    queries = []
    if source == "vdb":
        from scripts import composition_analysis as analysis, update_db

        def lookup(purl, *, with_data):
            assert with_data
            queries.append(purl)
            if purl != go._LEAF:
                return []
            return [{"cve_id": "TEST-GO-1", "source_data": {}, "fix_version": hint,
                     "purl_prefix": "pkg:golang/example.org/leaf"}]

        monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
        monkeypatch.setattr(analysis, "search_by_any", lookup)
        monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    output = _scan(root, [_hint(hint)] if source == "osv" else None, flags=("--fail-on", "any"), expected=1)
    assert queries == ([go._BRIDGE, go._LEAF] if source == "vdb" else [])
    action = _action(output)
    assert action["advisories"][0][source + "_fix_versions"] == [_FIX]
    instance, = action["instances"]
    assert instance["component_ref"] == go._ref(go._CODEC) and instance["relationship"] == "transitive"
    assert instance["root_dependency"] == go._BRIDGE and instance["declaration_group"] == "imports"
    assert instance["partial"] is True
    go._private_data_absent(output)


@pytest.mark.parametrize("records,status", [
    ([_hint(), _hint("1.2.5", identifier="TEST-GO-2")], "conflicting_versions"),
    ([go._advisory(), _hint(identifier="TEST-GO-2")], "no_version_evidence"),
    ([_hint("v2.0.0")], "no_version_evidence"),
    ([_hint("1.2.4-rc.1")], "no_version_evidence"),
    ([_hint("1.2.4-0.20250101020304-abcdef123456")], "no_version_evidence"),
])
def test_no_candidate_for_ambiguous_evidence_or_branch_changes(tmp_path, records, status):
    root = tmp_path / "source"
    go._save(root, go._records())
    _action(_scan(root, records), status=status, count=len(records))


def test_two_fixes_on_one_advisory_do_not_pick_the_lower_branch(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    advisory = _hint()
    advisory["affected"][0]["ranges"].extend(_hint("1.2.6")["affected"][0]["ranges"])
    _action(_scan(root, [advisory]), status="conflicting_versions")


@pytest.mark.parametrize("target", ["1.2.4", "v1.2.4"])
def test_sbom_finding_on_the_target_release_blocks_the_hint_with_either_version_spelling(tmp_path, target):
    root = tmp_path / "source"
    purl = "pkg:golang/example.org/leaf@" + target
    write(root / "mixed.cdx.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "root"}},
        "components": [{"type": "library", "name": "leaf", "purl": pkg, "bom-ref": ref}
                       for ref, pkg in (("current", go._LEAF), ("target", purl))],
        "dependencies": [{"ref": "root", "dependsOn": ["current", "target"]},
                         {"ref": "current", "dependsOn": []}, {"ref": "target", "dependsOn": []}],
    })
    other = go._advisory()
    other["id"] = "TEST-GO-2"
    other["affected"][0]["versions"] = ["1.2.4"]
    output = _scan(root, [_hint(), other])
    folder = output / "project-0001"
    actions = {a["purl"]: a for a in read(folder / "plan.json")["actions"]}
    assert actions.keys() == {go._LEAF, purl}
    assert actions[go._LEAF]["status"] == "candidate_has_findings"
    assert all(a["candidate_version"] is None for a in actions.values())
    risks = read(folder / "open-risks.json")
    assert len(risks) == 2 and all(r["status"] == "open" and r["candidate_version"] is None for r in risks)


def test_two_packages_within_the_same_direct_module_keep_both_references(tmp_path):
    root = tmp_path / "source"
    go._save(root, [
        go._package(go._APP, [go._PUBLIC], root=True),
        go._package(go._PUBLIC, [go._CODEC], version="v1.2.3"),
        go._package(go._CODEC, version="v1.2.3"),
    ])
    output = _scan(root, [_hint(), _hint(_FIX, identifier="TEST-GO-2")])
    action = _action(output, count=2)
    assert [row["component_ref"] for row in action["instances"]] == [go._ref(go._CODEC), go._ref(go._PUBLIC)]
    for instance in action["instances"]:
        assert instance["relationship"] == "direct" and instance["root_dependency"] == go._LEAF


def test_watch_reassesses_the_same_saved_imports_when_a_fix_hint_appears(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    previous = _scan(root, [go._advisory()])
    original = _action(previous, status="no_version_evidence")
    root.rename(tmp_path / "retired-source")
    before = snapshot(previous)
    updated = write(tmp_path / "new-advisories.json", [_hint()])
    output = tmp_path / "again"
    assert watch.main([str(previous), "--offline", "--advisories", str(updated),
                       "--fail-on-event", "fix_hints_changed", "-o", str(output)]) == 1
    assert snapshot(previous) == before
    assert _action(output)["instances"] == original["instances"]
    assert go._paths(output) == go._paths(previous)
    report = read(output / "watch.json")
    event, = report["events"]
    assert event["kind"] == "fix_hints_changed" and not report["release_checks"]
    assert not read(output / "summary.json")["applied"]


@pytest.mark.parametrize("before,after", [("1.2.4", "v1.2.4"), ("v1.2.4", "1.2.4")])
def test_watch_compares_go_release_versions_independently_of_the_v_prefix(tmp_path, before, after):
    root = tmp_path / "source"
    go._save(root, go._records())
    first = _scan(root, [_hint(before)])
    root.rename(tmp_path / "retired-source")

    def recheck(previous, name, hint, expected):
        stored = snapshot(previous)
        db = write(tmp_path / "latest.json", [_hint(hint)])
        out = tmp_path / name
        assert watch.main([str(previous), "--offline", "--advisories", str(db),
                           "--fail-on-event", "fix_hints_changed", "-o", str(out)]) == expected
        assert snapshot(previous) == stored
        return out, read(out / "watch.json")["events"]

    same, events = recheck(first, "same", after, 0)
    assert not events and _action(first) == _action(same)
    updated, events = recheck(same, "updated", "v1.2.5", 1)
    event, = events
    assert event["kind"] == "fix_hints_changed"
    assert event["previous_fix_hints"] == ["v1.2.4"] and event["fix_hints"] == ["v1.2.5"]
    _action(updated, version="v1.2.5")


@pytest.mark.parametrize("provider,relationship", [
    ("go-list", "transitive"), ("gomod", "direct"), ("gomod", "unknown"),
])
def test_explain_preview_reports_versions_and_relationship_without_module_names(tmp_path, monkeypatch,
                                                                               provider, relationship):
    root = tmp_path / "source"
    if provider == "go-list":
        go._save(root, go._records())
    else:
        root.mkdir()
        suffix = " // indirect" if relationship == "unknown" else ""
        (root / "go.mod").write_text(f"module {go._APP}\n\ngo 1.22\nrequire example.org/leaf v1.2.3{suffix}\n",
                                     encoding="utf-8")
    output = _scan(root, [_hint()])
    instance, = _action(output)["instances"]
    assert instance["relationship"] == relationship
    if relationship == "unknown":
        assert "root_dependency" not in instance
    elif provider == "gomod":
        assert instance["declaration_group"] == "require" and instance["root_dependency"] == go._LEAF
    before = snapshot(output)
    monkeypatch.delenv(ai_review.PROVIDERS["openai"][1], raising=False)
    target = tmp_path / "explanation.json"
    assert ci_explain.main([str(output), "--dry-run", "--provider", "openai", "--model", "example-model",
                            "--output", str(target)]) == 0
    assert snapshot(output) == before
    report = read(target)
    assert report["status"] == "preview" and not report["includes_code"] and report["scan_unchanged"]
    entry, = report["entries"]
    packet = json.loads(entry["body"]["input"])
    assert packet["evidence"] == entry["evidence"] and packet["includes_code"] is False
    facts = {row["kind"]: row["value"] for row in packet["evidence"]}
    assert facts["candidate"]["ecosystem"] == "golang"
    assert facts["candidate"]["installed_version"] == "v1.2.3" and facts["candidate"]["candidate_version"] == _FIX
    assert facts["inventory"]["provider"] == provider and facts["inventory"][relationship] == 1
    for value in (go._SECRET, "example.org", "TEST-GO-1", "pkg:golang/", "go-import:", go._FILE, "go.mod", str(root)):
        assert value not in json.dumps(report)
