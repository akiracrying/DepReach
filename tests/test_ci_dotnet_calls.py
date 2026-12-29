"""Verify IL result scoping, failure policy and the saved evidence boundary."""
from copy import deepcopy
import json

import pytest

from scripts import ci, nuget_assets, watch
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories
from tests.test_dotnet_capture import _fixture, _seal
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _prepare(tmp_path, assets, il, review, advisories=None):
    root = tmp_path / "inventory"
    root.mkdir()
    _seal(assets, il, review)
    (root / "project.assets.json").write_bytes(json.dumps(assets).encode())
    capture = tmp_path / "private-capture.json"
    capture.write_bytes(json.dumps(il).encode())
    catalog = write(tmp_path / "review.json", review)
    db = write(tmp_path / "db.json", _advisories() if advisories is None else advisories)
    return [str(root), "--offline", "--advisories", str(db), "--dotnet-il", str(capture),
            "--dotnet-reviewed-targets", str(catalog), "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("target", ["net8.0", "net8.0/linux-x64", "net9.0"])
def test_witness_only_names_the_selected_target_with_the_same_version_across_frameworks(tmp_path, target):
    assets, il, review = _fixture()
    frameworks = assets["project"]["frameworks"]
    frameworks["net9.0"] = deepcopy(frameworks["net8.0"])
    for other in ("net8.0/linux-x64", "net9.0"):
        assets["targets"][other] = deepcopy(assets["targets"]["net8.0"])
    il["target"] = review["target"] = target
    args = _prepare(tmp_path, assets, il, review)
    assert ci.main([*args, "--fail-on", "any", "--require-complete"]) == 1
    out = tmp_path / "out"
    project, = read(out / "summary.json")["projects"]
    assert project["dotnet_calls"]["target"] == target
    assert project["dotnet_calls"]["counts"] == {"reachable": 1}
    assert project["completeness"] == "complete"
    row, = read(out / "findings.json")
    assert len(set(row["component_refs"])) == 3 and row["reachability"]["is_reachable"] is None
    data = row["dotnet_call_evidence"]
    witness, = data["witnesses"]
    assert data["target"] == witness["target"] == target
    assert witness["component_ref"] == nuget_assets.component_ref(target, "sample.codec", "1.2.3")
    assert [s["offset"] for s in witness["steps"]] == [0, 1, None]
    assert [s["mvid"] for s in witness["steps"]] == [a["mvid"] for a in il["assemblies"]]
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dotnet_call_evidence"] == data and "codeFlows" not in result
    page = (out / "index.html").read_text(encoding="utf-8")
    assert ".NET static call review" in page and "static Void(Int32)" in page
    assert "IL_0000" in page and "IL_0001" in page and target in page
    assert "0x06000001" in page and "Lib.Codec.Encode" in page
    assert ".NET static call review" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private-capture" not in path.read_bytes()
            assert b"lib/net8.0/" not in path.read_bytes()
    # Replay the GitLab brief on the trusted offline report. The generated job does not supply IL.
    from scripts import sca_brief
    from tests.test_ci_explain import snapshot

    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["paths"] == []
    assert data["runtime_proven"] is project["dotnet_calls"]["runtime_proven"] is False
    original = snapshot(out)
    assert sca_brief.main([str(out)]) == 0
    brief = read(out / "sca-brief.json")
    assert brief["scan_exit_code"] == 1 and read(out / "summary.json")["policy"]["triggered"] is True
    assert brief["counts"]["affected_instances"] == 3 and brief["counts"]["inconclusive"] == 2
    assert len(brief["entries"]) == 3 and brief["omitted"] == 0
    by_ref = {entry["component_ref"]: entry for entry in brief["entries"]}
    assert set(by_ref) == set(row["component_refs"])
    for framework in assets["targets"]:
        ref = nuget_assets.component_ref(framework, "sample.codec", "1.2.3")
        entry = by_ref[ref]
        assert entry["purl"] == row["purl"] and entry["advisory"] == witness["advisory"]
        assert entry["status"] == ("reachable" if framework == target else "unknown")
        assert entry["is_reachable"] is (True if framework == target else None)
        assert entry["runtime_proven"] is False
    assert all(path.read_bytes() == raw for path, raw in original.items())
    fresh = tmp_path / "fresh"
    assert watch.main([str(out), "--offline", "--advisories", str(tmp_path / "db.json"), "-o", str(fresh)]) == 0
    assert "dotnet_calls" not in read(fresh / "summary.json")["projects"][0]
    assert "dotnet_call_evidence" not in read(fresh / "findings.json")[0]


@pytest.mark.parametrize("case,status", [
    ("unreviewed", "unsupported"), ("disconnected", "no_path_found"), ("indirect", "unknown"),
    ("loop", "reachable"), ("alias", "reachable"), ("mixed", "reachable"),
])
def test_review_does_not_override_open_risk_or_reachability(tmp_path, case, status):
    assets, il, review = _fixture()
    advisories = _advisories()
    app, bridge, _ = il["assemblies"]
    main = app["methods"][0]
    if case in ("unreviewed", "alias"):
        review["targets"][0]["advisory"] = "CVE-2025-12345"
        if case == "alias":
            advisories[-1]["aliases"] = ["CVE-2025-12345"]
    if case in ("disconnected", "indirect"):
        main["calls"].clear()
        bridge["methods"][0]["gaps"].append("reflection")
    if case in ("indirect", "mixed"):
        main["gaps"].append("indirect_call")
    if case == "loop":
        main["calls"].append({"assembly": app["id"], "owner": main["owner"], "name": main["name"],
                              "signature": main["signature"], "opcode": "call", "offset": 6})
    argv = _prepare(tmp_path, assets, il, review, advisories)
    expected = 3 if case in {"indirect", "mixed", "unreviewed"} else 1
    assert ci.main([*argv, "--fail-on", "any", "--require-complete"]) == expected
    out = tmp_path / "out"
    row, = read(out / "findings.json")
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and row["reachability"]["status"] == "unsupported"
    proof = row["dotnet_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert bool(proof["witnesses"]) == (status == "reachable")
    if case == "disconnected":
        assert proof["reasons"] == []


@pytest.mark.parametrize("case", ["changed", "duplicate", "inside", "missing", "extra_input"])
def test_refuse_mutated_or_misplaced_il_inputs(tmp_path, monkeypatch, case):
    argv = _prepare(tmp_path, *_fixture())
    capture = tmp_path / "private-capture.json"
    if case == "changed":
        original = ci._matches

        def changed(*a, **kw):
            capture.write_bytes(capture.read_bytes() + b" ")
            return original(*a, **kw)

        monkeypatch.setattr(ci, "_matches", changed)
    elif case == "duplicate":
        catalog = tmp_path / "review.json"
        catalog.write_bytes(b'{"target":"net8.0",' + catalog.read_bytes()[1:])
    elif case == "inside":
        other = tmp_path / "inventory" / capture.name
        other.write_bytes(capture.read_bytes())
        argv[argv.index(str(capture))] = str(other)
    elif case == "missing":
        argv[argv.index(str(capture))] = str(tmp_path / "absent.json")
    elif case == "extra_input":
        (tmp_path / "inventory" / "go.mod").write_bytes(b"module example.org/app\n")
    assert ci.main(argv) == 4
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    assert summary["errors"] and summary["findings"] == 0
    assert all(b"Lib.Codec" not in path.read_bytes() for path in out.rglob("*") if path.is_file())


@pytest.mark.parametrize("flags", [
    ["--dotnet-il", "il"], ["--dotnet-reviewed-targets", "approval"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--go-calls", "capture"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--jvm-jars", "jars"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--dotnet-il", "second"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--apply"],
])
def test_require_dedicated_single_revision_flags(flags):
    with pytest.raises(SystemExit) as exc:
        ci.main(flags)
    assert exc.value.code == 2


def _three_targets(case, target, *, reverse=False):
    assets, il, review = _fixture()
    frameworks = ("net8.0", "net9.0", "net10.0")
    for framework in frameworks[1:]:
        assets["project"]["frameworks"][framework] = deepcopy(assets["project"]["frameworks"]["net8.0"])
        assets["targets"][framework] = deepcopy(assets["targets"]["net8.0"])
    if reverse:
        assets["targets"] = dict(reversed(assets["targets"].items()))
    main = il["assemblies"][0]["methods"][0]
    main["calls"].clear()
    if case == "indirect":
        main["gaps"].append("indirect_call")
    if case == "unmatched":
        review["targets"][0]["advisory"] = "TEST-OTHER"
    if target:
        il["target"] = review["target"] = target
    return assets, il, review


# Independent expectations for all three framework identities, including the inventory-only control.
@pytest.mark.parametrize("target", [None, "net8.0"])
def test_brief_keeps_disconnected_il_local_to_the_reviewed_installation(tmp_path, target):
    from scripts import sca_brief
    from tests.test_ci_explain import snapshot

    assets, il, review = _three_targets("disconnected", target)
    frameworks = tuple(assets["targets"])
    args = _prepare(tmp_path, assets, il, review)
    if not target:
        args = args[:args.index("--dotnet-il")] + args[args.index("-o"):]
    assert ci.main([*args, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    if target:
        proof = row["dotnet_call_evidence"]
        assert proof["target"] == target and proof["status"] == "no_path_found"
        assert not proof["witnesses"] and proof["runtime_proven"] is False
    else:
        assert "dotnet_call_evidence" not in row
    saved = snapshot(out)
    assert sca_brief.main([str(out), "--calls-root", str(tmp_path / "inventory"), "--calls-revision", "a" * 40]) == 0
    brief = read(out / "sca-brief.json")
    sca_brief._validate_decision(brief)
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert len(brief["entries"]) == 3 and not brief["omitted"]
    assert all(entry["runtime_proven"] is False for entry in brief["entries"])
    assert all(path.read_bytes() == raw for path, raw in saved.items())
    by_ref = {entry["component_ref"]: entry for entry in brief["entries"]}
    expected = {}
    observed = {}
    for framework in frameworks:
        ref = nuget_assets.component_ref(framework, "sample.codec", "1.2.3")
        expected[framework] = (("no_path_found", False) if target == framework
                               else ("unknown" if target else "unsupported", None))
        observed[framework] = (by_ref[ref]["status"], by_ref[ref]["is_reachable"])
    assert observed == expected
    assert brief["counts"]["inconclusive"] == (2 if target else 3)
    summary = read(out / "summary.json")
    assert brief["advisory_only"] is True and brief["coverage"] == summary["coverage"] == "complete_for_inputs"
    assert brief["scan_exit_code"] == summary["exit_code"] == 1 and summary["policy"]["triggered"] is True
    assert brief["counts"]["affected_instances"] == brief["counts"]["check_upstream"] == 3
    markdown = (out / "sca-brief.md").read_text(encoding="utf-8")
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    assert f'Unknown or unsupported call checks \u00b7 **{brief["counts"]["inconclusive"]}**' in markdown
    assert ("only the reviewed .NET target" in markdown) is bool(target)
    assert all(value not in markdown for value in (*frameworks, *by_ref, row["purl"]))
    assert "Policy triggered" in page and "Scan exit 1" in page
    cards = [part.split("</article>", 1)[0] for part in page.split("<article>")[1:]]
    assert len(cards) == 3
    for ref, item in by_ref.items():
        card, = [part for part in cards if ref in part]
        assert f'Target review \u00b7 {item["status"]}</p>' in card
        assert item["advisory"] == row["cve"] and item["advisory"] in card
        assert item["purl"] == row["purl"] and row["purl"] in card
        if target:
            assert f"The negative IL result covers only <code>{target}</code>" in card
            assert "Other targets remain inconclusive." in card
        else:
            assert "negative IL result" not in card
    if target:
        assert all(entry["dotnet_review_target"] == target for entry in brief["entries"])
        assert sca_brief.next_step(brief) == sca_brief.NEXT_STEPS["inconclusive"]
        stale = deepcopy(brief)
        stale["entries"][0]["dotnet_review_target"] = "net9.0"
        assert sca_brief.next_step(stale) == sca_brief._UNAVAILABLE
        missing = deepcopy(brief)
        selected = next(entry for entry in missing["entries"] if entry["status"] == "no_path_found")
        del selected["dotnet_review_target"]
        assert sca_brief.next_step(missing) == sca_brief._UNAVAILABLE
        legacy = deepcopy(brief)
        for entry in legacy["entries"]:
            del entry["dotnet_review_target"]
            entry.update(status="no_path_found", is_reachable=False)
        legacy["counts"]["inconclusive"] = 0
        assert sca_brief.next_step(legacy) == sca_brief.NEXT_STEPS["inconclusive"]
    else:
        assert all("dotnet_review_target" not in entry for entry in brief["entries"])


@pytest.mark.parametrize("case,status", [  # Each target order must preserve the same review scope.
    ("disconnected", "no_path_found"), ("indirect", "unknown"), ("unmatched", "unsupported"),
])
@pytest.mark.parametrize("reverse", [False, True])
def test_review_scope_is_independent_of_restore_order(tmp_path, case, status, reverse):
    from scripts import sca_brief

    target = "net10.0"
    assets, il, review = _three_targets(case, target, reverse=reverse)
    assert ci.main([*_prepare(tmp_path, assets, il, review), "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    assert sca_brief.main([str(out)]) == 0
    brief = read(out / "sca-brief.json")
    sca_brief._validate_decision(brief)
    entries = {item["component_ref"]: item for item in brief["entries"]}
    assert len(entries) == 3 and brief["scan_exit_code"] == 1
    for framework in assets["targets"]:
        item = entries[nuget_assets.component_ref(framework, "sample.codec", "1.2.3")]
        negative = status == "no_path_found" and framework == target
        assert item["status"] == (status if framework == target or status == "unsupported" else "unknown")
        assert item["is_reachable"] is (False if negative else None)
        assert item["runtime_proven"] is False
    assert brief["counts"]["inconclusive"] == (2 if status == "no_path_found" else 3)


@pytest.mark.parametrize("case", ["missing", "stale", "unbound"])
def test_negative_review_with_invalid_saved_target_has_no_brief(tmp_path, case):
    from scripts import sca_brief
    from tests.test_ci_explain import snapshot

    assert ci.main([*_prepare(tmp_path, *_three_targets("disconnected", "net8.0")), "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    stats = summary["projects"][0]["dotnet_calls"]
    if case == "missing":
        del stats["target"]
    else:
        stats["target"] = "net9.0" if case == "stale" else "net11.0"
    if case == "unbound":
        import hashlib
        rows = read(out / "findings.json")
        rows[0]["dotnet_call_evidence"]["target"] = stats["target"]
        write(out / "project-0001/findings.json", rows)
        rollup = write(out / "findings.json", rows)
        summary["findings_sha256"] = hashlib.sha256(rollup.read_bytes()).hexdigest()
    write(out / "summary.json", summary)
    before = snapshot(out)
    assert sca_brief.main([str(out)]) == 4
    assert snapshot(out) == before and not list(out.glob("sca-brief.*"))


@pytest.mark.parametrize("invented_safety", [False, True])
def test_dependency_advice_never_extrapolates_the_il_result(tmp_path, monkeypatch, invented_safety):
    from scripts import ci_explain, sca_brief
    from tests.test_ci_explain import mock_provider, snapshot

    args = _prepare(tmp_path, *_three_targets("disconnected", "net8.0"))
    assert ci.main([*args, "--fail-on", "any"]) == 1
    report = tmp_path / "out"
    assert sca_brief.main([str(report)]) == 0
    before = snapshot(report)
    answer = dict(focus="check_each_instance", evidence_ids=["e1", "e2", "e3"], next_steps=["monitor_fix_hints"])
    if invented_safety:
        answer["summary"] = "All copies are safe"
    calls = mock_provider(monkeypatch, "openai", answer)
    for scope in ("reachability", "dependencies"):
        output, page = tmp_path / (scope + ".json"), tmp_path / (scope + ".html")
        assert ci_explain.main([str(report), "--scope", scope, "--provider", "openai", "--model", "example-model",
                                "--output", str(output), "--html", str(page)]) == 0
        data = read(output)
        assert data["scan_exit_code"] == 1 and data["scan_unchanged"] is data["advisory_only"] is True
        if scope == "reachability":
            assert not calls and not data["entries"] and data["status"] == "partial"
            assert data["omitted"] == {"unreviewed_finding": 1}
        else:
            body, = calls
            entry, = data["entries"]
            packet = json.loads(body["input"])
            assert packet == {"scope": "dependency_paths_only", "includes_code": False, "evidence": [
                dict(id="e1", kind="dependency_paths", value=dict(
                    instances=3, direct=0, transitive=3, unknown=0, max_depth=2, alternate_parents=False)),
                dict(id="e2", kind="remediation_signals", value=dict(
                    fix_hints=0, inventory_complete=True, lookup_complete=True)),
                dict(id="e3", kind="dependency_limits", value=dict(runtime_verified=False, fix_verified=False)),
            ]}
            assert entry["evidence"] == packet["evidence"]
            if invented_safety:
                assert entry["status"] == "error" and "opinion" not in entry
            else:
                assert "Runtime exposure remains unverified" in entry["opinion"]["summary"]
                assert "Trace each copy separately" in page.read_text(encoding="utf-8")
        exposed = json.dumps(calls) + json.dumps(data) + page.read_text(encoding="utf-8")
        assert all(value not in exposed for value in (
            "net8.0", "net9.0", "net10.0", "no_path_found", "depreach:nuget-assets:", "Sample.Codec",
            "Lib.Gateway", "Demo.Program", "TEST-CLR", "project.assets.json", "All copies are safe",
        ))
        assert snapshot(report) == before
