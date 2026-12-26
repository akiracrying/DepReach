"""Use authored mobile builds with two actual targets to exercise ranking end to end."""
import json
from pathlib import Path

import pytest

from scripts import ci, shadow_provider
from tests import test_ci_dart_calls as dart, test_ci_swift_calls as swift
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite
from tests.test_watch import rewrite_bom


def _saved(root, language):
    """Review both gateway and leaf in the same scan, before masking their identities."""
    argv = (dart if language == "dart" else swift)._prepare(root)
    review = read(root / "review.json")
    db = read(root / "osv.json")
    if language == "dart":
        middle = read(root / "calls.json")["units"][1]
        helper, = middle["functions"]
        target = {key: middle[key] for key in ("uri", "sha256", "purl")}
        target.update(symbol=helper["symbol"], offset=helper["offset"])
        extra = record("Pub", "gateway")
    else:
        target = {"module": "Gateway", "symbol": swift._HELPER, "purl": swift._GATEWAY}
        extra = record("SwiftURL", "https://github.com/Team/Gateway", "2.0.0")
    review["targets"].append(dict(target, advisory="TEST-private-gateway"))
    write(root / "review.json", review)
    write(root / "osv.json", [*db, dict(extra, id="TEST-private-gateway")])
    assert ci.main(argv) == 1
    run = Path(argv[-1])
    rows = read(run / "findings.json")
    assert len(rows) == 2 and all(r[language + "_call_evidence"]["status"] == "reachable" for r in rows)
    return run


@pytest.fixture(params=["dart", "swift"])
def saved(tmp_path, request, no_credentials):
    return request.param, _saved(tmp_path, request.param)


@pytest.mark.parametrize("case", ["reverse", "abstain", "wrong_copy", "fabricated", "replay", "timeout", "verdict"])
def test_mobile_review_orders_keep_the_original_gate(saved, monkeypatch, capsys, case):
    language, run = saved
    preview = _rank(run, monkeypatch, capsys, "preview")
    assert preview["requests"] == 0 and preview["status"] == "preview"
    packet = _packet(preview["body"], preview["candidates"])
    assert [c["features"] for c in packet["candidates"]] == [
        {"language": language, "path_status": "witnessed", "depth": depth,
         "test_status": "absent", "duplicates": False, "gaps": True} for depth in (2, 3)]
    calls = _provider(monkeypatch, case)
    result = _rank(run, monkeypatch, capsys, "result", *_LIVE)
    outbound, = calls
    assert _packet(outbound, preview["candidates"])["candidates"] == packet["candidates"]
    assert result["requests"] == 1 and result["scan_exit_code"] == 1
    assert result["input_sha256"] == preview["input_sha256"]
    assert result["status"] == {"reverse": "completed", "abstain": "abstained"}.get(case, "error")
    if case == "reverse":
        assert result["proposed_order"] == ["c2", "c1"]
    page = (run.parent / "result.html").read_text(encoding="utf-8")
    for secret in ("Gateway", "TEST-private-gateway", "codec", "ExampleKit", "3.14.5", "14.8.0",
                   "github.com", ".dart", ".sil", "pkg:", "encode", "1.2.3", "$s7Gateway"):
        assert secret not in json.dumps(outbound) + page


@pytest.mark.parametrize("change", ["catalog", "policy", "count", "checks", "source", "approval", "inventory",
                                    "path", "gaps", "missing", "extra", "type", "alias", "runtime", "advisory",
                                    "records", "unmatched", "range", "other_id", "risk", "origin",
                                    "depth", "withdrawn"])
def test_entire_report_is_validated_even_after_candidate_limit(saved, tmp_path, change, monkeypatch):
    language, run = saved
    summary = read(run / "summary.json")
    project, = summary["projects"]
    rows = read(run / "findings.json")
    row = rows[-1]
    build = "pub_build" if language == "dart" else "swift_build"
    data = row[language + "_call_evidence"]
    extra = []
    if change == "catalog":
        extra = ["--catalog", str(tmp_path / "review.json")]
    elif change == "policy":
        summary["exit_code"] = 0
    elif change == "count":
        project["instances"] = float(project["instances"])
    elif change == "checks":
        project["versions_checked"] = summary["versions_checked"] = 0
    elif change == "source":
        row["source"] = "vdb"
    elif change == "records":
        del row["source_records"]
    elif change == "unmatched":
        row["source_records"][0]["matched"] = False
    elif change == "range":
        row["source_records"][0]["versions"] = ["9.9.9"]
    elif change == "other_id":
        row["source_records"][0]["id"] = "TEST-OTHER"
    elif change == "risk":
        row["risk"] = {}
    elif change == "origin":
        summary["advisories"]["mode"] = "network"
    elif change == "withdrawn":
        summary["advisories"]["withdrawn"] = summary["advisories"]["records"]
    elif change == "depth":
        stats = project[language + "_calls"]
        stats.update(status="incomplete", visited=66, functions=66, reasons=["call_depth_limit"])
        for finding in rows:
            finding[language + "_call_evidence"]["reasons"] = stats["reasons"]
    elif change == "approval":
        project[build]["build_sha256"] = "a" * 64
    elif change == "inventory":
        def mutate(bom):
            bom["components"][-1]["properties"][0]["value"] = "other"
        rewrite_bom(run, mutate)
        summary = read(run / "summary.json")
    elif change == "path":
        row[build + "_evidence"]["component_ref"] = "depreach:root"
    elif change == "gaps":
        project["inventory_reasons"] = []
    elif change == "missing":
        del row[language + "_call_evidence"]
    elif change == "extra":
        project["go_calls"] = {}
    elif change == "type":
        data["witnesses"][0]["steps"][-1]["line"] = True
    elif change == "alias":
        row["aliases"] = [row["cve"]]
    elif change == "runtime":
        data["runtime_proven"] = True
    else:
        data["witnesses"][0]["advisory"] = "unrelated"
    write(run / "summary.json", summary)
    _rewrite(run, rows)
    monkeypatch.setattr(shadow_provider, "ask", lambda *a: pytest.fail("No request allowed"))
    output, page = tmp_path / "rank.json", tmp_path / "rank.html"
    assert _invoke(run, monkeypatch, output, page, *_LIVE, "--limit", "1", *extra) == 4
    assert not output.exists() and not page.exists()


def test_mobile_disclosure_does_not_read_the_original_inputs(saved, tmp_path, monkeypatch, capsys):
    language, run = saved
    expected = _rank(run, monkeypatch, capsys, "first")
    for path in (tmp_path / "inventory", tmp_path / "sources", tmp_path / "sil"):
        if path.exists():
            path.rename(path.with_suffix(".removed"))
    later = _rank(run, monkeypatch, capsys, "second", "--limit", "1", *_LIVE)
    assert later["candidates"] == _rank(run, monkeypatch, capsys, "capped", "--limit", "1")["candidates"]
    assert later["status"] == "skipped" and later["reason"] == "single_candidate" and not later["requests"]
    assert later["omitted"] == {"limit": 1}
    assert _rank(run, monkeypatch, capsys, "last")["input_sha256"] == expected["input_sha256"]
