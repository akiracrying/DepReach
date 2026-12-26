"""Exercise the anonymous ranking boundary with genuine offline build reports."""
import json

import pytest

from scripts import ci, shadow_provider
from tests.test_ci import read, write
from tests.test_ci_go_calls import _save
from tests.test_ci_go_list import _advisory
from tests.test_ci_risk import _ALIAS, _epss, _kev
from tests.test_fleet import offline
from tests.test_go_capture import _fixture
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


@pytest.fixture
def saved(tmp_path, no_credentials):
    records, calls, review = _fixture()
    target, = review["targets"]
    leaf = calls["functions"][-1]
    calls["functions"].append(dict(leaf, symbol="SecondTarget", line=9, calls=[], gaps=[]))
    leaf["calls"].append({"package": leaf["package"], "symbol": "SecondTarget", "line": 5})
    review["targets"].append(dict(target, symbol="SecondTarget", line=9))
    argv = _save(tmp_path, records, calls, review)
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    return tmp_path / "report"


def test_preview_only_discloses_build_categories(saved, monkeypatch, capsys):
    report = _rank(saved, monkeypatch, capsys, "preview")
    assert report["status"] == "preview" and report["requests"] == 0
    packet = _packet(report["body"], report["candidates"])
    assert [c["features"] for c in packet["candidates"]] == [
        {"language": "go", "path_status": "witnessed", "depth": depth,
         "test_status": "absent", "duplicates": False, "gaps": False} for depth in (4, 5)]
    assert [c["witness_index"] for c in report["candidates"]] == [1, 2]
    assert all(c["target_index"] is None and c["instance_index"] == 1 for c in report["candidates"])
    assert len({c["binding_sha256"] for c in report["candidates"]}) == 2
    html = (saved.parent / "preview.html").read_text(encoding="utf-8")
    assert "4 steps" in html and "5 steps" in html and "Names, file paths and source stay local." in html
    for secret in ("example.org", "TEST-GO", "Writer.Encode", "SecondTarget", "go1.27.5", "private-go"):
        assert secret not in json.dumps(report) + (saved.parent / "preview.html").read_text(encoding="utf-8")
    limited = _rank(saved, monkeypatch, capsys, "limited", "--limit", "1", *_LIVE)
    assert limited["omitted"] == {"limit": 1} and limited["requests"] == 0


def test_kev_gate_and_probability_scores_stay_local(tmp_path, monkeypatch, capsys, no_credentials):
    advisory = dict(_advisory(), aliases=[_ALIAS, "OSVDB:12345"])
    argv = _save(tmp_path, *_fixture(), advisory=advisory)
    assert ci.main([*argv, "--kev", str(_kev(tmp_path)), "--epss", str(_epss(tmp_path)), "--fail-on-kev"]) == 1
    run = tmp_path / "report"
    summary = read(run / "summary.json")
    assert summary["risk"]["triggered"] and not summary["policy"]["triggered"]
    result = _rank(run, monkeypatch, capsys, "priority")
    assert result["status"] == "preview"
    packet = _packet(result["body"], result["candidates"])
    assert all(value not in json.dumps(packet) for value in (_ALIAS, "OSVDB:12345", "epss", "kev", "probability"))


@pytest.mark.parametrize("language", ["go", "php", "ruby", "rust"])
def test_saved_source_witnesses_use_the_same_redacted_format(tmp_path, language, monkeypatch, capsys, no_credentials):
    from tests.test_shadow_source import _report

    _, rows, _ = _report(tmp_path, language)
    run = tmp_path / ("report" if language == "go" else "out")
    report = _rank(run, monkeypatch, capsys, "priority")
    packet = _packet(report["body"], report["candidates"])
    assert len(packet["candidates"]) == sum(len(r[language + "_call_evidence"]["witnesses"]) for r in rows) > 0
    for candidate in packet["candidates"]:
        assert candidate["features"]["language"] == language
        assert candidate["features"]["test_status"] == "absent"


@pytest.mark.parametrize("case", ["reverse", "abstain", "wrong_copy", "fabricated", "replay", "timeout", "verdict"])
def test_build_suggestions_never_replace_scan_evidence(saved, monkeypatch, capsys, case):
    preview = _rank(saved, monkeypatch, capsys, "preview")
    calls = _provider(monkeypatch, case)
    result = _rank(saved, monkeypatch, capsys, "comparison", *_LIVE)
    assert len(calls) == 1 and result["requests"] == 1
    assert result["input_sha256"] == preview["input_sha256"]
    assert result["candidates"] == preview["candidates"]
    if case == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == ("abstained" if case == "abstain" else "error")
        assert result["proposed_order"] == preview["baseline_order"]


@pytest.mark.parametrize("damage", [
    "provider", "scope", "review_hash", "flags", "counts", "mixed", "runtime", "version", "component",
    "dependency", "advisory", "missing", "status", "reasons", "inventory", "short", "duplicate",
    "no_stats", "no_record", "catalog", "over_limit", "policy", "gaps", "unmatched", "cargo", "name",
    "pub_build", "pub_build_evidence",
])
def test_bad_build_evidence_never_reaches_provider(saved, tmp_path, monkeypatch, damage):
    rows = read(saved / "findings.json")
    row, = rows
    data = row["go_call_evidence"]
    second = data["witnesses"][1]
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    stats = project["go_calls"]
    options = []
    if damage == "provider":
        project["provider"] = "cargo"
    elif damage == "policy":
        summary["policy"]["triggered"] = False
    elif damage == "gaps":
        project["inventory_reasons"] = ["unexpected_gap"]
    elif damage == "unmatched":
        stats["unmatched_reviews"] = 21000
    elif damage == "cargo":
        project["cargo_build"] = {}
    elif damage == "pub_build":
        project["pub_build"] = {}
    elif damage == "pub_build_evidence":
        row["pub_build_evidence"] = {"status": "selected", "component_ref": "path:1", "paths": []}
    elif damage == "name":
        row["package"] = "other/module"
    elif damage == "scope":
        stats["scope"] = "jvm_main_static_v1"
    elif damage == "review_hash":
        stats["review_sha256"] = "bad"
    elif damage == "flags":
        stats["runtime_proven"] = 0
    elif damage == "counts":
        stats["counts"]["reachable"] = True
    elif damage == "mixed":
        row["jvm_call_evidence"] = data
    elif damage == "runtime":
        data["runtime_proven"] = True
    elif damage == "version":
        row["installed_version"] = "v1.2.4"
    elif damage == "component":
        second["component_ref"] = "go-import:example.org/other"
    elif damage == "dependency":
        row["dependency_paths"][0]["steps"][-1]["purl"] = "pkg:golang/example.org/other@v1.2.3"
    elif damage == "advisory":
        second["advisory"] = "OTHER"
    elif damage == "missing":
        del second["component_ref"]
    elif damage == "status":
        data["status"] = "unknown"
    elif damage == "reasons":
        data["reasons"] = ["runtime_confirmed"]
    elif damage == "inventory":
        row["reachability"]["is_reachable"] = True
    elif damage == "short":
        second["steps"] = second["steps"][:1]
    elif damage == "duplicate":
        second.update(data["witnesses"][0])
    elif damage == "no_stats":
        del project["go_calls"]
    elif damage == "no_record":
        del row["go_call_evidence"]
    elif damage == "catalog":
        options = ["--catalog", str(tmp_path / "review.json")]
    else:
        second["steps"][-1]["sha256"] = "not-a-hash"
        options = ["--limit", "1"]
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE, *options) == 4
    assert not calls and not output.exists() and not html.exists()


@pytest.mark.parametrize("language", ["go", "jvm", "dotnet", "rust", "php", "ruby"])
def test_provider_never_accepts_invented_build_observations(language):
    valid = dict(language=language, path_status="witnessed", test_status="absent", depth=2,
                 duplicates=False, gaps=True)
    assert shadow_provider.valid_features(valid)
    for invalid in (dict(depth=1), dict(depth=True), dict(test_status="observed"), dict(path_status="unconfirmed"),
                    dict(language="private"), dict(owner="private")):
        assert not shadow_provider.valid_features(dict(valid, **invalid))
