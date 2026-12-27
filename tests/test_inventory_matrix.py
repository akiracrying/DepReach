"""Verify the inventory ledger, including incomplete and contradictory runs."""
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from scripts.capability_data import CAPABILITIES
from tests import inventory_matrix as matrix, native_checks
from tests.inventory_html import render


def _pass(selection, *, missing=(), changed=None):
    for node in sorted(selection.nodes - set(missing)):
        for phase in ("setup", "call", "teardown"):
            status = (changed or {}).get((node, phase), "passed")
            selection.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when=phase, outcome=status))
    return 0


def _native():
    return native_checks.summarize(None)


@pytest.mark.parametrize("damage", ["profile", "guard", "label", "node", "positive", "description", "outside"])
def test_inventory_contract_is_exact(damage):
    cases = deepcopy(matrix.CORE)
    entry = cases["php"]
    guard = list(entry["guard"])
    if damage == "profile":
        del cases["npm"]
    elif damage == "guard":
        del entry["guard"]
    elif damage == "positive":
        entry["positive"] = (entry["positive"][0], "rejected", *entry["positive"][2:])
    else:
        if damage == "label":
            guard[3] = "reachable"
        if damage == "node":
            guard[0] = cases["npm"]["positive"][0]
        if damage == "outside":
            guard[0] = "../private.py::test_side_effect"
        if damage == "description":
            guard[5] = "two\nlines"
        entry["guard"] = tuple(guard)
    with pytest.raises(ValueError):
        matrix._catalog(cases, matrix.BUILDS)
    with pytest.raises(ValueError):
        matrix._catalog(matrix.CORE, matrix.BUILDS, matrix.CORE)


def test_combined_selection_preserves_every_denominator_and_keeps_native_missing():
    check = matrix.Inventory(include_calls=True)
    report = check.report(_pass(check), _native())
    assert report["passed"] and report["calls"]["passed"]
    assert report["profiles"] == len(CAPABILITIES)
    assert report["totals"]["passed"] == report["totals"]["denominator"] == 2 * len(CAPABILITIES)
    assert report["calls"]["totals"]["denominator"] == 4 * len(matrix.CALLS)
    assert report["calls"]["totals"]["abstentions"] == len(matrix.CALLS) + 2
    assert {row["status"] for row in report["native"].values()} == {"missing"}
    for axis, counts in report["axes"].items():
        assert sum(counts.values()) == report["totals"]["passed"]
        assert set(counts) == set(matrix.AXES[axis])
        if axis != "version":
            assert counts["not_checked"] > 0
    assert all(report["axes"][axis][label] for axis, label in [
        ("version", "declared"), ("version", "recorded"), ("version", "withheld"), ("version", "rejected"),
        ("advisory", "matched"), ("advisory", "withheld"), ("path", "unknown"), ("call", "unsupported")])
    enforce = check.report(0, _native(), require_native=True)
    assert not enforce["passed"] and enforce["totals"] == report["totals"]
    assert not check.report(3, _native())["passed"]


def test_nonpassing_controls_never_credit_the_expected_inventory_or_call_outcome():
    check = matrix.Inventory(include_calls=True)
    failed, error, skipped, missing, duplicate = list(check.cases)[:5]
    call = next(iter(check.calls.nodes - check.cases.keys()))
    _pass(check, missing=(missing, call), changed={
        (failed, "call"): "failed", (error, "teardown"): "failed", (skipped, "setup"): "skipped"})
    check.pytest_runtest_logreport(SimpleNamespace(nodeid=duplicate, when="call", outcome="passed"))
    report = check.report(0, _native())
    assert not report["passed"] and report["calls"]["totals"]["skipped"] == 1
    assert report["totals"] == {"denominator": len(check.cases), "passed": len(check.cases) - 5,
                                "failed": 1, "errors": 2, "skipped": 2}
    for counts in report["axes"].values():
        assert sum(counts.values()) == len(check.cases) - 5


def test_nonpassing_native_suite_prevents_a_green_report_even_without_full_coverage():
    check = matrix.Inventory()
    _pass(check)
    native = _native()
    sample = next(iter(native.values()))
    sample.update(platform="linux", status="incomplete", skipped=2, errors=0)
    report = check.report(0, native)
    assert not report["passed"] and report["calls"] is None
    assert "incomplete | 0 | 0 | 2 | 0 |" in matrix.markdown(report)
    assert "Incomplete or failed" in render(report)


def test_reports_are_fresh_deterministic_and_do_not_run_external_commands(tmp_path, monkeypatch):
    monkeypatch.setattr(matrix.adapter_matrix, "run_selection", _pass)
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("No external commands"))
    for name in ("one", "two"):
        output = tmp_path / name
        args = ["--output", str(output)]
        assert matrix.main(args) == 0
        with pytest.raises(SystemExit):
            matrix.main(args)
        result = {p.name: p.read_bytes() for p in output.iterdir()}
        assert set(result) == {"summary.md", "summary.json", "index.html"}
        report = json.loads(result["summary.json"])
        assert report["calls"] is None and report["passed"] is True
        assert b"Call controls were not requested" in result["index.html"]
        if name == "one":
            previous = result
        else:
            assert previous == result
    args = ["--output", str(tmp_path / "invalid")]
    for flags in (["--require-native"], ["--native-results", str(tmp_path / "one")]):
        with pytest.raises(SystemExit):
            matrix.main(args + flags)
        assert not (tmp_path / "invalid").exists()


def test_html_treats_report_strings_as_text():
    check = matrix.Inventory()
    report = check.report(_pass(check), _native())
    report["controls"][0]["description"] = '<img src="local">'
    report["controls"][1]["test"] = "</code><script>unexpected()</script>"
    html = render(report)
    assert html.count("<script>") == 1 and "<img" not in html
    assert "Content-Security-Policy" in html and "unsafe-inline" not in html
    assert "&lt;img" in html and "&lt;script&gt;" in html
    assert html.count("<details ") == len(CAPABILITIES)
