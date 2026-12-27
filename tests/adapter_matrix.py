"""Run the authored review controls from a trusted development checkout."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.capability_data import CAPABILITIES
from tests.adapter_cases import CASES


_KINDS = ("positive", "negative", "uncertain", "excluded")
_COUNTS = ("decisions", "abstentions", "excluded", "failed", "errors", "skipped")
_STATES = {"reachable": "decisions", "reviewed_static_path": "decisions", "no_path_found": "decisions",
           "unknown": "abstentions", "rejected": "excluded", "unsupported": "excluded"}


class Selection:
    """Track complete executions of exact node IDs, including parameterizations."""

    def __init__(self, nodes):
        self.nodes = frozenset(nodes)
        self.phases = defaultdict(dict)

    def pytest_collection_modifyitems(self, config, items):
        selected, other = [], []
        for item in items:
            (selected if item.nodeid in self.nodes else other).append(item)
        config.hook.pytest_deselected(items=other)
        items[:] = selected

    def pytest_runtest_logreport(self, report):
        if report.nodeid in self.nodes:
            phases = self.phases[report.nodeid]
            if report.when in phases or hasattr(report, "wasxfail"):
                phases["error"] = "invalid"
            phases[report.when] = report.outcome

    def outcome(self, node):
        phases = self.phases[node]
        if ("error" in phases or phases.get("setup") == "failed" or phases.get("teardown") == "failed"):
            return "errors"
        if phases.get("call") == "failed":
            return "failed"
        if not all(phases.get(phase) == "passed" for phase in ("setup", "call", "teardown")):
            return "skipped"
        return "passed"


class Controls(Selection):
    def __init__(self, cases):
        self.cases = {}
        if set(cases) != {row["id"] for row in CAPABILITIES if row["calls"]}:
            raise ValueError("Controls must cover every reviewed call adapter")
        for adapter, controls in cases.items():
            if set(controls) != set(_KINDS):
                raise ValueError(f"Incomplete controls for {adapter}")
            # The wheel and archive reviews deliberately abstain on unused calls.
            advisory_only = adapter in {"python", "npm"}
            contract = {
                "positive": "reviewed_static_path" if advisory_only else "reachable",
                "negative": "unknown" if advisory_only else "no_path_found",
                "uncertain": "unknown",
                "excluded": "rejected" if adapter in {"npm", "rust", "ruby"} else "unsupported",
            }
            for kind in _KINDS:
                node, expected, description = controls[kind]
                if node in self.cases or expected != contract[kind] or not description:
                    raise ValueError("Invalid or duplicate control")
                self.cases[node] = {"adapter": adapter, "input": kind, "expected": expected,
                                    "description": description, "test": node}
        super().__init__(self.cases)

    def report(self, code, *, selection=None):
        counts, results = defaultdict(Counter), []
        for case in self.cases.values():
            outcome = (selection or self).outcome(case["test"])
            if outcome == "passed":
                outcome = _STATES[case["expected"]]
            counts[case["adapter"]][outcome] += 1
            results.append(dict(case, outcome=outcome))
        adapters = {key: {"denominator": sum(row.values()), **{name: row[name] for name in _COUNTS}}
                    for key, row in counts.items()}
        totals = {key: sum(row[key] for row in adapters.values()) for key in ("denominator", *_COUNTS)}
        passed = bool(results) and code == 0 and not any(totals[key] for key in ("failed", "errors", "skipped"))
        return {"schema": 1, "scope": "authored_review_controls", "passed": passed, "pytest_exit": int(code),
                "totals": totals, "adapters": adapters, "controls": results}


def markdown(report):
    lines = ["# Reviewed call controls", "", "Authored fixtures only. Counts describe checked expectations.",
             "They do not estimate accuracy on other applications.", "",
             "| Adapter | Cases | Decisions | Abstentions | Excluded | Failed checks | Errors | Skipped |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for adapter, counts in [*report["adapters"].items(), ("Total", report["totals"])]:
        numbers = " | ".join(str(counts[key]) for key in ("denominator", *_COUNTS))
        lines.append(f"| {adapter} | {numbers} |")
    lines += ["", "## Expected behavior", "",
              "| Adapter | Input | Expected | Outcome | Control |", "| --- | --- | --- | --- | --- |"]
    for item in report["controls"]:
        lines.append("| {adapter} | {input} | {expected} | {outcome} | {description} |".format(**item))
    return "\n".join(lines) + "\n"


def _offline(*_args, **_kwargs):
    raise AssertionError("Network access is not part of the authored controls")


def run_selection(selection):
    files = sorted({node.split("::", 1)[0] for node in selection.nodes})
    with patch("socket.socket.connect", _offline), patch("socket.create_connection", _offline), \
            patch("socket.getaddrinfo", _offline):
        return pytest.main(["-q", "-rs", "--tb=short", "-p", "no:cacheprovider", *files], plugins=[selection])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New directory for JSON and Markdown")
    args = parser.parse_args(argv)
    if Path.cwd().resolve() != Path(__file__).resolve().parents[1]:
        parser.error("Run from the root of the development checkout")
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except OSError:
        parser.error("Choose a new report directory")
    controls = Controls(CASES)
    report = controls.report(run_selection(controls))
    (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.output / "summary.md").write_text(markdown(report), encoding="utf-8")
    print(json.dumps(report["totals"]))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
