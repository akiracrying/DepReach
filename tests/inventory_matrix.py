"""Run offline inventory controls and optionally compare call and native evidence."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from scripts.capability_data import CAPABILITIES
from tests import adapter_matrix, native_checks
from tests.adapter_cases import CASES as CALLS
from tests.inventory_builds import CASES as BUILDS
from tests.inventory_core import CASES as CORE


AXES = {
    "version": ("recorded", "declared", "withheld", "rejected", "not_checked"),
    "advisory": ("matched", "unaffected", "withheld", "not_checked"),
    "path": ("transitive", "direct", "unknown", "not_checked"),
    "call": ("unsupported", "unknown", "not_checked"),
}
_KINDS = ("positive", "guard")
_OUTCOMES = ("passed", "failed", "errors", "skipped")


def _catalog(*groups):
    cases = {}
    for group in groups:
        if cases.keys() & group.keys():
            raise ValueError("Duplicate inventory profile")
        cases.update(group)
    if set(cases) != {row["id"] for row in CAPABILITIES}:
        raise ValueError("Expected controls for every inventory profile")
    checked = {}
    for profile in CAPABILITIES:
        adapter = profile["id"]
        pair = cases[adapter]
        if set(pair) != set(_KINDS):
            raise ValueError(f"Expect a positive and a guard control for {adapter}")
        for kind in _KINDS:
            node, version, advisory, path, call, description = pair[kind]
            expected = dict(version=version, advisory=advisory, path=path, call=call)
            if (node in checked or not re.fullmatch(r"tests/test_[a-z0-9_]+\.py::[^\r\n]+", node)
                    or not description.strip() or any(ch in description for ch in "\r\n|")
                    or any(expected[k] not in allowed for k, allowed in AXES.items())
                    or kind == "positive" and version not in ("recorded", "declared")
                    or all(value == "not_checked" for value in expected.values())):
                raise ValueError(f"Invalid or duplicate control for {adapter}")
            checked[node] = {"adapter": adapter, "input": kind, "test": node,
                             "expected": expected, "description": description}
    return checked


class Inventory(adapter_matrix.Selection):
    def __init__(self, *, include_calls=False):
        self.cases = _catalog(CORE, BUILDS)
        self.calls = adapter_matrix.Controls(CALLS) if include_calls else None
        super().__init__(set(self.cases) | (self.calls.nodes if self.calls else set()))

    def report(self, code, native, *, require_native=False):
        controls = [dict(case, outcome=self.outcome(node)) for node, case in self.cases.items()]
        outcomes = Counter(row["outcome"] for row in controls)
        totals = {"denominator": len(controls), **{k: outcomes[k] for k in _OUTCOMES}}
        axes = {}
        for axis, labels in AXES.items():
            counts = Counter(row["expected"][axis] for row in controls if row["outcome"] == "passed")
            axes[axis] = {label: counts[label] for label in labels}
        calls = self.calls.report(code, selection=self) if self.calls else None
        present = [row for row in native.values() if row["status"] != "missing"]
        native_ok = (all(row["status"] == "passed" for row in present)
                     and (not require_native or bool(native) and len(present) == len(native)))
        passed = bool(controls) and code == 0 and totals["passed"] == len(controls) and native_ok
        return {"schema": 1, "scope": "authored_inventory_controls", "platform": sys.platform,
                "passed": passed and (calls is None or calls["passed"]), "pytest_exit": int(code),
                "profiles": len(CAPABILITIES), "totals": totals, "axes": axes, "controls": controls,
                "calls": calls, "native_required": require_native, "native": native}


def markdown(report):
    status = "Passed" if report["passed"] else "Incomplete or failed"
    lines = ["# DepReach inventory checks", "",
             f"**{status}** · {report['profiles']} input profiles · {report['platform']} · "
             f"pytest exit {report['pytest_exit']}", "",
             "Authored controls only. Counts describe assertions on specific inputs. "
             "They do not estimate accuracy on other projects.", "",
             "| Cases | Passed | Failed | Errors | Skipped |", "| ---: | ---: | ---: | ---: | ---: |",
             "| {denominator} | {passed} | {failed} | {errors} | {skipped} |".format(**report["totals"]), "",
             "## Assertions in passing inventory checks", ""]
    for axis, values in report["axes"].items():
        lines.append(f"- **{axis.title()}** · " + " · ".join(f"{k.replace('_', ' ')} {v}" for k, v in values.items()))
    lines += ["", "Each axis uses the same passing cases. A dash means the test makes no assertion "
             "on that axis. A recorded or declared version alone does not establish a public source.",
              "", "## Expected behavior and test outcomes", "",
              "| Input | Case | Version | Advisory | Path | Call | Outcome | Assertion |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in report["controls"]:
        cells = [row["adapter"], row["input"], *row["expected"].values(), row["outcome"], row["description"]]
        lines.append("| " + " | ".join("–" if item == "not_checked" else item for item in cells) + " |")
    if report["calls"]:
        lines += ["", adapter_matrix.markdown(report["calls"]).rstrip()]
    else:
        lines += ["", "Call controls were not requested."]
    lines += ["", "## Native checks", "",
              "Native tests run separately. Missing means no result was supplied for that suite.",
              "", "| Suite | Platform | Status | Passed | Failed | Skipped | Errors |",
              "| --- | --- | --- | ---: | ---: | ---: | ---: |"]
    for suite, row in report["native"].items():
        cells = [suite, row["platform"] or "–", row["status"],
                 *(str(row[k]) for k in ("passed", "failed", "skipped", "errors"))]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory for the inventory report")
    parser.add_argument("--include-calls", action="store_true", help="Run the separate reviewed call controls too")
    parser.add_argument("--native-results", type=Path, help="Local results from the native test plugin")
    parser.add_argument("--require-native", action="store_true", help="Require every listed native check to pass")
    args = parser.parse_args(argv)
    if Path.cwd().resolve() != Path(__file__).resolve().parents[1]:
        parser.error("Run from the root of the development checkout")
    if args.require_native and not args.native_results:
        parser.error("Provide --native-results when using --require-native")
    try:
        native = native_checks.summarize(args.native_results)
    except (OSError, ValueError):
        parser.error("Invalid native test evidence")
    controls = Inventory(include_calls=args.include_calls)
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except OSError:
        parser.error("Choose a new report directory")
    code = adapter_matrix.run_selection(controls)
    report = controls.report(code, native, require_native=args.require_native)
    from tests.inventory_html import render
    for name, content in (("summary.json", json.dumps(report, indent=2) + "\n"),
                          ("summary.md", markdown(report)), ("index.html", render(report))):
        with (args.output / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    print(json.dumps({"passed": report["passed"], "inventory": report["totals"], "axes": report["axes"],
                      "calls": report["calls"]["totals"] if report["calls"] else None,
                      "native_suites": Counter(item["status"] for item in native.values())}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
