"""Replay synthetic review priorities through the rank CLI without a model or network."""
import argparse
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import shadow, shadow_provider


# The reference is a human review assignment, independent of the order
# returned by the baseline. Each profile also exercises a fallback.
# Profile, anonymous language, requested path, suggested path, fallback.
_CASES = (
    ("dart", "dart", "long", "long", "wrong_copy"),
    ("swift", "swift", "short", "long", "abstain"),
    ("typescript", "typescript", "short", "short", "timeout"),
    ("gradle", "jvm", "long", "short", "fabricated"),
    ("python", "python", "long", "short", "missing"),
    ("npm", "javascript", "short", "short", "empty"),
    ("go", "go", "short", "long", "abstain"),
    ("maven", "jvm", "long", "long", "stale"),
    ("dotnet", "dotnet", "short", "short", "single"),
    ("rust", "rust", "long", "short", "timeout"),
    ("php", "php", "long", "long", "abstain"),
    ("ruby", "ruby", "short", "long", "missing"),
    ("erlang", "erlang", "short", "short", "abstain"),
    ("elixir", "elixir", "long", "short", "duplicate"),
    ("gleam", "gleam", "long", "short", "abstain"),
    ("deno", "deno", "short", "short", "abstain"),
    ("r-cran", "r", "short", "long", "timeout"),
    ("r-bioconductor", "r", "long", "long", "partial"),
    ("julia", "julia", "short", "short", "missing"),
    ("haskell", "haskell", "long", "long", "empty"),
    ("ocaml", "ocaml", "short", "long", "abstain"),
    ("cpp-conan", "cpp", "long", "short", "single"),
    ("cpp-vcpkg", "cpp", "short", "short", "verdict"),
)
# Check coverage independently of aggregate scores. Registry and build
# labels stay local even when two profiles share a provider adapter.
_ADAPTERS = {
    **{name: name for name in ("dart", "swift", "typescript", "python", "go", "dotnet", "rust", "php", "ruby",
                               "erlang", "elixir", "gleam", "deno", "julia", "haskell", "ocaml")},
    "npm": "javascript", "maven": "jvm", "gradle": "jvm",
    "r-cran": "r", "r-bioconductor": "r", "cpp-conan": "cpp", "cpp-vcpkg": "cpp",
}
_FALLBACKS = {
    "abstain": ("abstained", "abstentions"),
    "wrong_copy": ("invalid_provider_response", "invalid"),
    "fabricated": ("invalid_provider_response", "invalid"),
    "stale": ("invalid_provider_response", "invalid"),
    "duplicate": ("invalid_provider_response", "invalid"),
    "partial": ("invalid_provider_response", "invalid"),
    "verdict": ("invalid_provider_response", "invalid"),
    "timeout": ("provider_unavailable", "technical_errors"),
    "missing": ("missing_credentials", "technical_errors"),
    "empty": ("no_candidates", "skipped"),
    "single": ("single_candidate", "skipped"),
}
_EXPECTED = {"denominator": 46, "paired": 23, "baseline_correct": 12, "baseline_incorrect": 11,
             "suggested_correct": 12, "suggested_incorrect": 11, "abstentions": 7,
             "invalid": 6, "technical_errors": 6, "skipped": 4, "failed": 0}


def _check(ok):
    if not ok:
        raise ValueError("Unexpected rank result")


def _candidate(language, index, depth):
    return {"project_index": 1, "finding_index": index, "instance_index": 1,
            "target_index": None, "entry_index": 1, "witness_index": 1,
            "binding_sha256": str(index) * 64,
            "features": {"language": language, "path_status": "witnessed", "depth": depth,
                         "test_status": "absent", "duplicates": False, "gaps": True}}


def _transport(case):
    def send(provider, body, packet, timeout, assess):
        if case == "timeout":
            raise TimeoutError("private transport detail")
        if case == "missing":
            return {"status": "error", "reason": "missing_credentials"}
        pairs = [{"id": c["id"], "evidence_id": c["evidence_id"]} for c in packet["candidates"]]
        reply = {"batch_id": packet["batch_id"], "order": pairs, "next_check": "inspect_call_path"}
        if case == "long":
            pairs.reverse()
        elif case == "abstain":
            reply.update(order=[], next_check="abstain")
        elif case == "wrong_copy":
            pairs[0]["evidence_id"] = pairs[1]["evidence_id"]
        elif case == "fabricated":
            pairs[0]["id"] = "private invented candidate"
        elif case == "stale":
            reply["batch_id"] = "expired"
        elif case == "duplicate":
            pairs[1] = pairs[0].copy()
        elif case == "partial":
            pairs.pop()
        elif case == "verdict":
            reply["is_reachable"] = True
        try:
            return assess(reply, packet, None)
        except ValueError:
            return {"status": "error", "reason": "invalid_provider_response"}
    return send


def _replay(root, language, case, exit_code):
    # Present the longer witness first so bypassing the baseline sort fails.
    candidates = [_candidate(language, 1, 5), _candidate(language, 2, 2)]
    if case == "empty":
        candidates = []
    elif case == "single":
        candidates = candidates[1:]
    run, output = root / "scan", root / "rank.json"
    run.mkdir()
    before = json.dumps({"exit_code": exit_code, "candidates": candidates}).encode()
    (run / "summary.json").write_bytes(before)
    with patch.object(shadow.shadow_candidates, "collect", return_value=(exit_code, candidates, {})), \
            patch.object(shadow_provider, "_send", side_effect=_transport(case)) as send, \
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code = shadow.main([str(run), "--live", "--model", "offline-fixture", "-o", str(output)])
    _check(code == 0 and {p.name: p.read_bytes() for p in run.iterdir()} == {"summary.json": before})
    report = json.loads(output.read_bytes())
    _check(type(report["scan_exit_code"]) is int and report["scan_exit_code"] == exit_code
           and report["scan_unchanged"] is True
           and report["advisory_only"] is True and report["includes_code"] is False)
    expected = ["c1", "c2"][:len(candidates)]
    ordered = [dict(item, id=f"c{i}", evidence_id=f"e{i}") for i, item in enumerate(reversed(candidates), 1)]
    _check(report["baseline_order"] == expected and report["candidates"] == ordered)
    _check(send.call_count == int(len(expected) == 2)
           and report["requests"] == int(len(expected) == 2 and case != "missing"))
    if case in _FALLBACKS:
        reason, outcome = _FALLBACKS[case]
        status = {"abstentions": "abstained", "skipped": "skipped"}.get(outcome, "error")
        _check(report["status"] == status and report.get("reason", status) == reason
               and report["proposed_order"] == expected and report["positions_changed"] == 0
               and "next_check" not in report)
        return {"outcome": outcome}
    _check(report["status"] == "completed" and report["next_check"] == "inspect_call_path"
           and report["positions_changed"] == (2 if case == "long" else 0)
           and report["proposed_order"] == (expected[::-1] if case == "long" else expected))
    labels = {c["id"]: {2: "short", 5: "long"}[c["features"]["depth"]] for c in ordered}
    return {"outcome": "paired", "baseline": labels[report["baseline_order"][0]],
            "suggested": labels[report["proposed_order"][0]]}


def _offline(*args, **kwargs):
    raise AssertionError("Unexpected network access")


def evaluate():
    cases, totals = [], Counter()
    with patch("os.environ", {}), patch("requests.Session.request", _offline), \
            patch("socket.socket.connect", _offline), patch("socket.getaddrinfo", _offline):
        for index, (profile, language, reference, suggestion, fallback) in enumerate(_CASES):
            for case in (suggestion, fallback):
                exit_code = (0, 1, 3)[index % 3]
                row = {"profile": profile, "case": case, "scan_exit_code": exit_code}
                try:
                    with TemporaryDirectory() as directory:
                        row.update(_replay(Path(directory), language, case, exit_code))
                except (AssertionError, KeyError, ValueError, TypeError, OSError, RuntimeError, IndexError):
                    row["outcome"] = "failed"
                if row["outcome"] == "paired":
                    row["reference"] = reference
                    for field in ("baseline", "suggested"):
                        totals[field + ("_correct" if row[field] == reference else "_incorrect")] += 1
                totals["denominator"] += 1
                totals[row["outcome"]] += 1
                cases.append(row)
    counts = {key: totals[key] for key in _EXPECTED}
    profiles_match = Counter(case[:2] for case in _CASES) == Counter(_ADAPTERS.items())
    return {"schema": 1, "scope": "synthetic_priority_controls", "live_requests": 0,
            "profiles_match": profiles_match, "passed": profiles_match and counts == _EXPECTED,
            "totals": counts, "cases": cases}


def markdown(report):
    counts = report["totals"]
    lines = ["# Offline review priorities", "",
             "All expected profiles and counts matched." if report["passed"] else
             "Some controls or counts failed." if report["profiles_match"] else
             "The profile and adapter list does not match the expected coverage.", "",
             "Synthetic candidates and scripted replies exercise the ranking contract. "
             "No model was called. These results cannot estimate model quality.", "",
             "The reference requests either a short two-step witness or a longer five-step witness first. "
             "Both orders can be structurally valid. Only paired orders count toward agreement.", "",
             "Baseline agreement {baseline_correct}/{paired}. Suggested agreement {suggested_correct}/{paired}. "
             "Incorrect suggestions {suggested_incorrect}.".format(**counts), "",
             "Across {denominator} cases there were {abstentions} abstentions, {invalid} rejected replies, "
             "{technical_errors} simulated technical errors, {skipped} intentional skips and "
             "{failed} failed controls.".format(**counts), "",
             "| Profile | Script | Reference | Baseline | Suggested | Outcome | Scan exit |",
             "| --- | --- | --- | --- | --- | --- | ---: |"]
    for row in report["cases"]:
        cells = (row.get(k, "—") for k in ("profile", "case", "reference", "baseline", "suggested", "outcome"))
        lines.append("| " + " | ".join(cells) + f' | {row["scan_exit_code"]} |')
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", type=Path, required=True, help="New directory for JSON and Markdown")
    args = parser.parse_args(argv)
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except OSError:
        parser.error("Choose a new report directory")
    report = evaluate()
    (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    (args.output / "summary.md").write_text(markdown(report), encoding="utf-8", newline="\n")
    print(json.dumps(report["totals"]))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
