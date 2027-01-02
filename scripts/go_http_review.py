"""Bind trusted HTTP discovery to the original offline Go CI report."""

from scripts import build_calls, go_entry_review
from scripts.build_calls import require
from scripts.spring_entry_review import _matched_source

_SOURCE = {"package", "file", "sha256"}
_HANDLER = _SOURCE | {"line", "symbol", "registration_line", "mux"}


def _source(pin, graph):
    require(pin["package"] == graph["entry"]
            and graph["sources"][pin["package"], pin["file"]] == pin["sha256"])


def bind(args):
    require(args.inventory.name == "go-deps.json")
    inputs = build_calls.Inputs(args.inventory.parent, args.report)
    project, finding = go_entry_review._report(inputs, args.report, args.fingerprint)
    require(inputs.digests[(args.report / "summary.json").absolute()] == args.summary_sha256)
    capture = go_entry_review.Review(args.inventory, args.go_calls, args.go_reviewed_targets, args.report)
    target = go_entry_review._bind(args.inventory, capture, project, finding)
    require(_matched_source(finding, target["advisory"]))
    data = discovery(args, inputs, capture)
    capture.confirm()
    inputs.confirm()
    return inputs, capture, finding, target, data


def discovery(args, inputs, capture):
    data, digest = inputs.document(args.discovery, 128 * 1024)
    require(digest == args.discovery_sha256
            and set(data) == {"schema_version", "calls_sha256", "source", "entries", "reasons", "registration_proven"}
            and type(data["schema_version"]) is int and data["schema_version"] == 1
            and data["registration_proven"] is False
            and data["reasons"] in ([], ["unresolved_registration"])
            and type(data["entries"]) is list and len(data["entries"]) <= 64)
    require(data["calls_sha256"] == capture.calls_sha256)
    graph = capture.graph
    require(type(data["source"]) is dict and set(data["source"]) == _SOURCE)
    _source(data["source"], graph)
    active = {file: sha for (package, file), sha in graph["sources"].items() if package == graph["entry"]}
    require(1 <= len(active) <= 32)
    for name, sha in active.items():
        _, current = inputs.capture(args.application / name, 256 * 1024)
        require(current == sha)
    for item in data["entries"]:
        require(type(item) is dict and set(item) == _HANDLER and item["mux"] in {"custom", "default"}
                and type(item["registration_line"]) is int and 1 <= item["registration_line"] <= 262145
                and type(item["line"]) is int and type(item["symbol"]) is str
                and item["symbol"] not in {"main", "_", "init"} and "." not in item["symbol"])
        _source(item, graph)
        node = graph["functions"][item["package"], item["symbol"]]
        require(node["file"] == item["file"] and node["line"] == item["line"])
    return data


def evaluate(args):
    inputs, capture, finding, target, data = bind(args)
    grouped = {}
    for item in data["entries"]:
        grouped.setdefault(item["symbol"], []).append(item)
    selected = list(grouped.values())[:go_entry_review.MAX_ENTRIES]
    results = []
    for group in selected:
        pin = {key: group[0][key] for key in ("package", "symbol", "file", "line", "sha256")}
        result = go_entry_review._inspect(capture, target, finding, **pin)
        result["registrations"] = [dict(line=r["registration_line"], mux=r["mux"]) for r in group]
        results.append(result)
    capture.confirm()
    inputs.confirm()
    reasons = list(data["reasons"])
    if len(grouped) > len(selected):
        reasons.append("handler_limit")
    if not results:
        reasons.append("no_supported_candidates")
    return dict(schema_version=1, scope="go_http_conditional_v1", source=data["source"], target=target,
                summary_sha256=args.summary_sha256, discovery_sha256=args.discovery_sha256,
                findings_sha256=inputs.digests[(args.report / "findings.json").absolute()],
                fingerprint=args.fingerprint, calls_sha256=capture.calls_sha256,
                review_sha256=capture.review_sha256, input_sha256=capture.input_sha256,
                build=capture.graph["build"], results=results, reasons=reasons,
                omitted=len(grouped) - len(selected), is_reachable=None,
                runtime_proven=False, registration_proven=False)


def compare(before, after):
    """Revalidate both trusted inputs before comparing one conditional finding."""
    left, right = evaluate(before), evaluate(after)
    require(left["fingerprint"] == right["fingerprint"] and left["build"] == right["build"]
            and left["source"]["package"] == right["source"]["package"])
    for report in (left, right):
        require(all(item["target"] == report["target"] for item in report["results"]))
    require(left["target"] == right["target"])

    def handlers(report):
        return {(r["entry"]["symbol"], r["entry"]["file"]): r for r in report["results"]}

    old, new = handlers(left), handlers(right)
    selection = (old.keys() != new.keys() or left["source"]["file"] != right["source"]["file"])
    changed = []
    def uncertain(item):
        return item["status"] in {"unknown", "unsupported"} or bool(item["reasons"])

    incomplete = any(r["reasons"] or r["omitted"] or any(map(uncertain, r["results"]))
                     for r in (left, right))
    for key in sorted(old.keys() & new.keys()):
        a, b = old[key], new[key]
        selection |= a["registrations"] != b["registrations"]
        if uncertain(a) or uncertain(b):
            continue
        if (a["status"], a["witnesses"]) != (b["status"], b["witnesses"]):
            changed.append(dict(symbol=key[0], file=key[1], before=a["status"], after=b["status"]))
    return dict(schema_version=1, fingerprint=left["fingerprint"], selection_changed=selection,
                coverage_incomplete=incomplete, evidence_changes=changed, runtime_proven=False,
                is_reachable=None)


def main(argv=None):
    import argparse
    import json
    from pathlib import Path
    import sys

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("inventory", type=Path)
    for name in ("application", "report", "go-calls", "go-reviewed-targets", "discovery"):
        parser.add_argument("--" + name, type=Path, required=True, action=go_entry_review._Once)
    for name in ("discovery-sha256", "summary-sha256"):
        parser.add_argument("--" + name, required=True, action=go_entry_review._Once)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fingerprint", action=go_entry_review._Once)
    mode.add_argument("--batch", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.batch:
            from scripts import go_http_batch
            report = go_http_batch.evaluate(args)
        else:
            report = evaluate(args)
        encoded = json.dumps(report, sort_keys=True)
        require(len(encoded) <= 1024 * 1024)
    except (ValueError, TypeError, LookupError, OSError, AttributeError, RecursionError, OverflowError):
        print("Invalid or unavailable Go HTTP evidence", file=sys.stderr)
        return 4
    if args.json:
        print(encoded)
    elif args.batch:
        print(f"Conditional HTTP review of {len(report['findings'])} findings. Runtime unproven.")
        print(f"Eligible: {report['eligible']}. Reviewed pairs: {report['pairs']}. Omitted pairs: {report['omitted_pairs']}.")
        for item in report["findings"][:16]:
            count = sum(r["status"] == "path_found" for r in item["results"])
            print(f"{ascii(item['fingerprint'])[:18]} paths: {count}, gaps: {len(item['reasons'])}")
    else:
        print("Conditional HTTP handlers. Registration and runtime are unproven.")
        for item in report["results"]:
            name = ascii(item["entry"]["symbol"])[:100]
            print(f"{name} {item['status']} ({len(item['reasons'])} gaps)")
        print(f"Omitted handlers: {report['omitted']}")
        print("Discovery gaps: " + (", ".join(report["reasons"]) or "none recorded"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
