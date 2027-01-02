"""Review conditional handlers for exact findings in one trusted Go capture."""
from collections import Counter

from scripts import go_entry_review
from scripts.spring_entry_review import _matched_source


def select(path, capture, project, rows):
    """Keep unmatched rows visible. A replacement needs a supported inventory identity."""
    counts = Counter(row["fingerprint"] for row in rows)
    candidates = []
    for row in rows:
        keys = {(row["purl"], value) for value in (row["cve"], *row.get("aliases", []))}
        hits = keys.intersection(capture.targets)
        candidates.append(next(iter(hits)) if len(hits) == 1 else None)
    uses = Counter(candidates)
    for row, key in zip(rows, candidates):
        if not key:
            yield row, None, "no_unique_review"
        elif uses[key] != 1 or counts[row["fingerprint"]] != 1:
            yield row, None, "ambiguous_finding"
        elif not _matched_source(row, key[1]):
            yield row, None, "unconfirmed_advisory"
        else:
            capture.used.clear()
            try:
                target = go_entry_review._bind(path, capture, project, row)
                if capture.graph["packages"].get(target["package"]) != row["purl"]:
                    raise ValueError
            except (ValueError, KeyError, TypeError, IndexError):
                yield row, None, "unconfirmed_installation"
            else:
                yield row, target, None


MAX_TARGETS = 16
MAX_PAIRS = 64


def review(args, inputs, project, rows):
    from scripts import go_http_review
    from scripts.build_calls import require

    require(args.inventory.name == "go-deps.json" and len(rows) <= 1024)
    capture = go_entry_review.Review(args.inventory, args.go_calls, args.go_reviewed_targets, args.report)
    data = go_http_review.discovery(args, inputs, capture)
    groups = {}
    for entry in data["entries"]:
        groups.setdefault(entry["symbol"], []).append(entry)
    selected = list(select(args.inventory, capture, project, rows))
    items = []
    eligible = pairs = 0
    for row, target, reason in selected:
        item = dict(fingerprint=row["fingerprint"], results=[], reasons=[reason] if reason else [])
        items.append(item)
        if not target:
            continue
        eligible += 1
        item["target"] = target
        if eligible > MAX_TARGETS:
            item["reasons"].append("target_limit")
            continue
        if not groups:
            item["reasons"].append("no_supported_candidates")
        for index, group in enumerate(groups.values()):
            if index >= go_entry_review.MAX_ENTRIES or pairs >= MAX_PAIRS:
                item["reasons"].append("handler_limit")
                break
            pin = {k: group[0][k] for k in ("package", "file", "symbol", "line", "sha256")}
            result = go_entry_review._inspect(capture, target, row, **pin)
            result["registrations"] = [dict(line=r["registration_line"], mux=r["mux"]) for r in group]
            item["results"].append(result)
            pairs += 1
    capture.confirm()
    inputs.confirm()
    graph = capture.graph
    return dict(schema_version=1, scope="go_http_batch_v1", source=data["source"], build=graph["build"],
                application={f: h for (p, f), h in graph["sources"].items() if p == graph["entry"]},
                calls_sha256=capture.calls_sha256, review_sha256=capture.review_sha256,
                input_sha256=capture.input_sha256, discovery_sha256=args.discovery_sha256,
                findings=items, eligible=eligible, pairs=pairs, handlers=len(groups),
                omitted_pairs=len(groups) * eligible - pairs, omitted_targets=max(0, eligible - MAX_TARGETS),
                reasons=data["reasons"], registration_proven=False, runtime_proven=False, is_reachable=None)


def evaluate(args):
    import json
    from scripts import build_calls
    from scripts.build_calls import require
    from scripts.ci_data import _unique

    inputs = build_calls.Inputs(args.inventory.parent, args.report)
    summary, digest = inputs.document(args.report / "summary.json", inventory=True, allow_floats=True)
    require(digest == args.summary_sha256 and not summary["errors"])
    raw, checksum = inputs.capture(args.report / "findings.json", inventory=True)
    require(checksum == summary["findings_sha256"])
    rows = json.loads(raw.decode("utf8"), object_pairs_hook=_unique,
                      parse_constant=build_calls._invalid, parse_float=build_calls._finite)
    project, = summary["projects"]
    require(type(rows) is list and len(rows) == project["findings"])
    return dict(review(args, inputs, project, rows), summary_sha256=digest, findings_sha256=checksum)


def ci_review(root, output, report, rows, args):
    from argparse import Namespace
    from pathlib import Path
    from scripts.build_calls import Inputs, require

    try:
        require(not report["errors"])
        project, = report["projects"]
        application, discovery, digest = args.go_http[0]
        request = Namespace(application=Path(application), discovery=Path(discovery), discovery_sha256=digest,
                            inventory=root / "go-deps.json", report=output, go_calls=args.go_calls,
                            go_reviewed_targets=args.go_reviewed_targets)
        inputs = Inputs(root, output)
        _, checksum = inputs.capture(output / "findings.json", inventory=True)
        require(checksum == report["findings_sha256"])
        return dict(review(request, inputs, project, rows), findings_sha256=checksum)
    except Exception:
        return dict(status="unknown", reasons=["http_review_unavailable"], findings=[],
                    registration_proven=False, runtime_proven=False, is_reachable=None)
