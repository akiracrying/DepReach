"""Compare a deterministic review order with an optional model suggestion."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
import time

from scripts import ai_review, shadow_candidates, shadow_provider
from scripts.ci_explain import _outputs


_POLICY = "review-priority-v1"
_BATCH_POLICY = "review-priority-batch-v1"
_UNRESOLVED_POLICY = "unresolved-priority-v1"
_INDEX = {"entry_index", "project_index", "finding_index", "instance_index", "target_index", "witness_index"}


def _require(ok):
    if not ok:
        raise ValueError("invalid_review_order")


def _hash(value):
    canonical = json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()
    return hashlib.sha256(canonical).hexdigest()


def _validate(candidate):
    _require(type(candidate) is dict and candidate.keys() == _INDEX | {"binding_sha256", "features"})
    for key in _INDEX:
        value = candidate[key]
        if key in {"witness_index", "target_index"} and value is None:
            continue
        _require(type(value) is int and 1 <= value <= 2**31 - 1)
    _require(re.fullmatch(r"[a-f0-9]{64}", candidate["binding_sha256"]))
    flags = candidate["features"]
    _require(shadow_provider.valid_features(flags))
    witnessed = flags["path_status"] == "witnessed"
    _require(witnessed == (candidate["witness_index"] is not None) == (flags["depth"] > 0))
    _require(witnessed or candidate["target_index"] is not None)


def _priority(item):
    """Review recorded calls first. Test observations and gaps break ties."""
    flags = item["features"]
    return (flags["path_status"] != "witnessed", flags["test_status"] != "observed",
            not flags["gaps"], not flags["duplicates"], flags["depth"],
            item.get("run_index", 1), item["project_index"], item["finding_index"], item["instance_index"],
            item["entry_index"], item["target_index"] or 0, item["witness_index"] or 0)


def _validate_pool(exit_code, candidates, omitted, limit):
    _require(type(exit_code) is int and exit_code in (0, 1, 3) and len(candidates) <= limit)
    for candidate in candidates:
        _validate(candidate)
    _require(all(k in {"unreviewed_finding", "unconfirmed_target", "limit"} and type(n) is int and n >= 0
                 for k, n in omitted.items()))


def _batch(roots, limit):
    """Take one candidate per run each round, then order the selected witnesses together."""
    pools, evidence = shadow_candidates.collect_batch(roots, limit)
    _require(len(pools) == len(roots) and re.fullmatch(r"[a-f0-9]{64}", evidence))
    runs, queues = [], []
    for index, (code, items, skipped) in enumerate(pools, 1):
        _validate_pool(code, items, skipped, limit)
        _require(all(c["features"]["path_status"] == "witnessed" for c in items))
        runs.append({"run_index": index, "scan_exit_code": code, "candidates": 0, "omitted": dict(skipped)})
        queues.append(sorted(items, key=_priority, reverse=True))
    candidates = []
    while len(candidates) < limit and any(queues):
        for queue, run in zip(queues, runs):
            if queue:
                candidates.append(dict(queue.pop(), run_index=run["run_index"]))
                run["candidates"] += 1
                if len(candidates) == limit:
                    break
    omitted = Counter()
    for queue, run in zip(queues, runs):
        counts = run["omitted"]
        if queue:
            counts["limit"] = counts.get("limit", 0) + len(queue)
        omitted.update(counts)
    return runs, sorted(candidates, key=_priority), dict(omitted), evidence


def _unresolved(roots, limit):
    """Keep unknown findings distinct from recorded paths and unsupported profiles."""
    from scripts import unresolved_rank

    runs, candidates, omitted, evidence = unresolved_rank.collect(roots, limit)
    _require(len(runs) == len(roots) and len(candidates) <= limit and re.fullmatch(r"[a-f0-9]{64}", evidence))
    selected, totals, seen = Counter(), Counter(), set()
    for candidate in candidates:
        positions = ("run_index", "project_index", "finding_index")
        _require(candidate.keys() == {*positions, "binding_sha256", "features"}
                 and all(type(candidate[k]) is int and 1 <= candidate[k] <= 2**31 - 1 for k in positions)
                 and candidate["run_index"] <= len(runs)
                 and re.fullmatch(r"[a-f0-9]{64}", candidate["binding_sha256"])
                 and shadow_provider.valid_unresolved_features(candidate["features"]))
        key = tuple(candidate[k] for k in positions)
        _require(key not in seen)
        seen.add(key)
        selected[key[0]] += 1
    for index, run in enumerate(runs, 1):
        counts = run["omitted"]
        _require(run.keys() == {"run_index", "scan_exit_code", "policy", "kev_triggered", "findings",
                                "unresolved", "candidates", "omitted"}
                 and all(type(run[k]) is int and run[k] >= 0 for k in
                         ("run_index", "scan_exit_code", "findings", "unresolved", "candidates"))
                 and run["run_index"] == index and run["scan_exit_code"] in (0, 1, 3)
                 and run["candidates"] == selected[index]
                 and counts.keys() <= {"witnessed", "no_path_found", "unsupported", "inventory_only", "limit"}
                 and all(type(n) is int and n > 0 for n in counts.values())
                 and run["findings"] == selected[index] + sum(counts.values())
                 and run["unresolved"] == selected[index] + counts.get("limit", 0))
        policy = run["policy"]
        _require(policy.keys() == {"fail_on", "require_complete", "new_only", "triggered"}
                 and policy["fail_on"] in ("never", "any", "high", "critical")
                 and type(policy["require_complete"]) is type(policy["triggered"]) is bool
                 and policy["new_only"] is False
                 and (run["kev_triggered"] is None or type(run["kev_triggered"]) is bool))
        totals.update(counts)
    _require(dict(totals) == omitted)
    return runs, candidates, omitted, evidence


def _baseline(args):
    if args.repairs:
        from scripts import repair_rank
        codes, candidates, omitted, evidence = repair_rank.collect([args.run, *args.compare_run], args.limit)
        policy, scope, extra = repair_rank.POLICY, "repair_priority", {"scan_exit_codes": codes}
        exit_code = codes[0]
        fingerprint = _hash([policy, codes, candidates, omitted, evidence])
    elif args.unresolved or args.compare_run:
        collect = _unresolved if args.unresolved else _batch
        runs, candidates, omitted, evidence = collect([args.run, *args.compare_run], args.limit)
        codes = [run["scan_exit_code"] for run in runs]
        policy, scope = ((_UNRESOLVED_POLICY, "unresolved_priority") if args.unresolved
                         else (_BATCH_POLICY, "review_priority"))
        extra = {"scan_exit_codes": codes, "runs": runs}
        exit_code = codes[0]
        fingerprint = _hash([policy, runs, candidates, omitted, evidence])
    else:
        exit_code, candidates, omitted = shadow_candidates.collect(args.run, args.limit, catalog=args.catalog)
        _validate_pool(exit_code, candidates, omitted, args.limit)
        candidates = sorted(candidates, key=_priority)
        policy, scope, extra = _POLICY, "review_priority", {}
    _require(len({item["binding_sha256"] for item in candidates}) == len(candidates))
    ordered = [dict(item, id=f"c{i}", evidence_id=f"e{i}")
               for i, item in enumerate(candidates, 1)]
    ids = [row["id"] for row in ordered]
    if policy == _POLICY:
        fingerprint = _hash([policy, exit_code, ordered, omitted])
    return {"format": "depreach.rank", "schema_version": 1, "policy": policy, **extra,
            "scan_unchanged": True, "scan_exit_code": exit_code, "advisory_only": True, "includes_code": False,
            "scope": scope, "candidates": ordered, "omitted": dict(omitted),
            "baseline_order": ids, "proposed_order": list(ids), "positions_changed": 0,
            "input_sha256": fingerprint,
            "provider": args.provider, "model": args.model, "dry_run": not args.live,
            "requests": 0, "input_chars": 0, "reserved_output_tokens": 0, "elapsed_ms": 0}


def _compare(args, report):
    if not report["candidates"]:
        return {"status": "skipped", "reason": "no_candidates"}
    if args.live and len(report["candidates"]) < 2:
        return {"status": "skipped", "reason": "single_candidate"}
    # Only these fixed flags and disposable identifiers may cross the provider boundary.
    packet = {"batch_id": secrets.token_hex(8), "candidates": [
        {"id": c["id"], "evidence_id": c["evidence_id"], "features": dict(c["features"])}
        for c in report["candidates"]]}
    report["batch_id"] = packet["batch_id"]
    body = shadow_provider.request(args.provider, args.model, packet, args.max_tokens)
    report["input_chars"] = len(json.dumps(body, allow_nan=False))
    if report["input_chars"] > args.max_input_chars:
        return {"status": "skipped", "reason": "input_budget"}
    if args.max_tokens > args.max_total_tokens:
        return {"status": "skipped", "reason": "output_budget"}
    if not args.live:
        return {"status": "preview", "body": body}
    report["requests"] = 1
    report["reserved_output_tokens"] = args.max_tokens
    start = time.monotonic()
    try:
        answer = shadow_provider.ask(args.provider, body, packet, args.timeout)
        if time.monotonic() - start > args.timeout:
            return {"status": "error", "reason": "time_budget"}
        status = answer["status"]
        if status == "abstained" and answer.keys() == {"status"}:
            return {"status": "abstained"}
        if status == "error" and answer.get("reason") in shadow_provider.ERROR_CODES:
            if answer["reason"] in ("missing_credentials", "invalid_request"):
                report.update(requests=0, reserved_output_tokens=0)
            return {"status": "error", "reason": answer["reason"]}
        ids = report["baseline_order"]
        order = answer["order"]
        allowed = (shadow_provider.REPAIR_CHECKS if args.repairs else
                   shadow_provider.UNRESOLVED_CHECKS if args.unresolved else shadow_provider.NEXT_CHECKS)
        if (status == "completed" and answer.keys() == {"status", "order", "next_check"}
                and type(order) is list and len(order) == len(ids) and set(order) == set(ids)
                and answer["next_check"] in allowed):
            return {"status": "completed", "proposed_order": list(order), "next_check": answer["next_check"],
                    "positions_changed": sum(x != y for x, y in zip(ids, order))}
    except Exception:
        # A transport exception can contain credentials. Never serialize it.
        return {"status": "error", "reason": "provider_unavailable"}
    finally:
        report["elapsed_ms"] = int(1000 * (time.monotonic() - start))
    return {"status": "error", "reason": "invalid_provider_response"}


def _run(args):
    destinations = [args.output.absolute()]
    if args.html:
        destinations.append(args.html.absolute())
    for source in [args.run, *args.compare_run]:
        _require(".." not in source.parts and not str(source).startswith(("//", "\\\\")))
        root = source.resolve(strict=True)
        for path in destinations:
            _require(not path.resolve().is_relative_to(root))
    report = _baseline(args)
    with _outputs(*destinations) as streams:
        result = _compare(args, report)
        if args.live:
            # Detect input drift before writing even a valid provider response.
            _require(_baseline(args)["input_sha256"] == report["input_sha256"])
        report.update(result)
        json.dump(report, streams[0], indent=2, allow_nan=False)
        if args.html:
            from scripts.shadow_html import render
            streams[1].write(render(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach rank", description=__doc__, allow_abbrev=False)
    parser.add_argument("run", type=Path, help="Trusted saved CI report with reviewed call evidence or repair proposals")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--repairs", action="store_true", help="Compare review priorities for recorded repair proposals")
    scope.add_argument("--unresolved", action="store_true",
                       help="Prioritize findings with an unknown call result and recorded limitations")
    parser.add_argument("--compare-run", type=Path, action="append", default=[],
                        help="Additional trusted CI report for calls or repairs. Repeat up to 15 times")
    parser.add_argument("--catalog", type=Path, help="Exact Python or npm catalog to include unconfirmed pairs")
    parser.add_argument("--output", "-o", required=True, type=Path, help="New ranking JSON outside the original report")
    parser.add_argument("--html", type=Path, help="New standalone HTML comparison")
    parser.add_argument("--provider", choices=ai_review.PROVIDERS, default="openai")
    parser.add_argument("--model", help="Provider model identifier. Required for live review")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Preview the request offline (default)")
    mode.add_argument("--live", action="store_true", help="Allow one provider request with anonymous candidate data")
    parser.add_argument("--limit", type=int, default=12, help="Maximum candidates from the validated report, 1 to 32")
    parser.add_argument("--max-input-chars", type=int, default=24000)
    parser.add_argument("--max-tokens", type=int, default=1024)
    parser.add_argument("--max-total-tokens", type=int, default=1024)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args(argv)
    if len(args.compare_run) > 15:
        parser.error("Use --compare-run at most 15 times.")
    if args.catalog and (args.repairs or args.compare_run or args.unresolved):
        parser.error("Use --catalog only for call review in a single run.")
    if args.live and not args.model:
        parser.error("--live requires --model")
    if args.model is None:
        args.model = "offline-preview"
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", args.model) or args.model.startswith("sk-")
            or not 1 <= args.limit <= 32 or not 128 <= args.max_tokens <= 4096
            or not 1 <= args.max_input_chars <= 512000 or not 1 <= args.max_total_tokens <= 32768
            or not 1 <= args.timeout <= 120):
        parser.error("Expected a model identifier and valid request budgets")
    try:
        result = _run(args)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, RuntimeError, OverflowError):
        print("DepReach could not validate the review inputs or reserve new ranking outputs.", file=sys.stderr)
        return 4
    exits = ", ".join(map(str, result.get("scan_exit_codes", [result["scan_exit_code"]])))
    print(f"DepReach rank {result['status']} | candidates {len(result['candidates'])} | "
          f"positions changed {result['positions_changed']} | original scan exit {exits}")
    return 0
