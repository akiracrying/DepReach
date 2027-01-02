"""Local reviewer access to the exact inverse diff after an authenticated clean rescan."""
import json
import sys

from scripts import protection_checks as checks
from scripts import protection_cleanup_review as review
from scripts import protection_rescan as rescan
from scripts import temporary_protection as protection
from scripts.discovery import check_path
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _verified(inputs):
    _require(rescan.eligible(**inputs) is True)
    receipt = checks._authenticated((inputs["receipt"], inputs["receipt_sha256"]))
    packet = checks._authenticated((inputs["packet"], receipt["packet_sha256"]))
    review = inputs["review_inputs"]
    root, folder = _local(review["root"]), _local(review["candidate_dir"])
    source = review["source"]
    result = protection.preview(root, source, review["rule_path"], "limit_bytes", inverse=True)
    for key in ("original_sha256", "candidate_sha256"):
        _require(result[key] == packet[key])
    saved = _read(folder / "review.json", 65536)
    _require(saved == (json.dumps(result, sort_keys=True) + "\n").encode()
             and checks._digest(saved) == packet["review_sha256"]
             and checks._digest(_read(_local(review["scope"]), 65536)) == packet["scope_sha256"]
             and checks._digest(_read(_local(review["rule_path"]), 8192)) == packet["rule_sha256"])
    restored = _read(folder / "candidate.py", 16384)
    candidate = _local(inputs["candidate_root"])
    _require(checks._digest(restored) == packet["candidate_sha256"] and _read(candidate / source, 16384) == restored)
    rescan._candidate(candidate, review, packet, receipt)
    return packet, result["diff"]


def preview(**inputs):
    """Return a sensitive local review only. Never accept or apply a caller's patch."""
    try:
        packet, diff = _verified(inputs)
        return dict(recommendation=packet["recommendation"], approval=packet["approval"], diff=diff)
    except Exception:
        pass
    raise ValueError("Cleanup preview withheld")


class _CheckGap(ValueError):
    """Fixed refusal messages only, never caller data."""


def _failed_baseline(inputs):
    # Diagnose only a matched, host-pinned pair. This cannot authorize cleanup.
    artifacts, before = checks._separate("before", inputs["before_suite"], inputs["before_regression"])
    other, after = checks._separate("after", inputs["after_suite"], inputs["after_regression"])
    keys = ("revision", "environment_sha256", "suite_sha256", "tests", "regression_sha256")
    return (artifacts == other and review.runner._matching_suites(dict(before=before, after=after))
            and all(before[k] == after[k] == inputs[k] for k in keys)
            and before["status"] == "failed" and type(before["exit_code"]) is int and before["exit_code"] > 0)


def _run(args):
    locations = [_root(_local(getattr(args, name))).resolve(strict=True) for name in (
        "root", "prior_report", "current_report", "candidate_dir", "candidate_root", "rescan_report")]
    files = {}
    seen = set()
    for key in (*review._FILES, "packet", "receipt", "advisories"):
        path = _local(getattr(args, key))
        try:
            check_path(path)
        except FileNotFoundError:
            if not args.retained_check or key not in review._RESULTS:
                raise
            if key.endswith("_regression"):
                raise _CheckGap("Regression result missing. Retain the guard.")
            raise _CheckGap("Suite result missing. Retain the guard.")
        resolved = path.resolve(strict=True)
        _require(resolved not in seen and all(not resolved.is_relative_to(base) for base in locations))
        seen.add(resolved)
        files[key] = _read(path, 8 << 20 if key == "advisories" else 8192)

    _require(checks._digest(files["packet"]) == args.packet_sha256)
    _require(checks._digest(files["advisories"]) == args.advisories_sha256)
    manifest = checks._authenticated((files["manifest"], args.manifest_sha256))
    _require(manifest.keys() == {"revision", "environment_sha256", "suite_sha256", "tests",
                                 "regression_sha256", "results_sha256"})
    pins = manifest.pop("results_sha256")
    _require(type(pins) is dict and pins.keys() == set(review._RESULTS))
    # Bind the same host inputs as the removal packet command. The rescan
    # reader rebuilds that packet and checks it against the exact saved bytes.
    inputs = dict(
        root=args.root, source=args.source, rule_path=args.rule, prior_report=args.prior_report,
        current_report=args.current_report, scope=args.scope, snapshot=args.snapshot, candidate_dir=args.candidate_dir,
        forward_packet=files["forward_packet"], forward_sha256=args.forward_sha256,
        forward_scope=files["forward_scope"], forward_results={k: files["forward_" + k] for k in review._RESULTS},
        **manifest, **{k: (files[k], pins[k]) for k in review._RESULTS})
    if args.retained_check and _failed_baseline(inputs):
        raise _CheckGap("Original suite failed. Retain the guard.")
    from scripts.protection_handoff import handoff
    reader = handoff if args.handoff else preview
    result = reader(review_inputs=inputs, packet=files["packet"], candidate_root=args.candidate_root,
                     report=args.rescan_report, advisories=args.advisories, run_id=args.run_id,
                     receipt=files["receipt"], receipt_sha256=args.receipt_sha256)
    for key, raw in files.items():
        _require(_read(_local(getattr(args, key)), len(raw)) == raw)
    if args.retained_check:
        return ("Retain regression SHA-256 " + inputs["regression_sha256"]
                + " after removal. Owner approval is pending. Risk remains open.")
    return result


def main(argv=None):
    parser = review._Parser(prog="python -m scripts.protection_cleanup_preview",
                            description=__doc__, allow_abbrev=False)
    parser.add_argument("root")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--retained-check", action="count", default=0,
                        help="Show which regression check to keep after removal")
    output.add_argument("--handoff", action="count", default=0, help="Print pending review metadata only")
    output.add_argument("--show-diff", action="count", default=0, help="Print the sensitive removal diff only")
    for key in ("source", "rule", "prior_report", "current_report", "snapshot", "scope",
                "candidate_dir", "manifest_sha256", "forward_sha256", *review._FILES,
                "packet", "packet_sha256", "candidate_root", "rescan_report", "advisories",
                "advisories_sha256", "run_id", "receipt", "receipt_sha256"):
        parser.add_argument("--" + key.replace("_", "-"), action="append", required=True)
    args = parser.parse_args(argv)
    if args.retained_check > 1 or args.show_diff > 1 or args.handoff > 1:
        parser.error("Repeated option")
    for key, values in vars(args).items():
        if key not in ("root", "show_diff", "handoff", "retained_check"):
            if len(values) != 1:
                parser.error("Repeated option")
            setattr(args, key, values[0])
    try:
        result = _run(args)
    except _CheckGap as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("Cleanup preview withheld.", file=sys.stderr)
        return 1
    if args.retained_check:
        print(result)
    elif args.handoff:
        print(json.dumps(result, sort_keys=True))
    elif args.show_diff:
        sys.stdout.buffer.write(result["diff"].encode("utf-8"))
    else:
        print(json.dumps({key: result[key] for key in ("recommendation", "approval")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
