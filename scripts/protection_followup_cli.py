"""Inspect one pre-authorized local temporary protection review."""
from datetime import datetime
import json
import re
import sys

from scripts import protection_followup as api
from scripts.protection_review import _Parser
from scripts.temporary_protection import _date, _local, _read, _require


def _view(args):
    _require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", args.at))
    now = datetime.fromisoformat(args.at[:-1] + "+00:00")
    evidence = dict(evaluated_at=now)
    inputs = dict(evidence=evidence, prior_report=_local(args.prior_report))
    files = {}

    def read(path, limit=8192):
        path = _local(path)
        raw = _read(path, limit)
        _require(path not in files)
        files[path] = (raw, limit)
        return raw

    for key in ("packet", "approval", "receipt", "latest"):
        path, pin = getattr(args, key), getattr(args, key + "_sha256")
        _require((path is None) == (pin is None))
        if path is not None:
            target = inputs if key == "latest" else evidence
            target[key] = (read(path, 8 << 20 if key == "latest" else 8192), pin)
    if args.after_suite is not None or args.observed_sha256 is not None or args.receipt is not None:
        _require(all((args.receipt, args.after_suite, args.observed_sha256, args.approval)))
        evidence.update(after_suite=read(args.after_suite), observed_sha256=args.observed_sha256)
    inputs["scope"] = read(args.scope)
    _require(_date(api.checks.evidence._json(inputs["scope"])["scanned_on"]) <= now.date())
    scan = {k: getattr(args, k) for k in ("root", "source", "current_report", "current_sha256", "scanned_on")}
    if any(v is not None for v in scan.values()):
        _require(all(scan.values()) and args.latest)
        inputs["scan"] = scan
    result = api.follow_up(**inputs)
    _require(result["application"] in ("missing", "verified") and result["inventory"] != "stale"
             and (args.latest is None or result["upstream"] != "unavailable"))
    _require(all(_read(path, limit) == raw for path, (raw, limit) in files.items()))
    return dict(result, schema="depreach.protection-followup.v1",
                limitation="Offline evidence only. Risk remains open. Removal requires independent review.")


def main(argv=None):
    parser = _Parser(allow_abbrev=False, description=__doc__)
    for key in ("packet", "packet-sha256", "scope", "prior-report", "at"):
        parser.add_argument("--" + key, required=True, action="append")
    for key in ("approval", "approval-sha256", "receipt", "receipt-sha256", "after-suite",
                "observed-sha256", "latest", "latest-sha256", "root", "source", "current-report",
                "current-sha256", "scanned-on"):
        parser.add_argument("--" + key, action="append")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        for key, values in vars(args).items():
            if values is not None and key != "json":
                _require(len(values) == 1 and values[0])
                setattr(args, key, values[0])
        view = _view(args)
        if args.json:
            print(json.dumps(view, sort_keys=True, allow_nan=False))
        else:
            print(f"Review {view['review']} is {view['approval']}. Application is {view['application']}.")
            print(f"Protection is {view['protection']}. Review by {view['review_by']} UTC.")
            print("Upstream", view["upstream"].replace("_", " "), view["candidate"] or "")
            for item in view["copies"]:
                print("Project", item["project_number"], "upgrade", item["upgrade"])
            print("Next check", view["next_check"].replace("_", " "))
            print(view["limitation"])
        return 0
    except Exception:
        print("Protection follow-up withheld.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
