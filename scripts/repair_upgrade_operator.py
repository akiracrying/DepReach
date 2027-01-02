"""Validate a local upgrade handoff. Put planner arguments after --."""
import json
import sys

from scripts import repair_keyword_review, repair_upgrade_cli, repair_upgrade_review
from scripts.temporary_protection import _local, _read, _require


def _load(argv):
    parser = repair_upgrade_cli._Parser(description=__doc__, allow_abbrev=False)
    for name in ("selection", "selection-sha256", "destination", "report", "advisories",
                 "releases", "evidence-dir", "host-sha256"):
        parser.add_argument("--" + name, required=True, action="append")
    split = argv.index("--") if "--" in argv else len(argv)
    parsed = vars(parser.parse_args(argv[:split]))
    _require(all(len(v) == 1 and v[0] for v in parsed.values()))
    args = {k: v[0] for k, v in parsed.items()}
    job, options, diff = repair_upgrade_cli._arguments(argv[split + 1:])
    _require(not diff)
    selection = (_read(_local(args.pop("selection")), 8192), args.pop("selection_sha256"))
    evidence = repair_keyword_review._load(dict(args, root=job["root"], run=job["run"]))
    checks = evidence.pop("checks")
    checks.pop("inputs")
    if evidence["installed"] is None:
        evidence.pop("installed")
    return dict(job=job, options=options, selection=selection, checks=checks, rescan=evidence)


def main(argv=None):
    try:
        args = _load(list(sys.argv[1:] if argv is None else argv))
        result = repair_upgrade_review.handoff(**args)
        keys = ("family", "original", "suite", "tests", "regression", "rescan", "coverage",
                "transitive", "installed", "risk", "approval", "merge")
        print(json.dumps({k: result[k] for k in keys}, sort_keys=True, allow_nan=False))
        return 0
    except Exception:
        print("Upgrade verification withheld.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
