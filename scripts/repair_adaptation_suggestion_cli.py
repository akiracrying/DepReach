"""Inspect a recorded rename offline. No network, staging, approval or execution."""
import argparse
import sys

from scripts import repair_adaptation_selection as selection
from scripts import repair_adaptation_suggestion as suggestion
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid suggestion arguments.\n")


def _options(argv):
    parser = _Parser(prog="python -m scripts.repair_adaptation_suggestion_cli", description=__doc__,
                     allow_abbrev=False)
    parser.add_argument("mode", choices=("request", "review", "match"))
    parser.add_argument("--opt-in", action="count", default=0, required=True)
    parser.add_argument("--show-diff", action="count", default=0)
    common = {"root", "run", "revision", "upgraded", "project_id", "attempt_id", "permission", "permission_sha256"}
    recorded = {"request_sha256", "suggestion", "suggestion_sha256"}
    approved = {"failure", "failure_sha256", "catalog", "catalog_sha256", "recipe"}
    for key in sorted(common | recorded | approved):
        parser.add_argument("--" + key.replace("_", "-"), action="append", default=argparse.SUPPRESS)
    args = vars(parser.parse_args(argv))
    mode = args.pop("mode")
    diff = args.pop("show_diff")
    required = common | (recorded if mode != "request" else set()) | (approved if mode == "match" else set())
    if (args.pop("opt_in") != 1 or diff > 1 or (diff and mode != "review") or args.keys() != required
            or any(len(v) > (12 if k == "recipe" else 1) for k, v in args.items())):
        parser.error("Unsupported options")
    return mode, bool(diff), {k: v if k == "recipe" else v[0] for k, v in args.items()}


def _load(mode, options):
    args = options.copy()
    roots = [_root(_local(args[key])).resolve() for key in ("root", "run")]

    def external(key):
        path = _local(args.pop(key))
        _require(all(not path.resolve().is_relative_to(root) for root in roots))
        return _read(path, 8192)

    approval = selection._inputs(args) if mode == "match" else None
    if approval:
        for key in ("failure", "failure_sha256", "catalog", "catalog_sha256", "recipe"):
            args.pop(key)
    evidence = {}
    if mode != "request":
        evidence = dict(suggestion=external("suggestion"), request_sha256=args.pop("request_sha256"),
                        suggestion_sha256=args.pop("suggestion_sha256"))
    args["permission"] = external("permission")
    return dict(inputs=dict(args, opt_in=True), **evidence), approval


def main(argv=None):
    mode, diff, options = _options(argv)
    try:
        evidence, approval = _load(mode, options)
        if mode == "request":
            result = suggestion.request(**evidence["inputs"])
            _require(result is not None)
        elif mode == "match":
            result = suggestion.compare_approval(approval=approval, **evidence)
        elif diff:
            result = suggestion.local_diff(allow_local_diff=True, **evidence)
        else:
            result = suggestion.review(**evidence)
        _require(_load(mode, options) == (evidence, approval))
        output = result.encode("utf-8") if diff else suggestion.encode_request(result)
    except Exception:
        print("Suggestion withheld.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
