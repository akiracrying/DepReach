"""Inspect a saved upgrade offline without running project code."""
import argparse
import sys

from scripts import repair_upgrade_planner as planner
from scripts.temporary_protection import _require


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid upgrade review arguments.\n")


def _arguments(argv):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for name in ("project-id", "attempt-id", "root", "run", "revision", "upgraded"):
        parser.add_argument("--" + name, required=True, action="append")
    parser.add_argument("--option", nargs=7, action="append", default=[],
                        metavar=("FAMILY", "FAILURE", "PIN", "RULE", "PIN", "CATALOG", "PIN"))
    parser.add_argument("--show-diff", nargs=2, action="append", metavar=("SELECTION", "PIN"))
    args = vars(parser.parse_args(argv))
    diff = args.pop("show_diff")
    _require(not diff or len(diff) == 1)
    fields = ("family", "failure", "failure_sha256", "recipe", "rule_sha256", "catalog", "catalog_sha256")
    options = [dict(zip(fields, row, strict=True)) for row in args.pop("option")]
    _require(all(len(v) == 1 and v[0] for v in args.values()))
    return {k: v[0] for k, v in args.items()}, options, diff


def _diff(job, options, selection):
    from difflib import unified_diff
    from scripts import repair_adaptation, repair_keyword_preview
    from scripts.repair_adaptation_preview import _lines

    row, args = planner._selected(job, options, selection)
    planner._suite(job)
    if row["family"] == "keyword":
        text = repair_keyword_preview._preview(args, True).decode()
    else:
        _, rule, _, changes = repair_adaptation._bound(**args)
        _, raw, updated = repair_adaptation._plan(args)
        (_, before, after), = changes
        pairs = (("requirements.txt", before, after), (rule["file"], raw, updated))
        text = "".join(line for name, old, new in pairs
                       for line in unified_diff(_lines(old), _lines(new), "a/" + name, "b/" + name))
    _require(planner.select(job, options, selection) == row)
    return text


def main(argv=None):
    try:
        job, options, diff = _arguments(argv)
        if diff:
            path, pin = diff[0]
            print(_diff(job, options, (planner._read(planner._local(path), 8192), pin)), end="")
            return 0
        result = planner.plan(job, options)
        print("Saved diagnosis", result["diagnosis"], "with scan exit code", result["scan_exit_code"])
        if result["choices"]:
            print("Failed upgrade from", result["purl"], "to", result["target_purl"])
            print("Eligible migrations", ", ".join(item["family"] for item in result["choices"]))
            print("Owner selection required." if len(result["choices"]) > 1 else "Review the approved migration.")
        else:
            print("Blocked. Check the failed run, source, rule and independent approval catalog.")
        print("Direct dependencies only. Transitive coverage remains unverified.")
        return 0 if result["choices"] else 2
    except Exception:
        print("Upgrade review withheld.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
