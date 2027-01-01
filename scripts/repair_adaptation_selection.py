"""Local read-only diagnosis and selection of one approved Python call rename."""
from scripts import repair_adaptation as adaptation


def preview(**inputs):
    """Check the exact rename in memory without exposing any supplied text."""
    try:
        adaptation._plan(inputs)
    except Exception:
        return dict(diagnosis="unconfirmed", eligible=False, adaptation="withheld",
                    next_action="review_evidence", risk="open")
    return dict(diagnosis="after_failed", eligible=True, adaptation="single_python_call_rename",
                next_action="stage_for_isolated_checks", risk="open")


def _select(*, project_id, attempt_id, catalog, catalog_sha256, recipes, failure_inputs):
    import re
    from scripts import migration
    from scripts.protection_checks import _authenticated
    from scripts.temporary_protection import _local, _require

    data = _authenticated((catalog, catalog_sha256))
    _require(data.keys() == {"schema", "rules"} and data["schema"] == "depreach.rename-approvals.v1")
    rows = data["rules"]
    _require(type(rows) is list and type(recipes) in (tuple, list) and 1 <= len(rows) == len(recipes) <= 12)
    _require(failure_inputs.keys() == {"root", "run", "revision", "upgraded", "failure", "failure_sha256"})
    failure = _authenticated((failure_inputs["failure"], failure_inputs["failure_sha256"]))
    roots = [_local(failure_inputs[key]) for key in ("root", "run")]
    matches = []
    for row, recipe in zip(rows, recipes):
        _require(type(row) is dict and row.keys() == {"project_id", "attempt_id", "failure_sha256",
                                                      "rule_sha256", "approved"})
        _require(row["approved"] is True)
        for key in ("project_id", "attempt_id"):
            _require(type(row[key]) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", row[key]))
        _require(type(row["failure_sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", row["failure_sha256"])
                 and row["failure_sha256"] != "0" * 64)
        rule, pin = migration.load_rule(_local(recipe), roots)
        _require(pin == row["rule_sha256"])
        if (row["project_id"], row["attempt_id"], row["failure_sha256"]) == (
                project_id, attempt_id, failure_inputs["failure_sha256"]):
            _require(rule["purl"] == failure["purl"] and rule["target_purl"] == failure["target_purl"]
                     and rule["sha256"] == failure["source_sha256"])
            matches.append(dict(failure_inputs, recipe=recipe, rule_sha256=pin))
    selected, = matches
    _require(preview(**selected)["eligible"])
    return selected


def select(**inputs):
    """Return only the selected rule fingerprint and fixed preview fields."""
    try:
        selected = _select(**inputs)
        result = preview(**selected)
        if result["eligible"]:
            return dict(result, rule_sha256=selected["rule_sha256"])
    except Exception:
        pass
    raise ValueError("Selection withheld")


def _inputs(options):
    from scripts.reach_entrypoints import _root
    from scripts.temporary_protection import _local, _read, _require

    root, run = (_root(_local(options[key])) for key in ("root", "run"))
    failure, catalog = (_local(options[key]) for key in ("failure", "catalog"))
    for path in (failure, catalog):
        _require(all(not path.resolve().is_relative_to(base.resolve()) for base in (root, run)))
    evidence = dict(root=root, run=run, upgraded=_local(options["upgraded"]), revision=options["revision"],
                    failure=_read(failure, 8192), failure_sha256=options["failure_sha256"])
    return dict(project_id=options["project_id"], attempt_id=options["attempt_id"], failure_inputs=evidence,
                catalog=_read(catalog, 8192), catalog_sha256=options["catalog_sha256"],
                recipes=[_local(p) for p in options["recipe"]])


def _destination(catalog, attempt_id):
    from scripts.temporary_protection import _local
    return _local(_local(catalog).parent / ("attempt-" + attempt_id))


def main(argv=None):
    import argparse
    import json
    import sys
    from scripts.temporary_protection import _local, _require

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            self.exit(2, "Invalid selection arguments.\n")

    parser = Parser(prog="python -m scripts.repair_adaptation_selection", description=__doc__, allow_abbrev=False)
    for name in ("root", "run", "revision", "upgraded", "failure", "failure-sha256",
                 "project-id", "attempt-id", "catalog", "catalog-sha256", "recipe", "destination"):
        parser.add_argument("--" + name, action="append", required=name != "destination")
    options = vars(parser.parse_args(argv))
    recipes = options.pop("recipe")
    if len(recipes) > 12 or any(values and len(values) != 1 for values in options.values()):
        parser.error("Invalid option count")
    options = {k: v[0] for k, v in options.items() if v}
    options["recipe"] = recipes
    try:
        inputs = _inputs(options)
        result = select(**inputs)
        _require(_inputs(options) == inputs)
        if "destination" in options:
            target = _destination(options["catalog"], inputs["attempt_id"])
            _require(_local(options["destination"]) == target)
            _require(_inputs(options) == inputs)
            selected = _select(**inputs)
            _require(selected["rule_sha256"] == result["rule_sha256"])
            import os
            from pathlib import Path
            from tempfile import TemporaryDirectory
            from scripts.temporary_protection_demo import _publish

            _require(not os.path.lexists(target))
            with TemporaryDirectory(prefix=".selection-", dir=target.parent) as work:
                staged = Path(work) / "candidate-output"
                plan = adaptation.export(destination=staged, **selected)
                _require(_select(**inputs) == selected and adaptation._verify(staged, selected) == plan)
                _require(_inputs(options) == inputs)
                _publish(staged, target)
            result.update(next_action="run_isolated_checks", staged=True)
    except Exception:
        print("Selection withheld.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
