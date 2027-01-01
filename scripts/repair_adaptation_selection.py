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
