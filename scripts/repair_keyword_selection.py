"""Select one independently pinned keyword rule. No model input is accepted."""
import re

from scripts import repair_keyword_rule as rules
from scripts.protection_checks import _authenticated
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _select(*, project_id, attempt_id, root, run, revision, upgraded, failure, failure_sha256,
            catalog, catalog_sha256, recipes):
    roots = [_root(_local(p)) for p in (root, run)]
    catalog, failure = _local(catalog), _local(failure)
    _require(all(not p.resolve().is_relative_to(d.resolve()) for p in (catalog, failure) for d in roots))
    grant = _authenticated((_read(catalog, 8192), catalog_sha256))
    _require(grant.keys() == {"schema", "rules"} and grant["schema"] == "depreach.keyword-approvals.v1")
    rows = grant["rules"]
    _require(type(rows) is list and type(recipes) in (tuple, list) and 1 <= len(rows) == len(recipes) <= 12)
    matches = []
    for row, recipe in zip(rows, recipes):
        _require(type(row) is dict and row.keys() == {"project_id", "attempt_id", "failure_sha256",
                                                      "rule_sha256", "approved"})
        _require(row["approved"] is True)
        for key in ("project_id", "attempt_id"):
            _require(re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", row[key]))
        _require(re.fullmatch("[a-f0-9]{64}", row["failure_sha256"]) and row["failure_sha256"] != "0" * 64)
        rules.external(recipe, row["rule_sha256"], roots)
        if (row["project_id"], row["attempt_id"]) == (project_id, attempt_id):
            _require(row["failure_sha256"] == failure_sha256)
            matches.append((recipe, row["rule_sha256"]))
    (recipe, pin), = matches
    args = dict(project_id=project_id, attempt_id=attempt_id, root=root, run=run, revision=revision,
                upgraded=upgraded, failure=_read(failure, 8192), failure_sha256=failure_sha256,
                recipe=recipe, rule_sha256=pin)
    plan = rules._plan(**args)
    _require(_read(failure, 8192) == args["failure"] and _authenticated((_read(catalog, 8192), catalog_sha256)) == grant)
    _require(rules.external(recipe, pin, roots) == plan[1])
    return plan


def select(**inputs):
    try:
        identity, rule, *_ = _select(**inputs)
        return dict(status="eligible_for_preview", rule_sha256=identity["rule_sha256"], sites=rule["sites"])
    except Exception:
        pass
    raise ValueError("Keyword selection withheld")
