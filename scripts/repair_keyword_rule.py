"""Strict local rule for a single Python keyword change."""
import re
import sys

from packaging.utils import canonicalize_name
from packaging.version import Version
from packageurl import PackageURL

from scripts import migration
from scripts.protection_checks import _authenticated
from scripts.temporary_protection import _local, _read, _require


SELECTORS = ("module", "function", "wrapper", "old", "new")


def load_rule(raw, pin):
    try:
        rule = _authenticated((raw, pin))
        _require(rule.keys() == {"schema", "file", "sha256", "purl", "target_purl", "sites", *SELECTORS})
        _require(rule["schema"] == "depreach.python-keyword.v1")
        _require(type(rule["sites"]) is int and 1 <= rule["sites"] <= 128)
        _require(all(migration._identifier(rule[k]) for k in SELECTORS) and rule["old"] != rule["new"])
        _require(rule["module"] != rule["wrapper"])
        _require(re.fullmatch("[a-f0-9]{64}", rule["sha256"]) and rule["sha256"] != "0" * 64)
        file = rule["file"]
        _require(file.endswith(".py") and migration._identifier(file[:-3]) and not file.lower().startswith("test")
                 and not file.lower().endswith("_test.py") and file[:-3].lower() != rule["module"].lower())
        for name in (file[:-3], rule["module"]):
            _require(name.lower() not in migration._RESERVED | sys.stdlib_module_names)
        for key in ("purl", "target_purl"):
            _require(len(rule[key]) <= 256 and migration._PIN.fullmatch(rule[key]))
        old, new = (PackageURL.from_string(rule[k]) for k in ("purl", "target_purl"))
        _require(old.name == new.name == canonicalize_name(rule["module"]) and Version(old.version) < Version(new.version))
        return rule
    except Exception:
        pass
    raise ValueError("Invalid keyword rule")


def external(path, pin, roots):
    path = _local(path)
    _require(all(not path.resolve().is_relative_to(root.resolve()) for root in roots))
    return load_rule(_read(path, 8192), pin)


def _plan(*, project_id, attempt_id, **inputs):
    from scripts import python_keyword_migrate, repair_adaptation

    for value in (project_id, attempt_id):
        _require(type(value) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value))
    identity, rule, raw, changes = repair_adaptation._checked_failure(
        dict(project_id=project_id, attempt_id=attempt_id), **inputs)
    updated, edits = python_keyword_migrate.rename(raw, **{k: rule[k] for k in SELECTORS})
    _require(len(edits) == rule["sites"])
    return identity, rule, raw, updated, edits, changes


def eligible(**inputs):
    try:
        _plan(**inputs)
        return True
    except Exception:
        return False
