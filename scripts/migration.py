"""Bind a small Python API rename to an exact proposal and an external regression case."""
import hashlib
import keyword
import os
from pathlib import Path
import re
import stat
import sys

from packaging.utils import canonicalize_name
from packaging.version import Version
from packageurl import PackageURL

from scripts.discovery import check_path, redirected
from scripts.remediation import _pins
from scripts.review_catalog import _SHA, _exact, _reference, _text, read_catalog
from scripts.scan_summary import atomic_output, write_json

_FIELDS = {"schema", "purl", "target_purl", "module", "old", "new", "file", "sha256", "wrapper",
           "args", "expected", "reference"}
_MAX_SOURCE = 1024 * 1024
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,95}")
_RESERVED = {"conftest", "pytest", "setup", "sitecustomize", "usercustomize", "con", "aux", "prn", "nul",
             *(f"{group}{digit}" for group in ("lpt", "com") for digit in range(10))}
_PIN = re.compile(r"pkg:pypi/[a-z0-9]+(?:-[a-z0-9]+)*@(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){1,3}")


class _Blocked(Exception):
    """Fixed reason codes only."""


def _check(condition, reason):
    if not condition:
        raise _Blocked(reason)


def _identifier(name):
    return isinstance(name, str) and _ID.fullmatch(name) and not keyword.iskeyword(name)


def _literal(value):
    return (value is None or type(value) is bool or type(value) is int and abs(value) <= 2**53 - 1
            or isinstance(value, str) and len(value) <= 256 and (not value or value.isprintable()))


def load_rule(path, roots):
    path = Path(path).absolute()
    if any(path.resolve().is_relative_to(root.resolve()) for root in roots if root):
        raise ValueError("Keep the migration recipe outside the checkout")
    rule, raw = read_catalog(path, max_bytes=16 * 1024)
    if (not _exact(rule, _FIELDS) or type(rule["schema"]) is not int or rule["schema"] != 1
            or not all(_text(rule[k], 256, _PIN) for k in ("purl", "target_purl"))
            or not all(_identifier(rule[k]) for k in ("module", "wrapper", "old", "new"))
            or not _text(rule["file"], 99) or not rule["file"].endswith(".py")
            or not _text(rule["sha256"], 64, _SHA) or not _reference(rule["reference"])
            or not isinstance(rule["args"], list) or len(rule["args"]) > 8
            or not all(_literal(v) for v in [*rule["args"], rule["expected"]])):
        raise ValueError("Invalid migration recipe")
    source = rule["file"][:-3]
    if (not _identifier(source) or source.lower().startswith("test") or source.lower().endswith("_test")
            or source in {"self", "type", "actual", "Migration"}
            or source.lower() == rule["module"].lower() or rule["old"] == rule["new"]
            or any(name.lower() in _RESERVED | sys.stdlib_module_names for name in (source, rule["module"]))):
        raise ValueError("Unsupported migration recipe")
    return rule, hashlib.sha256(raw).hexdigest()


def regression_case(rule):
    """Build a test consisting only of validated names and escaped primitive literals."""
    module = rule["file"][:-3]
    arguments = ", ".join(ascii(arg) for arg in rule["args"])
    expected = ascii(rule["expected"])
    test = ("import unittest\n"
            f"import {module}\n\n\n"
            "class Migration(unittest.TestCase):\n"
            "    def test_contract(self):\n"
            f"        actual = {module}.{rule['wrapper']}({arguments})\n"
            f"        self.assertIs(type(actual), type({expected}))\n"
            f"        self.assertEqual(actual, {expected})\n").encode("ascii")
    _check(len(test) <= 16 * 1024, "regression_size_limit")
    return test


def _source(path, expected):
    check_path(path)
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and not redirected(info) and info.st_nlink == 1
           and 0 < info.st_size <= _MAX_SOURCE, "unsupported_migration_source")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        _check(os.path.samestat(info, os.fstat(stream.fileno())), "migration_source_changed")
        raw = stream.read(info.st_size + 1)
    _check(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == expected, "migration_source_changed")
    return raw


def _bind(root, report, proposals, rule):
    _check(len(report["projects"]) == len(proposals) == 1 and not report["errors"] and not report["skipped"],
           "requires_single_python_proposal")
    project = report["projects"][0]
    path, before, after = proposals[0]
    _check(path == root / "requirements.txt" and project["manifest"] == "requirements.txt"
           and project["provider"] == "pinned_requirements" and not project["lookup_issues"]
           and project["update"] in ("proposed", "requires_wheel_validation")
           and project["input_sha256"] == hashlib.sha256(before).hexdigest(),
           "requires_single_python_proposal")
    start, target = (PackageURL.from_string(rule[key]) for key in ("purl", "target_purl"))
    name = start.name
    _check(canonicalize_name(rule["module"]) == name == target.name and Version(start.version) < Version(target.version),
           "migration_package_mismatch")
    old, new = _pins(before), _pins(after)
    _check(old and new and name in old and old.keys() == new.keys() and old[name][2] == start.version
           and new[name][2] == target.version and all(old[key] == new[key] for key in old if key != name),
           "migration_proposal_mismatch")
    # Refuse local shadows of the distribution or ambiguous import paths.
    names = {rule["module"].lower(), rule["file"][:-3].lower()}
    with os.scandir(root) as listing:
        for i, item in enumerate(listing):
            _check(i < 10000, "migration_tree_limit")
            if item.name != rule["file"]:
                _check(item.name.lower().split(".")[0] not in names, "migration_import_shadow")


def prepare(root, output, report, proposals, recipe):
    """Verify the recipe against in-memory proposed bytes. Never consume a saved patch."""
    from scripts.python_migrate import rename_calls

    rule, digest = recipe
    data = {"schema_version": 1, "status": "blocked", "rule_sha256": digest, "edits": []}
    try:
        _bind(root, report, proposals, rule)
        app = root / rule["file"]
        raw = _source(app, rule["sha256"])
        try:
            updated, edits = rename_calls(raw, module=rule["module"], old=rule["old"],
                                          new=rule["new"], wrapper=rule["wrapper"])
        except ValueError as exc:
            code = str(exc)
            raise _Blocked(code if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else "unmodeled_migration") from None
        _check(updated != raw and edits, "no_migration_edits")
        test = regression_case(rule)
    except _Blocked as exc:
        data["reason"] = str(exc)
    except (OSError, ValueError, RecursionError, SyntaxError):
        data["reason"] = "migration_input_unavailable"
    else:
        with atomic_output(output / "regression.py") as path:
            path.write_bytes(test)
        data.update(status="preview", edits=edits, file=rule["file"], purl=rule["purl"],
                    target_purl=rule["target_purl"], before_sha256=rule["sha256"],
                    after_sha256=hashlib.sha256(updated).hexdigest(),
                    regression_sha256=hashlib.sha256(test).hexdigest())
        proposals.append((app, raw, updated))
    write_json(output / "migration.json", data)
    report["migration"] = data
    return test if data["status"] == "preview" else None


def record(output, report, tests):
    data = report["migration"]
    if tests["status"] == "passed":
        data["status"] = "verified"
    else:
        data.update(status="blocked", reason="migration_verification_failed")
    write_json(output / "migration.json", data)
