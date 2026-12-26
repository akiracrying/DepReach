"""Authorize a byte-exact, externally reviewed feature flag edit for one open risk.

The caller supplies current in-memory scan results and an explicit has_fix_hint
boolean per PURL. The captured manifest, policy and rule must be rechecked by
the caller before applying a proposal. This module never writes the project.
"""
import hashlib
import json
import os
import re
import stat
from datetime import date, datetime, timezone
from pathlib import Path

from scripts import discovery, flag_edit
from scripts.mitigations import _identifier, validate_policy
from scripts.polyglot import _cdx_package


_HASHES = ("before_sha256", "after_sha256", "mitigations_sha256")
_FIELDS = {"schema_version", "manifest", "purl", "advisory", "file", "keys", *_HASHES}
_FILES = ("feature-flags.json", "config/feature-flags.json")
_SHA = re.compile(r"[0-9a-f]{64}")
_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,62}")
_FORBIDDEN = {"constructor", "prototype", "tostring", "tolocalestring", "valueof",
              "hasownproperty", "isprototypeof", "propertyisenumerable"}
_SEGMENT = re.compile(r"[a-zA-Z0-9_@][a-zA-Z0-9_@.-]{0,127}")


def _require(condition, code="invalid_rule"):
    if not condition:
        raise ValueError(code)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _checked(path):
    path = path.absolute()
    _require(not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
             and not any(":" in part for part in path.parts[1:]))
    discovery.check_path(path)
    return path


def _read(path, limit):
    """Single bounded capture. Reject redirected ancestors and multiple links."""
    path = _checked(path)
    first = path.lstat()
    _require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1 and not discovery.redirected(first))
    if first.st_size > limit:
        raise flag_edit.Blocked("flag_file_limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        _require(os.path.samestat(first, opened) and opened.st_nlink == 1 and opened.st_size == first.st_size)
        raw = stream.read(first.st_size + 1)
    last = _checked(path).lstat()
    _require(os.path.samestat(first, last) and last.st_nlink == 1 and len(raw) == first.st_size == last.st_size
             and first.st_mtime_ns == last.st_mtime_ns and not discovery.redirected(last))
    return raw


def _unique(items):
    obj = {}
    for key, value in items:
        _require(key not in obj)
        obj[key] = value
    return obj


def _manifest(name):
    parts = name.split("/")
    return (len(name) <= 1024 and len(parts) <= discovery.MAX_DEPTH + 1
            and all(_SEGMENT.fullmatch(part) and not part.endswith(".") and part not in discovery.EXCLUDED
                    and not re.fullmatch(r"(?i)(?:aux|con|prn|nul|com[0-9]|lpt[0-9])(?:\..*)?", part)
                    for part in parts)
            and discovery._reader(parts[-1]) is not None)


def _purl(value):
    if len(value) > 2048 or not value.startswith("pkg:"):
        return False
    package = _cdx_package({"purl": value})
    if not package or package.to_string() != value or package.qualifiers or package.subpath:
        return False
    if package.type in {"pypi", "cargo", "nuget", "gem"} and package.namespace:
        return False
    if package.type == "npm" and package.namespace:
        return bool(re.fullmatch(r"@[a-zA-Z0-9_][a-zA-Z0-9_.-]*", package.namespace))
    return True


def _validate(rule, *, loaded=False):
    hashes = (*_HASHES, "rule_sha256") if loaded else _HASHES
    _require(isinstance(rule, dict) and rule.keys() == (_FIELDS | {"rule_sha256"} if loaded else _FIELDS)
             and type(rule["schema_version"]) is int and rule["schema_version"] == 1
             and all(isinstance(rule[key], str) for key in rule.keys() - {"schema_version", "keys"})
             and all(_SHA.fullmatch(rule[key]) for key in hashes)
             and rule["before_sha256"] != rule["after_sha256"]
             and rule["file"] in _FILES and _manifest(rule["manifest"]) and _purl(rule["purl"])
             and _identifier(rule["advisory"])
             and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*(?:[:/][a-zA-Z0-9][a-zA-Z0-9_.-]*)*", rule["advisory"])
             and isinstance(rule["keys"], list) and 1 <= len(rule["keys"]) <= 8
             and all(isinstance(key, str) and _KEY.fullmatch(key) and key.lower() not in _FORBIDDEN
                     for key in rule["keys"]))


def load(path: Path, root: Path) -> dict:
    """Read one operator-supplied JSON file outside the scanned checkout."""
    try:
        path, root = _checked(path), _checked(root)
        resolved = path.resolve(strict=True)
        _require(root.is_dir() and not resolved.is_relative_to(root.resolve(strict=True)))
        # Also compare directory identities on filesystems with path aliases.
        original = root.lstat()
        _require(not any(os.path.samestat(original, part.lstat()) for part in resolved.parents))
        raw = _read(path, 16 * 1024)
        rule = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        _validate(rule)
        return {**rule, "rule_sha256": _sha(raw)}
    except (OSError, ValueError, RecursionError, OverflowError, TypeError, flag_edit.Blocked):
        raise ValueError("invalid_flag_rule") from None


def _inventory_allowed(project):
    # A standalone exact pin is valid evidence for its own version. No other
    # inventory gap can authorize a change to application behavior.
    reasons = project.get("inventory_reasons")
    if project.get("completeness") == "complete":
        return reasons == []
    return (project.get("completeness") == "partial"
            and reasons == ["transitive_closure_not_established"])


def _select(rule, report, risks):
    """Use only the selected project's scan and the exact installed PURL."""
    if not isinstance(report, dict) or report.get("mitigations_sha256") != rule["mitigations_sha256"]:
        raise flag_edit.Blocked("policy_mismatch")
    projects = report.get("projects")
    if (report.get("errors") != [] or report.get("skipped") != [] or not isinstance(projects, list)
            or any(not isinstance(p, dict) or p.get("status") != "scanned"
                   or p.get("lookup_issues") != [] or not _inventory_allowed(p) for p in projects)):
        raise flag_edit.Blocked("scan_incomplete")
    selected = [p for p in projects if p.get("manifest") == rule["manifest"]]
    if len(selected) != 1:
        raise flag_edit.Blocked("manifest_mismatch")
    packages = selected[0].get("packages")
    if (not isinstance(packages, list) or not isinstance(risks, list)
            or selected[0].get("versions_checked", len(packages)) != len(packages)):
        raise flag_edit.Blocked("scan_incomplete")
    matches = []
    for risk in risks:
        if not isinstance(risk, dict) or risk.get("purl") != rule["purl"]:
            continue
        aliases = risk.get("aliases")
        if not isinstance(aliases, list):
            raise flag_edit.Blocked("scan_incomplete")
        ids = {_identifier(value) for value in [risk.get("advisory"), *aliases]}
        ids.discard(None)
        if _identifier(rule["advisory"]) in ids:
            matches.append((risk, ids))
    if not matches or rule["purl"] not in packages:
        raise flag_edit.Blocked("risk_not_found")
    if len(matches) != 1:
        raise flag_edit.Blocked("ambiguous_risk")
    return matches[0]


def _authorize(rule, risk, ids, evidence):
    detail = risk.get("mitigation")
    action = risk.get("next_action")
    if (risk.get("has_fix_hint") is not False or risk.get("candidate_version") is not None
            or risk.get("plan_status") not in (None, "no_version_evidence")
            or risk.get("fix_status") in ("fix_available", "conflicting", "candidate")
            or (isinstance(detail, dict) and detail.get("upstream") == "fix_available")):
        raise flag_edit.Blocked("fix_evidence")
    inactive = "inactive_mitigation"
    if (risk.get("status") != "open" or not isinstance(detail, dict) or not isinstance(action, dict)
            or _identifier(detail.get("advisory")) not in ids):
        raise flag_edit.Blocked(inactive)
    expires = detail.get("review_by")
    try:
        _require(isinstance(expires, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", expires))
        review = date.fromisoformat(expires)
    except ValueError:
        raise flag_edit.Blocked(inactive) from None
    evidence["review_by"] = expires
    if (review < datetime.now(timezone.utc).date() or risk.get("mitigation_status") != "active"
            or risk.get("fix_status") != "no_fix_available" or detail.get("upstream") != "no_fix_available"
            or action.get("kind") != "verify_mitigation" or action.get("review_by") != expires
            or action.get("owner") != detail.get("owner")):
        raise flag_edit.Blocked(inactive)
    try:
        validate_policy({"schema_version": 1, "mitigations": [{**detail, "purl": rule["purl"]}]})
    except (TypeError, ValueError):
        raise flag_edit.Blocked(inactive) from None


def prepare(root: Path, rule: dict, report: dict, risks: list[dict]):
    """Return redacted evidence and a proposed edit, leaving every risk open."""
    evidence = {"status": "blocked", "project_tests": "not_run", "effect": "unverified"}
    try:
        _validate(rule, loaded=True)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return {**evidence, "reason": "invalid_rule"}, None
    evidence.update({key: rule[key] for key in ("file", "rule_sha256", "before_sha256", "after_sha256")})
    try:
        risk, ids = _select(rule, report, risks)
        _authorize(rule, risk, ids, evidence)
        path = root / rule["file"]
        raw = _read(path, flag_edit._MAX_BYTES)
        current = _sha(raw)
        if current not in (rule["before_sha256"], rule["after_sha256"]):
            raise flag_edit.Blocked("before_mismatch")
        updated = flag_edit.disable(raw, rule["keys"])
        if _sha(updated) != rule["after_sha256"]:
            raise flag_edit.Blocked("after_mismatch")
        if raw == updated:
            return {**evidence, "status": "already_disabled"}, None
        return {**evidence, "status": "proposed"}, (path, raw, updated)
    except flag_edit.Blocked as exc:
        return {**evidence, "reason": exc.reason}, None
    except (OSError, ValueError):
        return {**evidence, "reason": "unsafe_flag_file"}, None
