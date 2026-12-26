"""Local rule authorization on synthetic live risks. No mutation, subprocesses or requests."""
import copy
import hashlib
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import flag_rule
from scripts.mitigations import open_risks
from scripts.remediation import build_plan


_PURL = "pkg:pypi/demo@1.0"
_CVE = "CVE-2099-11111"
_ALIAS = "TEST-1"
_SECRET = "private-fixture-text"
_BEFORE = b'{\r\n "features": {"exporter": true, "related": true}, "secret": "private-fixture-text"\r\n}\r\n'
_AFTER = _BEFORE.replace(b"true", b"false", 1)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _encode(data):
    return (json.dumps(data, indent=2) + "\n").encode()


def _risks(policy, rows=None, today=None):
    if rows is None:
        rows = [{"purl": _PURL, "cve": _CVE, "aliases": [_ALIAS]}]
    risks = open_risks(rows, build_plan(rows), policy=policy, today=today)
    for risk in risks:
        risk["has_fix_hint"] = any(row.get("vdb_fix_versions") or row.get("osv_fix_versions")
                                   for row in rows if row["purl"] == risk["purl"])
    return risks


@pytest.fixture
def case(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution permitted")

    for name in ("socket.socket.connect", "socket.getaddrinfo", "requests.Session.request", "subprocess.Popen"):
        monkeypatch.setattr(name, forbidden)
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.0\n")
    (root / "feature-flags.json").write_bytes(_BEFORE)
    policy = {"schema_version": 1, "mitigations": [
        {"purl": _PURL, "advisory": _CVE, "upstream": "no_fix_available",
         "owner": _SECRET, "review_by": "9999-12-31", "reference": "https://vendor.invalid/bulletin",
         "measures": ["Verify that the optional integration is disabled."]}]}
    rule = {"schema_version": 1, "manifest": "requirements.txt", "purl": _PURL, "advisory": _ALIAS,
            "file": "feature-flags.json", "keys": ["features", "exporter"], "before_sha256": _sha(_BEFORE),
            "after_sha256": _sha(_AFTER), "mitigations_sha256": _sha(_encode(policy))}
    report = {"projects": [{"manifest": rule["manifest"], "status": "scanned", "packages": [_PURL],
                            "versions_checked": 1, "lookup_issues": [], "completeness": "partial",
                            "inventory_reasons": ["transitive_closure_not_established"]}],
              "errors": [], "skipped": [], "mitigations_sha256": rule["mitigations_sha256"]}
    path = tmp_path / "trusted rule.json"
    path.write_bytes(_encode(rule))
    return SimpleNamespace(root=root, path=path, rule=rule, policy=policy, report=report, risks=_risks(policy))


def _prepare(case):
    case.path.write_bytes(_encode(case.rule))
    rule = flag_rule.load(case.path, case.root)
    original = copy.deepcopy((rule, case.report, case.risks))
    evidence, proposal = flag_rule.prepare(case.root, rule, case.report, case.risks)
    assert original == (rule, case.report, case.risks)
    assert set(evidence) <= {"status", "reason", "file", "rule_sha256", "before_sha256", "after_sha256",
                             "review_by", "project_tests", "effect"}
    assert evidence["project_tests"] == "not_run" and evidence["effect"] == "unverified"
    assert not any(token in json.dumps(evidence) for token in (_PURL, _ALIAS, _CVE, "exporter", _SECRET, "https:"))
    assert evidence["rule_sha256"] == _sha(case.path.read_bytes())
    return evidence, proposal


def _blocked(case, reason):
    evidence, proposal = _prepare(case)
    assert proposal is None and evidence["status"] == "blocked" and evidence["reason"] == reason


@pytest.mark.parametrize("name", ["feature-flags.json", "config/feature-flags.json"])
@pytest.mark.parametrize("advisory", [_ALIAS, _CVE.lower()])
def test_alias_or_primary_advisory_only_proposes_authenticated_bytes(case, name, advisory):
    case.rule.update(file=name, advisory=advisory)
    path = case.root / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(_BEFORE)
    evidence, proposal = _prepare(case)
    assert evidence == {"status": "proposed", "project_tests": "not_run", "effect": "unverified",
                        "file": name, "before_sha256": _sha(_BEFORE), "after_sha256": _sha(_AFTER),
                        "review_by": "9999-12-31", "rule_sha256": _sha(case.path.read_bytes())}
    assert proposal == (path, _BEFORE, _AFTER)
    assert path.read_bytes() == _BEFORE and case.risks[0]["status"] == "open"
    path.write_bytes(_AFTER)
    repeated, proposal = _prepare(case)
    assert repeated == {**evidence, "status": "already_disabled"} and proposal is None


def test_digest_binds_external_rule_bytes_even_with_equivalent_json(case, monkeypatch):
    monkeypatch.chdir(case.root)
    original = flag_rule.load(Path("..") / case.path.name, case.root)
    assert original == {**case.rule, "rule_sha256": _sha(_encode(case.rule))}
    case.path.write_bytes(_encode(case.rule) + b" ")
    assert flag_rule.load(case.path, case.root)["rule_sha256"] != original["rule_sha256"]


@pytest.mark.parametrize("manifest,purl", [
    ("packages/@team/service/package-lock.json", "pkg:npm/%40team/demo@1.2.3"),
    ("other/requirements.txt", "pkg:pypi/demo@1.0"), ("requirements-prod.txt", "pkg:pypi/demo@1.0"),
    ("sub/Cargo.lock", "pkg:cargo/feature@1.2.3"), ("go.mod", "pkg:golang/example.org/demo@v1.2.3"),
    ("inputs/app.sbom.json", "pkg:maven/com.example/demo@1.2"),
])
def test_exact_versioned_inventory_coordinates(case, manifest, purl):
    case.rule.update(manifest=manifest, purl=purl)
    case.path.write_bytes(_encode(case.rule))
    assert flag_rule.load(case.path, case.root)["manifest"] == manifest


@pytest.mark.parametrize("field,value", [
    ("schema_version", 1.0), ("schema_version", True), ("schema_version", 2),
    ("exec", _SECRET), ("url", "https://vendor.invalid/"), ("rule_sha256", "a" * 64),
    ("before_sha256", _sha(_AFTER)), ("after_sha256", "A" * 64), ("mitigations_sha256", "a" * 63),
    ("file", "conf/feature-flags.json"), ("file", "../feature-flags.json"), ("file", "config\\feature-flags.json"),
    ("file", "/feature-flags.json"), ("file", "requirements.txt"), ("file", "feature-flags.json:stream"),
    ("manifest", "app.py"), ("manifest", "/requirements.txt"), ("manifest", "C:/requirements.txt"),
    ("manifest", "app\\requirements.txt"), ("manifest", "**/requirements.txt"), ("manifest", "requirements-*.txt"),
    ("manifest", ".hidden/requirements.txt"), ("manifest", "con/requirements.txt"),
    ("manifest", "a/../requirements.txt"), ("manifest", "./requirements.txt"), ("manifest", "a//requirements.txt"),
    ("manifest", "node_modules/package-lock.json"), ("manifest", "x/" * 65 + "requirements.txt"),
    ("manifest", ["requirements.txt"]), ("manifest", "a/requirements.txt\n"),
    ("keys", []), ("keys", "features.exporter"), ("keys", ["__proto__"]), ("keys", ["x", "constructor"]),
    ("keys", ["ProTotYpe"]), ("keys", ["valueOf"]), ("keys", ["key"] * 9), ("keys", ["A" * 64]),
    ("keys", [None]), ("keys", ["features.exporter"]), ("keys", ["0"]), ("keys", ["x\n"]),
    ("purl", "https://private.invalid/a"), ("purl", "pkg:pypi/demo"), ("purl", "pkg:pypi/demo@*"),
    ("purl", "pkg:pypi/demo@>=1.0"), ("purl", "pkg:pypi/demo@1.0#foo"), ("purl", "pkg:pypi/user/demo@1"),
    ("purl", "pkg:pypi/demo@1.0?repository_url=private"), ("purl", "pkg:npm/team/demo@1.2.3"),
    ("purl", "pkg:npm/demo@1.x"), ("purl", "pkg:pypi/Demo@1.0"), ("purl", "pkg:pypi/demo@latest"),
    ("advisory", ["TEST-1"]), ("advisory", ""), ("advisory", "TEST-1\n"), ("advisory", "https://example.invalid"),
    ("advisory", "x" * 257), ("advisory", "TEST-1 && echo"), ("advisory", "TEST/../1"),
])
def test_single_closed_rule_rejects_bad_fields(case, field, value):
    case.path.write_bytes(_encode({**case.rule, field: value}))
    with pytest.raises(ValueError, match="^invalid_flag_rule$"):
        flag_rule.load(case.path, case.root)


@pytest.mark.parametrize("problem", ["duplicate", "missing", "array", "bom", "binary", "depth", "size",
                                     "inside", "absent", "directory", "hardlink", "redirected", "parent"])
def test_rule_is_one_external_bounded_regular_json_file(case, problem, monkeypatch):
    path = case.path
    if problem == "duplicate":
        path.write_bytes(b'{"keys": ["one"], ' + _encode(case.rule)[1:])
    elif problem == "missing":
        case.rule.pop("file")
        path.write_bytes(_encode(case.rule))
    elif problem == "array":
        path.write_bytes(_encode([case.rule]))
    elif problem == "bom":
        path.write_bytes(b"\xef\xbb\xbf" + _encode(case.rule))
    elif problem == "binary":
        path.write_bytes(b"\xff")
    elif problem == "depth":
        path.write_bytes(b"[" * 1500 + b"]" * 1500)
    elif problem == "size":
        path.write_bytes(_encode(case.rule) + b" " * (16 * 1024))
    elif problem == "inside":
        path = case.root / "rule.json"
        path.write_bytes(_encode(case.rule))
    elif problem == "absent":
        path = path.parent / _SECRET
    elif problem == "directory":
        path = path.parent
    else:
        _linked(monkeypatch, path.parent if problem == "parent" else path, problem == "hardlink")
    with pytest.raises(ValueError, match="^invalid_flag_rule$"):
        flag_rule.load(path, case.root)


def _linked(monkeypatch, path, hard=False):
    original = Path.lstat

    def fake(item):
        if item == path:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2 if hard else 1,
                                   st_file_attributes=0 if hard else stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(item)

    monkeypatch.setattr(Path, "lstat", fake)


@pytest.mark.parametrize("problem,reason", [
    ("missing_policy", "policy_mismatch"), ("policy", "policy_mismatch"), ("manifest", "manifest_mismatch"),
    ("duplicate_manifest", "manifest_mismatch"), ("skipped", "scan_incomplete"), ("errors", "scan_incomplete"),
    ("unchecked", "scan_incomplete"), ("failed", "scan_incomplete"), ("lookup", "scan_incomplete"),
    ("other_lookup", "scan_incomplete"), ("package", "risk_not_found"), ("purl", "risk_not_found"),
    ("advisory", "risk_not_found"), ("none", "risk_not_found"), ("ambiguous", "ambiguous_risk"),
])
def test_bind_to_a_single_current_match_in_the_exact_scan_scope(case, problem, reason):
    project = case.report["projects"][0]
    if problem == "missing_policy":
        case.report.pop("mitigations_sha256")
    elif problem == "policy":
        case.report["mitigations_sha256"] = "0" * 64
    elif problem == "manifest":
        case.rule["manifest"] = "other/requirements.txt"
    elif problem == "duplicate_manifest":
        case.report["projects"].append(project.copy())
    elif problem in ("skipped", "errors"):
        case.report[problem].append({"reason": _SECRET})
    elif problem == "unchecked":
        project["versions_checked"] = 0
    elif problem == "failed":
        project["status"] = "failed"
    elif problem == "lookup":
        project["lookup_issues"] = [_SECRET]
    elif problem == "other_lookup":
        case.report["projects"].append({**project, "manifest": "other/requirements.txt", "lookup_issues": [_SECRET]})
    elif problem == "package":
        project["packages"] = ["pkg:pypi/other@1.0"]
    elif problem == "purl":
        case.rule["purl"] = "pkg:pypi/demo@1.1"
    elif problem == "advisory":
        case.rule["advisory"] = "TEST-2"
    elif problem == "none":
        case.risks.clear()
    else:
        case.risks.append(case.risks[0].copy())
    _blocked(case, reason)


@pytest.mark.parametrize("problem", ["no_policy", "unrelated", "unknown", "ambiguous", "expired", "stale"])
def test_authority_requires_an_active_attestation_as_of_current_utc(case, problem):
    today = datetime.now(timezone.utc).date()
    policy = case.policy["mitigations"]
    if problem == "no_policy":
        policy.clear()
    elif problem == "unrelated":
        policy[0]["purl"] = "pkg:pypi/demo@2.0"
    elif problem == "unknown":
        policy[0]["upstream"] = "unknown"
    elif problem == "ambiguous":
        policy.append({**policy[0], "advisory": _ALIAS})
    else:
        policy[0]["review_by"] = (today - timedelta(days=1)).isoformat()
    case.rule["mitigations_sha256"] = case.report["mitigations_sha256"] = _sha(_encode(case.policy))
    case.risks = _risks(case.policy, today=today - timedelta(days=2) if problem == "stale" else today)
    if problem == "stale":
        assert case.risks[0]["mitigation_status"] == "active"
    _blocked(case, "inactive_mitigation")


@pytest.mark.parametrize("field,value", [
    ("status", "closed"), ("mitigation_status", "expired"), ("fix_status", "unknown"),
    ("next_action.kind", "check_upstream"), ("next_action.owner", "someone"),
    ("next_action.review_by", "9999-10-10"), ("mitigation.advisory", "TEST-2"),
    ("mitigation.review_by", "not-a-date"), ("mitigation.upstream", "unknown"),
    ("mitigation.reference", "file:///local"), ("mitigation.measures", []),
])
def test_conflicting_policy_fields_do_not_authorize_an_edit(case, field, value):
    row = case.risks[0]
    if "." in field:
        parent, field = field.split(".")
        row = row[parent]
    row[field] = value
    _blocked(case, "inactive_mitigation")


@pytest.mark.parametrize("data", [
    {"has_fix_hint": True}, {"has_fix_hint": 0}, {"has_fix_hint": None}, {"candidate_version": "2.0"},
    {"plan_status": "conflicting_versions"}, {"plan_status": "candidate_has_findings"},
    {"plan_status": "review_candidate"}, {"fix_status": "fix_available"},
])
def test_hints_and_uncertainty_about_hints_require_reassessment(case, data):
    case.risks[0].update(data)
    _blocked(case, "fix_evidence")


def test_second_advisory_can_hide_a_real_fix_in_an_aggregate_plan(case):
    rows = [{"purl": _PURL, "source": "osv", "cve": _CVE, "aliases": [_ALIAS], "osv_fix_versions": ["2.0"]},
            {"purl": _PURL, "source": "osv", "cve": "OTHER", "osv_fix_versions": []}]
    case.risks = _risks(case.policy, rows=rows)
    assert all(r["plan_status"] == "no_version_evidence" and r["candidate_version"] is None for r in case.risks)
    _blocked(case, "fix_evidence")


@pytest.mark.parametrize("problem,reason", [
    ("before", "before_mismatch"), ("unrelated", "before_mismatch"), ("after", "after_mismatch"),
    ("unapproved_disabled", "before_mismatch"), ("already_false_before", "after_mismatch"),
    ("missing_key", "flag_path_missing"), ("not_boolean", "flag_not_boolean"),
    ("invalid_json", "invalid_flag_json"), ("duplicate", "duplicate_flag_key"), ("large", "flag_file_limit"),
    ("directory", "unsafe_flag_file"), ("missing", "unsafe_flag_file"), ("hardlink", "unsafe_flag_file"),
    ("linked_parent", "unsafe_flag_file"), ("redirected", "unsafe_flag_file"),
])
def test_only_exact_verified_document_and_boolean_target_are_eligible(case, problem, reason, monkeypatch):
    file = case.root / case.rule["file"]
    if problem == "before":
        case.rule["before_sha256"] = "a" * 64
    elif problem == "after":
        case.rule["after_sha256"] = "b" * 64
    elif problem in {"unrelated", "unapproved_disabled"}:
        file.write_bytes((_BEFORE if problem == "unrelated" else _AFTER) + b" ")
    elif problem == "already_false_before":
        file.write_bytes(_AFTER)
        case.rule.update(before_sha256=_sha(_AFTER), after_sha256=_sha(_AFTER + b" "))
    elif problem == "missing_key":
        case.rule["keys"] = ["other"]
    elif problem in {"invalid_json", "not_boolean", "duplicate", "large"}:
        raw = {"invalid_json": b"not-json", "not_boolean": _BEFORE.replace(b"true", b"1"),
               "duplicate": b'{"a":0,"a":1}', "large": b"x" * (128 * 1024 + 1)}[problem]
        case.rule.update(before_sha256=_sha(raw))
        file.write_bytes(raw)
    elif problem in {"missing", "directory"}:
        file.unlink()
        if problem == "directory":
            file.mkdir()
    elif problem == "linked_parent":
        case.rule.update(file="config/feature-flags.json")
        folder = case.root / "config"
        folder.mkdir()
        (folder / file.name).write_bytes(_BEFORE)
        _linked(monkeypatch, folder)
    elif os.name == "posix":
        outside = case.root.parent / "other.json"
        outside.write_bytes(_BEFORE)
        file.unlink()
        if problem == "hardlink":
            os.link(outside, file)
        else:
            file.symlink_to(outside)
    else:
        _linked(monkeypatch, file, problem == "hardlink")
    _blocked(case, reason)


def test_prepare_refuses_unvalidated_dict_traversal_without_echoing_fields(case):
    rule = flag_rule.load(case.path, case.root)
    rule["file"] = "../" + _SECRET
    evidence, proposal = flag_rule.prepare(case.root, rule, case.report, case.risks)
    assert evidence == {"status": "blocked", "reason": "invalid_rule", "project_tests": "not_run",
                        "effect": "unverified"}
    assert proposal is None
