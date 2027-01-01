"""Bind a forward preview to one host-selected open risk in a saved offline CI scan."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from scripts import ci, mitigations, watch
from scripts.discovery import check_path
from scripts.polyglot import _invalid_constant, _unique
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


_FIELDS = {"summary_sha256", "rule_sha256", "scanned_on", "project", "manifest",
           "purl", "component_ref", "advisory"}


class UnknownFix(ValueError):
    """Missing upstream information is not a no-fix attestation."""


def _json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)


def _load(report, scope):
    # Bound all reads, including those performed by Watch's saved-report validator.
    files = {}
    remaining = 32 << 20

    def read(path):
        nonlocal remaining
        if path not in files:
            raw = _read(path, min(remaining, 8 << 20))
            remaining -= len(raw)
            files[path] = (_json(raw), sha256(raw).hexdigest())
        return files[path]

    summary, digest = read(report / "summary.json")
    _require(digest == scope["summary_sha256"] and summary["coverage"] == "complete_for_inputs"
             and summary["status"] in ("observed", "policy_failed") and not summary["skipped"]
             and type(summary["exit_code"]) is int and summary["exit_code"] == int(summary["status"] == "policy_failed")
             and summary["applied"] == [] and not summary.get("inventory_precedes_update")
             and not summary.get("unconfirmed") and "project_directory" not in summary
             and "findings_sha256" in summary and summary["include_dev"] is True)
    source = summary["advisories"]
    _require(source["source"] == "osv" and source["mode"] == "snapshot"
             and re.fullmatch("[0-9a-f]{64}", source["sha256"]))
    _require(all(p["provider"] == "uv.lock" and p["completeness"] == "complete"
                 and p["update"] == "not_requested" and p["inventory_reasons"] == p["lookup_issues"] == []
                 and p["versions_checked"] == len(p["packages"]) and "open_risks_sha256" in p
                 for p in summary["projects"]))
    watch._load(report, read=read)
    return summary, read, files


def _inventory(root, report, summary, read, scope, source):
    inputs, skipped = ci.discover(root)
    _require(not skipped and len(inputs) == len(summary["projects"]))
    owners = []
    hashes = {}
    for path, project in zip(inputs, summary["projects"], strict=True):
        manifest = path.relative_to(root).as_posix()
        _require(path.name == "uv.lock" and manifest == project["manifest"])
        if (root / source).is_relative_to(path.parent):
            owners.append(manifest)
        bom, inventory, _, _ = ci.load_inventory(path, include_dev=True, python_version=summary["python_version"])
        saved, _ = read(report / project["artifacts"] / "sbom.json")
        _require(inventory["completeness"] == "complete" and bom == saved
                 and inventory["input_sha256"] == project["input_sha256"]
                 and inventory["manifest_sha256"] == project["manifest_sha256"]
                 and project["instances"] == len(bom["components"]))
        hashes[path] = project["input_sha256"]
        hashes[path.with_name("pyproject.toml")] = project["manifest_sha256"]
    _require(owners == [scope["manifest"]])
    return hashes


def _match(report, summary, read, scope, rule):
    project, = [p for p in summary["projects"] if p["manifest"] == scope["manifest"]]
    _require(project["artifacts"] == scope["project"] and rule["advisory"] == scope["advisory"])
    folder = report / project["artifacts"]
    bom, _ = read(folder / "sbom.json")
    component, = [c for c in bom["components"] if c["purl"] == scope["purl"]]
    ref = scope["component_ref"]
    _require(component["bom-ref"] == ref)
    rows, _ = read(report / "findings.json")
    local, _ = read(folder / "findings.json")
    _require(local == [r for r in rows if r["manifest"] == scope["manifest"]])

    def selected(row, key):
        return row["purl"] == scope["purl"] and scope["advisory"] in [row[key], *row["aliases"]]

    finding, = [r for r in local if selected(r, "cve")]
    _require(finding["component_refs"] == [ref] and finding["installed_version"] == component["version"]
             and finding["package"] == component["name"] and finding["source"] == "osv"
             and finding["osv_fix_versions"] == [])
    risks, _ = read(folder / "open-risks.json")
    risk, = [r for r in risks if selected(r, "advisory")]
    _require(risk["component_refs"] == [ref] and risk["status"] == "open"
             and risk["candidate_version"] is None and risk["plan_status"] == "no_version_evidence")
    if risk["fix_status"] == "unknown":
        raise UnknownFix
    detail = risk["mitigation"]
    _require("mitigations_sha256" in summary and risk["fix_status"] == "no_fix_available"
             and risk["mitigation_status"] == "active" and detail["upstream"] == "no_fix_available"
             and all(detail[k] == rule[k] for k in ("owner", "advisory", "review_by")))
    policy = {"schema_version": 1, "mitigations": [dict(detail, purl=scope["purl"])]}
    mitigations.validate_policy(policy)
    _require(risk["next_action"] == mitigations._next_action(risk["plan_status"], None, "active", detail)[1])


def check(root, report, selection, rule, trusted):
    """The host pins both files and attests the scan date independently of the checkout."""
    try:
        report = _root(_local(report))
        selection = _local(selection)
        check_path(selection)
        _require(not report.resolve().is_relative_to(root.resolve())
                 and not selection.resolve().is_relative_to(root.resolve())
                 and not selection.resolve().is_relative_to(report.resolve()))
        raw = _read(selection, 8192)
        scope = _json(raw)
        _require(type(scope) is dict and scope.keys() == _FIELDS
                 and all(type(v) is str and v and v.isprintable() for v in scope.values())
                 and scope["rule_sha256"] == sha256(trusted).hexdigest()
                 and scope["scanned_on"] == datetime.now(timezone.utc).date().isoformat())
        summary, read, files = _load(report, scope)
        manifests = _inventory(root, report, summary, read, scope, rule["source"])
        _match(report, summary, read, scope, rule)
        _require(_read(selection, 8192) == raw)
        for path, digest in manifests.items():
            _require(sha256(_read(path, 16 << 20)).hexdigest() == digest)
        for path, (_, digest) in files.items():
            _require(sha256(_read(path, 8 << 20)).hexdigest() == digest)
    except UnknownFix:
        raise
    except Exception as exc:
        raise ValueError("Invalid protection evidence") from exc
