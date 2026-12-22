"""A scan-level record independent of the (possibly empty) findings list."""

import hashlib
import json
import os
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import count
from pathlib import Path

from scripts.update_db import snapshot_time


FORMAT = "depreach.scan-summary"


@contextmanager
def atomic_output(path):
    """Write beside the destination so failed exports never leave a partial file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".depreach-", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        yield temporary
        if temporary.stat().st_size == 0:
            raise RuntimeError(f"Export produced an empty file: {path}")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def write_json(path, data):
    with atomic_output(path) as temporary:
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)


def start_summary(output_dir, *, reserved=(), report_path=None):
    """Invalidate the previous success before scanning. Keep unrelated user files."""
    reserved = {Path(p).resolve() for p in reserved if p}
    report_name = Path(report_path).name if report_path else "vulnerabilities.json"
    for i in count():
        name = "scan-summary.json" if not i else f"scan-summary.{i}.json"
        path = Path(output_dir) / name
        if path.is_symlink():
            continue
        if path.exists():
            if not path.is_file():
                continue
            try:
                previous = _read_summary(path)
            except ValueError:
                continue
            if i and previous["report_file"] != report_name:
                continue
            path.unlink()
        if path.resolve() not in reserved:
            return path


def _digest(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _python_scope(sbom, source_context):
    provider = "unknown"
    for prop in sbom.get("metadata", {}).get("properties", []):
        if prop.get("name") == "depreach:inventory":
            provider = json.loads(prop["value"]).get("provider", "unknown")
        elif prop.get("name") == "depreach:inventory-provider":
            provider = prop["value"]

    gaps = {issue["reason"] for issue in (source_context or {}).get("issues", [])
            if issue.get("reason") and issue["reason"] != "dependency_source_unavailable"}
    if provider == "pinned_requirements":
        gaps.add("transitive_closure_not_established")
    # A lockfile name or successful source download alone cannot establish closure.
    return {
        "provider": provider,
        "completeness": "partial" if gaps else "unknown",
        "reasons": sorted(gaps) or ["transitive_closure_not_verified"],
    }


def _npm_scope(inventory):
    reasons = {issue["reason"] for issue in inventory.get("issues", []) if issue.get("reason")}
    tree = inventory.get("tree_complete")
    ranges = inventory.get("version_range_validation", "not_performed")
    installed = inventory.get("installed_tree_verified", False)
    if tree is not True:
        reasons.add("lockfile_tree_incomplete" if tree is False else "lockfile_tree_unknown")
    if ranges != "verified":
        reasons.add("version_ranges_unverified")
    if not installed:
        reasons.add("installed_tree_unverified")
    partial = tree is False or bool(inventory.get("issues"))
    return {
        "provider": inventory.get("lockfile", "npm_lockfile"),
        "completeness": "partial" if partial else "unknown" if reasons else "complete",
        "reasons": sorted(reasons),
        "tree_complete": tree,
        "version_range_validation": ranges,
        "installed_tree_verified": installed,
        "source_artifacts_verified": inventory.get("source_artifacts_verified", False),
    }


def build_summary(sbom_path, report_path, *, matched, reported, update_status="skipped",
                  npm_inventory=None, source_context=None):
    """Build after the VDB preflight and scan, including when every finding was ignored."""
    raw_sbom = Path(sbom_path).read_bytes()
    sbom = json.loads(raw_sbom)
    purls = [c["purl"] for c in sbom.get("components", []) if c.get("purl")]
    if npm_inventory is not None:
        inventory = _npm_scope(npm_inventory)
        action = "Verify the selected lockfile tree, version ranges and installed packages."
    else:
        inventory = _python_scope(sbom, source_context)
        action = "Verify transitive dependencies against a trusted environment with dependencies installed."
    inventory.update(instances=len(purls), unique_versions=len(set(purls)),
                     sources_complete=(source_context or {}).get("complete"))
    if update_status == "failed":
        action = "Retry the VDB update and rescan. " + action
    return {
        "format": FORMAT,
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ecosystem": "npm" if npm_inventory is not None else "pypi",
        "sbom_sha256": hashlib.sha256(raw_sbom).hexdigest(),
        "report_sha256": _digest(report_path),
        "report_file": Path(report_path).name,
        "inventory": inventory,
        "findings": {"matched": matched, "ignored": matched - reported, "reported": reported},
        "vdb": {"update_status": update_status, "snapshot_time": snapshot_time()},
        "next_action": action,
    }


def save_summary(path, summary):
    """Publish last, once all requested exports have succeeded."""
    if Path(path).exists() or Path(path).is_symlink():
        raise FileExistsError(f"Summary path is no longer free: {path}")
    write_json(path, summary)


def _check_fields(record, fields):
    if not isinstance(record, dict) or record.keys() != fields.keys():
        raise ValueError("Missing or unexpected scan summary fields")
    for key, types in fields.items():
        if type(record[key]) not in types:
            raise ValueError(f"Invalid scan summary field: {key}")


def _read_summary(path):
    try:
        summary = json.loads(Path(path).read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("Malformed scan summary JSON") from exc
    _check_fields(summary, {
        "format": (str,), "schema_version": (int,), "created_at": (str,), "ecosystem": (str,),
        "sbom_sha256": (str,), "report_sha256": (str,), "report_file": (str,),
        "inventory": (dict,), "findings": (dict,), "vdb": (dict,), "next_action": (str,),
    })
    if summary["format"] != FORMAT or summary["schema_version"] != 1:
        raise ValueError("Unsupported scan summary format or schema version")
    inventory, findings, vdb = summary["inventory"], summary["findings"], summary["vdb"]
    fields = {
        "instances": (int,), "unique_versions": (int,), "sources_complete": (bool, type(None)),
        "provider": (str,), "completeness": (str,), "reasons": (list,),
    }
    if summary["ecosystem"] == "npm":
        fields.update(tree_complete=(bool, type(None)), version_range_validation=(str,),
                      installed_tree_verified=(bool,), source_artifacts_verified=(bool,))
    _check_fields(inventory, fields)
    _check_fields(findings, {"matched": (int,), "ignored": (int,), "reported": (int,)})
    _check_fields(vdb, {"update_status": (str,), "snapshot_time": (str, type(None))})
    if (not 0 <= inventory["unique_versions"] <= inventory["instances"]
            or min(findings.values()) < 0 or findings["reported"] + findings["ignored"] != findings["matched"]):
        raise ValueError("Invalid scan summary counts")
    if (summary["ecosystem"] not in ("pypi", "npm")
            or inventory["completeness"] not in ("partial", "unknown", "complete")
            or not all(isinstance(item, str) for item in inventory["reasons"])
            or vdb["update_status"] not in ("skipped", "failed", "current", "updated")):
        raise ValueError("Invalid scan summary inventory or database fields")
    return summary


def load_summary(path, sbom_path, report_path):
    """Only attach a saved summary to the exact SBOM and findings that produced it."""
    try:
        summary = _read_summary(path)
        if summary["sbom_sha256"] != _digest(sbom_path) or summary["report_sha256"] != _digest(report_path):
            raise ValueError("Scan summary does not match the SBOM and findings")
    except OSError as exc:
        raise ValueError("Cannot read scan summary or inputs") from exc
    return summary


def summary_lines(summary):
    """Shared plain text. Renderers must escape these lines for their output format."""
    inv, counts, vdb = summary["inventory"], summary["findings"], summary["vdb"]
    lines = [
        f"Inventory: {inv['provider']} | completeness: {inv['completeness']} | "
        f"{inv['instances']} instances, {inv['unique_versions']} unique versions checked",
        f"Findings: {counts['matched']} matched, {counts['ignored']} ignored, {counts['reported']} reported",
        f"VDB update: {vdb['update_status']} | snapshot: {vdb['snapshot_time'] or 'unknown'}",
    ]
    if summary["ecosystem"] == "npm":
        tree = {True: "complete", False: "incomplete", None: "unknown"}[inv["tree_complete"]]
        archives = "verified" if inv["source_artifacts_verified"] else "not verified"
        lines.append(f"Lockfile tree: {tree} | version ranges: {inv['version_range_validation']} | "
                     f"source archives: {archives}")
    elif inv["sources_complete"] is not None:
        lines.append("Source coverage: " + ("complete" if inv["sources_complete"] else "incomplete"))
    if inv["reasons"]:
        lines.append("Limitations: " + ", ".join(reason.replace("_", " ") for reason in inv["reasons"]))
    lines.append("Next: " + summary["next_action"])
    return lines
