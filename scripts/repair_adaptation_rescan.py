"""Replay a fresh, host-attested scan of the single adapted requirements project."""
from datetime import datetime, timezone
import re

from scripts import ci, repair_adaptation_checks, repair_rank, watch
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


_ENV = ("include_dev", "python_version", "target_os", "target_cpu", "node_version", "libc")


def _same(actual, expected):
    _require(repair_rank._digest(actual) == repair_rank._digest(expected))


def _inventory(root, run, summary, read, releases):
    project, = summary["projects"]
    path = root / "requirements.txt"
    _require(ci.discover(root) == ([path], []))
    _require(project["manifest"] == path.name and project["provider"] == "pinned_requirements"
             and project["artifacts"] == "project-0001" and project["status"] == "scanned"
             and not project["lookup_issues"] and summary["include_dev"] is True)
    bom, inventory, paths, _ = ci.load_inventory(
        path, pin_lookup=releases.graph_lookup, **{k: summary[k] for k in _ENV})
    directory = run / project["artifacts"]
    _same(read(directory / "inventory.json")[0], inventory)
    _same(read(directory / "sbom.json")[0], bom)
    _require(inventory["input_sha256"] == project["input_sha256"]
             and inventory["completeness"] == project["completeness"] == "partial"
             and inventory["reasons"] == project["inventory_reasons"] == ["transitive_closure_not_established"])
    if "pin_graph" in inventory:
        _require(inventory["pin_graph"]["status"] == "resolved")
        _same(project["pin_graph"], inventory["pin_graph"])
    return bom, inventory, paths


def _replay(*, checks, report, advisories, releases, run_id, receipt, receipt_sha256):
    host = _authenticated((receipt, receipt_sha256))
    _require(type(run_id) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", run_id))
    inputs = checks["inputs"]
    root, prior, folder, report = (_root(_local(p)) for p in (
        inputs["root"], inputs["run"], checks["destination"], report))
    locations = [p.resolve() for p in (root, prior, folder, report)]
    for i, path in enumerate(locations):
        _require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in locations[:i]))
    db, metadata = _local(advisories), _local(releases)
    _require(all(not path.resolve().is_relative_to(p) for path in (db, metadata) for p in locations))
    _require(repair_adaptation_checks.compare_results(**checks) == "recommend_human_review_and_fresh_rescan")
    read = repair_rank._Reader(repair_rank._MAX_RUN)
    review, review_pin = read(folder / "review.json")
    original, old_pin = read(prior / "summary.json")
    summary, pin = read(report / "summary.json")
    _require(review["evidence"]["summary_sha256"] == old_pin)
    _same(host, dict(schema="depreach.adaptation-rescan.v1", attempt_id=checks["attempt_id"], run_id=run_id,
                     scanned_on=datetime.now(timezone.utc).date().isoformat(), review_sha256=review_pin,
                     snapshot_sha256=review["adapted_sha256"], build_sha256=checks["adapted_build_sha256"],
                     environment_sha256=checks["environment_sha256"], summary_sha256=pin))
    watch._load(report, read=read)
    _require(summary["status"] == "observed" and summary["exit_code"] == 0 and summary["coverage"] == "partial"
             and summary["skipped"] == summary["errors"] == summary["applied"] == []
             and not summary.get("inventory_precedes_update") and not summary.get("unconfirmed")
             and "project_directory" not in summary and not original["policy"]["require_complete"])
    _same(summary["policy"], dict(fail_on="any", require_complete=False, new_only=False, triggered=False))
    _same([summary[k] for k in _ENV], [original[k] for k in _ENV])
    provider = ci.Advisories(snapshot=db, offline=True)
    source = ci.Releases(snapshot=metadata)
    for scan in (original, summary):
        _same(scan["advisories"], provider.info)
        _same(scan["releases"]["pypi"], source.info)
    old, old_inventory, _ = _inventory(root, prior, original, read, source)
    bom, inventory, paths = _inventory(folder / "candidate", report, summary, read, source)
    _same(old_inventory["environment"], inventory["environment"])
    findings, checked, gaps = ci._matches(bom, paths, provider, "requirements.txt")
    project, = summary["projects"]
    _require(not gaps and not findings and checked == len(bom["components"]) == project["versions_checked"]
             and project["update"] == "no_changes" and summary["versions_checked"] == checked)
    for file in ("findings.json", "project-0001/findings.json", "project-0001/open-risks.json"):
        _require(read(report / file)[0] == [])
    _require(_digest(_read(db, 8 << 20)) == provider.info["sha256"]
             and _digest(_read(metadata, 8 << 20)) == source.info["sha256"])
    read.confirm()
    _require(repair_adaptation_checks.compare_results(**checks) == "recommend_human_review_and_fresh_rescan")
    return host, review


def eligible(**inputs):
    """Allow review only. The original risk remains open."""
    try:
        _replay(**inputs)
        return True
    except Exception:
        return False
