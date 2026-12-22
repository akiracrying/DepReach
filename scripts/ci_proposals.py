"""Stage changes in memory and independently reconstruct the proposed inventory."""
import hashlib
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import npm_fix, python_fix
from scripts.discovery import check_path, load_inventory
from scripts.scan_summary import write_json


def _alternatives(raw, data, plan, options, provider, registry, direct, *, npm):
    """Only enumerate releases in a supplied snapshot. Never infer a missing fix."""
    updated, evidence = direct
    if registry.info["mode"] != "snapshot":
        return direct
    if npm:
        if evidence.get("reason") != "dependency_range_mismatch":
            return direct
        from scripts.npm_parent import propose_parent_update
        result, search = propose_parent_update(
            data, raw, plan, release_records=list(registry.data.values()), lookup_findings=provider.checked,
            node_version=options["node_version"], libc=options["libc"])
        if search["status"] == "proposed":
            search["direct_reason"] = evidence["reason"]
            return result, search
        evidence["parent_search"] = {key: search[key] for key in ("reason", "attempts", "rejected")}
        return direct

    reasons = {reason for item in evidence["actions"] for reason in item["reasons"]}
    if not reasons or reasons - {"conflicting_versions", "release_yanked_or_unknown",
                                 "incompatible_requires_python", "no_compatible_non_yanked_wheel",
                                 "pinned_dependency_conflict"}:
        return direct
    from scripts.python_alternatives import propose_alternatives
    result, search = propose_alternatives(
        raw, plan, release_records=list(registry.data.values()), lookup_findings=provider.checked,
        python_version=options["python_version"])
    search["direct_reasons"] = sorted(reasons)
    if search["status"] == "proposed" or updated != raw:
        # A failed whole-file search must not silently apply an incomplete combination.
        return result, search
    evidence["alternative_search"] = {key: search[key] for key in ("attempts", "rejections", "actions")}
    return direct


def _rescan(path, updated, before, evidence, options, provider, directory, source_findings):
    """Reparse the resulting bytes and check every installed copy against the same source."""
    with TemporaryDirectory(prefix="depreach-stage-") as temp:
        target = Path(temp) / path.name
        target.write_bytes(updated)
        if path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
            manifest = path.with_name("package.json")
            check_path(manifest)
            target.with_name("package.json").write_bytes(manifest.read_bytes())
        after, coverage, _, _ = load_inventory(target, **options)
    changes = {a["purl"]: a["target_purl"] for a in evidence["actions"] if a["status"] == "proposed"}
    proposed = Counter(c["purl"] for c in after["components"])
    expected = Counter(changes.get(c["purl"], c["purl"]) for c in before["components"])
    if (not changes or proposed != expected or set(changes) & set(proposed)
            or set(coverage["reasons"]) - {"transitive_closure_not_established"}):
        raise ValueError("Unexpected update scope")
    if coverage["provider"] == "npm":
        by_ref = {c["bom-ref"]: c["purl"] for c in after["components"]}
        if any(by_ref.get(c["bom-ref"]) != changes.get(c["purl"], c["purl"]) for c in before["components"]):
            raise ValueError("Unexpected installation change")
        if before["dependencies"] != after["dependencies"]:
            raise ValueError("Unexpected graph change")
    previous = {(row["purl"], row["cve"]) for row in source_findings}
    remaining = {(purl, finding["cve"]) for purl in proposed for finding in provider.checked(purl)}
    if remaining - previous or any(purl in changes.values() for purl, _ in remaining):
        raise ValueError("Candidate still has findings")
    write_json(directory / "proposed-sbom.json", after)
    return {"status": "passed", "instances": sum(proposed.values()), "versions_checked": len(proposed),
            "input_sha256": coverage["input_sha256"], "completeness": coverage["completeness"],
            "remaining": [{"purl": p, "advisory": a} for p, a in sorted(remaining)],
            "removed": [{"purl": p, "advisory": a} for p, a in sorted(previous - remaining)]}


def prepare(path, directory, bom, inventory, data, plan, findings, gaps, options, provider, registries):
    npm = inventory["provider"] == "npm"
    registry = registries["npm" if npm else "pypi"]
    if data is None or registry.info["mode"] == "disabled":
        return "not_requested", None
    if gaps or set(inventory["reasons"]) - {"transitive_closure_not_established"}:
        return "incomplete_inputs", None
    lookups = {"lookup_release": registry.lookup, "lookup_findings": provider.checked}
    if npm:
        raw = path.read_bytes()
        direct = npm_fix.propose_updates(data, raw, plan, **lookups,
                                         node_version=options["node_version"], libc=options["libc"])
    else:
        raw = data
        direct = python_fix.propose_updates(raw, plan, **lookups, python_version=options["python_version"])
    updated, evidence = _alternatives(raw, data, plan, options, provider, registry, direct, npm=npm)
    status = evidence["status"]
    evidence["project_tests"] = "not_run"
    constraints = evidence.get("constraints", {})
    if updated != raw:
        if constraints.get("missing_requires_dist") or constraints.get("unresolved_dependencies"):
            status = "incomplete_constraints"
        else:
            evidence["rescan"] = _rescan(path, updated, bom, evidence, options, provider, directory, findings)
    evidence.update(apply_eligible=status == "proposed", before_sha256=hashlib.sha256(raw).hexdigest(),
                    after_sha256=hashlib.sha256(updated).hexdigest())
    write_json(directory / "proposal.json", evidence)
    return status, (path, raw, updated) if status == "proposed" and updated != raw else None
