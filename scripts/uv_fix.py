"""A single offline uv upgrade, bounded by independently validated lock snapshots."""
import hashlib
from pathlib import Path
import re

from packaging.version import Version
from packageurl import PackageURL

from scripts import uv_contract, uv_resolver
from scripts.discovery import declaration_bytes
from scripts.scan_summary import write_json


def _candidate(plan):
    actions = plan["actions"]
    if len(actions) != 1:
        raise uv_contract.Blocked("multiple_affected_packages")
    action, = actions
    version = action["candidate_version"]
    if action["status"] != "review_candidate":
        raise uv_contract.Blocked(action["status"])
    purl = PackageURL.from_string(action["purl"])
    if (purl.type != "pypi" or purl.namespace or purl.qualifiers or purl.subpath or not purl.version
            or not isinstance(version, str) or len(version) > 80
            or not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*", version)
            or Version(version) <= Version(purl.version)):
        raise uv_contract.Blocked("invalid_version")
    return purl, version


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _graph(bom, expected):
    def name(ref):
        return labels[ref]

    root = bom["metadata"]["component"]["bom-ref"]
    labels = {row["bom-ref"]: row["name"] for row in bom["components"]}
    versions = {row["name"]: row["version"] for row in bom["components"]}
    edges, direct = {}, None
    for node in bom["dependencies"]:
        targets = sorted(name(v) for v in node["dependsOn"])
        if node["ref"] == root:
            direct = targets
        else:
            edges[name(node["ref"])] = targets
    if (len(labels) != len(versions) or len(labels) != len(bom["components"])
            or versions != expected["versions"] or edges != expected["edges"] or direct != expected["direct"]):
        raise uv_contract.Blocked("dependency_graph_mismatch")


def prepare(path: Path, directory, bom, inventory, plan, findings, gaps, options, provider, registry, resolver):
    """Run only for an explicitly selected root. A preview is never approval to write."""
    from scripts.ci_proposals import _rescan
    evidence = {"schema_version": 1, "provider": "uv.lock", "actions": [], "status": "blocked",
                "verification": "metadata_only", "project_tests": "not_run", "apply_eligible": False,
                "before_sha256": inventory["input_sha256"]}
    if gaps or inventory["reasons"] or not inventory.get("manifest_sha256"):
        return "incomplete_inputs", None
    if not findings:
        evidence["status"] = "no_findings"
        write_json(directory / "proposal.json", evidence)
        return "no_findings", None
    raw = declaration_bytes(path, 8 * 1024 * 1024)
    manifest = declaration_bytes(path.with_name("pyproject.toml"), 1024 * 1024)
    if _digest(raw) != inventory["input_sha256"] or _digest(manifest) != inventory["manifest_sha256"]:
        raise ValueError("Project changed before uv resolution")
    evidence["manifest_sha256"] = _digest(manifest)
    proposal = None
    try:
        purl, version = _candidate(plan)
        target = purl._replace(version=version).to_string()
        item = {"purl": purl.to_string(), "target_purl": target, "candidate_version": version,
                "status": "blocked", "reasons": []}
        evidence["actions"].append(item)
        if provider.checked(target):
            raise uv_contract.Blocked("candidate_has_findings")
        current = uv_contract.validate_lock(raw, manifest, lookup_release=registry.lookup)
        _graph(bom, current)
        if current["versions"].get(purl.name) != purl.version:
            raise uv_contract.Blocked("dependency_graph_mismatch")
        if registry.lookup(purl.name, version) is None:
            raise uv_contract.Blocked("missing_release_metadata")
        updated = uv_resolver.resolve(raw, manifest, purl.name, version, **resolver)
        proposed = uv_contract.validate_lock(updated, manifest, lookup_release=registry.lookup)
        uv_contract.validate_delta(current, proposed, raw, updated, purl.name, version)
        item["status"] = "proposed"
        evidence.update(transitive_resolution="uv_offline", lock_checks="passed", after_sha256=_digest(updated))
        evidence["rescan"] = _rescan(path, updated, bom, evidence, options, provider, directory, findings,
                                     uv_manifest=manifest, uv_expected=proposed)
        evidence["status"] = "proposed"
        proposal = path, raw, updated
    except (uv_contract.Blocked, uv_resolver.ResolverError) as exc:
        evidence["reason"] = exc.reason
        for action in evidence["actions"]:
            action.update(status="blocked", reasons=[exc.reason])
    write_json(directory / "proposal.json", evidence)
    return evidence["status"], proposal
