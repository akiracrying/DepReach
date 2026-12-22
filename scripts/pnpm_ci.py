"""Bind a pnpm v9 proposal to the checkout, then independently project the edited bytes."""
import hashlib
import os
from collections import Counter

from scripts import pnpm_fix
from scripts.discovery import check_path, declaration_bytes
from scripts.scan_summary import write_json


# Local resolution inputs this narrowly scoped profile cannot model.
_CONFIG = frozenset({
    ".npmrc", "npm-shrinkwrap.json", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb",
})


def pnpm_setting(name):
    """Unmodeled manager inputs, including workspace and branch-specific lock files."""
    key = name.casefold().rstrip(". ")
    return (key in {".pnpmrc", "shrinkwrap.yaml"}
            or key.startswith((".pnpmfile.", "pnpmfile.", "pnpm-workspace."))
            or key.startswith("pnpm-lock.") and key != "pnpm-lock.yaml")


def conflicts(name):
    return name.casefold().rstrip(". ") in _CONFIG or pnpm_setting(name)


def supported_layout(path):
    if path.name != "pnpm-lock.yaml":
        return False
    check_path(path.parent)
    found = set()
    with os.scandir(path.parent) as entries:
        for index, entry in enumerate(entries):
            name = entry.name.casefold().rstrip(". ")
            if index >= 10_000 or conflicts(name):
                return False
            if name in {"package.json", "pnpm-lock.yaml"}:
                if entry.name != name or name in found:
                    return False
                target = path.with_name(name)
                check_path(target)
                if target.lstat().st_nlink != 1:
                    return False
                found.add(name)
    return found == {"package.json", "pnpm-lock.yaml"}


def _edges(bom, replacements):
    refs = {bom["metadata"]["component"]["bom-ref"]: "root"}
    for component in bom["components"]:
        ref, purl = component["bom-ref"], component["purl"]
        if ref in refs:
            raise ValueError("Duplicate pnpm component")
        refs[ref] = replacements.get(purl, purl)
    if len(set(refs.values())) != len(refs):
        raise ValueError("Ambiguous pnpm installation graph")
    return Counter((refs[edge["ref"]], refs[child]) for edge in bom["dependencies"] for child in edge["dependsOn"])


def confirm_graph(manifest, before, after, coverage, evidence):
    action, = evidence["actions"]
    replacements = {action["purl"]: action["target_purl"]}
    if (coverage["provider"] != "pnpm" or coverage["completeness"] != "complete"
            or coverage["input_sha256"] != evidence["after_sha256"]
            or coverage.get("manifest_sha256") != hashlib.sha256(manifest).hexdigest()
            or _edges(before, replacements) != _edges(after, {})):
        raise ValueError("Unexpected pnpm graph")


def prepare(path, directory, bom, inventory, plan, findings, gaps, options, provider, registry):
    from scripts.ci_proposals import _rescan

    if registry.info["mode"] == "disabled":
        return "not_requested", None
    if (gaps or inventory["completeness"] != "complete" or inventory["reasons"] or not options["include_dev"]
            or not inventory.get("manifest_sha256") or not supported_layout(path)):
        return "incomplete_inputs", None
    raw = declaration_bytes(path)
    manifest = declaration_bytes(path.with_name("package.json"), 1024 * 1024)
    if (hashlib.sha256(raw).hexdigest() != inventory["input_sha256"]
            or hashlib.sha256(manifest).hexdigest() != inventory["manifest_sha256"]):
        raise ValueError("pnpm inputs changed before verification")
    updated, evidence = pnpm_fix.propose_updates(
        raw, manifest, plan, lookup_release=registry.graph_lookup, lookup_findings=provider.checked,
        node_version=options["node_version"], libc=options["libc"])
    evidence.update(apply_eligible=False, manifest_sha256=inventory["manifest_sha256"],
                    required_check="pnpm_node_test_or_custom_image")
    proposal = None
    if updated != raw:
        if evidence["status"] != "proposed" or hashlib.sha256(updated).hexdigest() != evidence["after_sha256"]:
            raise ValueError("Unbound pnpm proposal")
        evidence["rescan"] = _rescan(path, updated, bom, evidence, options, provider, directory, findings,
                                     pnpm_manifest=manifest)
        proposal = path, raw, updated
    write_json(directory / "proposal.json", evidence)
    return evidence["status"], proposal
