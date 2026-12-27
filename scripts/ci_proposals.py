"""Stage changes in memory and independently reconstruct the proposed inventory."""
import hashlib
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import hashed_fix, npm_fix, python_fix
from scripts.discovery import declaration_bytes, check_path, load_inventory
from scripts.scan_summary import write_json


def _alternatives(raw, data, plan, options, provider, registry, direct, *, npm, candidates):
    """Try compatible metadata after an explicit hint, within the authorized window."""
    updated, evidence = direct
    network = registry.info["mode"] == "network"
    if network and candidates is None:
        return direct
    records, window = list(registry.data.values()), {}
    if npm:
        if evidence.get("reason") != "dependency_range_mismatch":
            return direct
        if network:
            from scripts.npm_candidates import parent_records
            records, window = candidates.collect(registry, parent_records, data, plan)
            evidence["registry_search"] = window
            if not records:
                return direct
        from scripts.npm_parent import propose_parent_update
        result, search = propose_parent_update(
            data, raw, plan, release_records=records, lookup_findings=provider.checked,
            node_version=options["node_version"], libc=options["libc"])
        if search["status"] == "proposed":
            search["direct_reason"] = evidence["reason"]
            if network:
                search["registry_search"] = window
            return result, search
        evidence["parent_search"] = {key: search[key] for key in ("reason", "attempts", "rejected")}
        return direct

    reasons = {reason for item in evidence["actions"] for reason in item["reasons"]}
    if not reasons or reasons - {"conflicting_versions", "release_yanked_or_unknown",
                                 "incompatible_requires_python", "no_compatible_non_yanked_wheel",
                                 "pinned_dependency_conflict", "candidate_has_findings"}:
        return direct
    from scripts.python_alternatives import propose_alternatives
    if network:
        from scripts.python_candidates import alternative_records
        records, window = candidates.collect(registry, alternative_records, raw, plan)
        evidence["registry_search"] = window
    result, search = propose_alternatives(
        raw, plan, release_records=records, lookup_findings=provider.checked,
        python_version=options["python_version"])
    search["direct_reasons"] = sorted(reasons)
    if network:
        search["registry_search"] = window
    if search["status"] == "proposed" or updated != raw:
        # A failed whole-file search must not silently apply an incomplete combination.
        return result, search
    evidence["alternative_search"] = {key: search[key] for key in ("attempts", "rejections", "actions")}
    return direct


def _rescan(path, updated, before, evidence, options, provider, directory, source_findings, *,
            pin_manifest=None, pin_lookup=None, uv_manifest=None, uv_expected=None, pnpm_manifest=None,
            nuget_project=None, composer_manifest=None, gem_manifest=None, pub_manifest=None, yarn_manifest=None):
    """Reparse the resulting bytes and check every installed copy against the same source."""
    with TemporaryDirectory(prefix="depreach-stage-") as temp:
        target = Path(temp) / path.name
        target.write_bytes(updated)
        if path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
            manifest = path.with_name("package.json")
            check_path(manifest)
            target.with_name("package.json").write_bytes(manifest.read_bytes())
        if pin_manifest is not None:
            target.with_name("requirements.in").write_bytes(pin_manifest)
        if uv_manifest is not None:
            target.with_name("pyproject.toml").write_bytes(uv_manifest)
        if pnpm_manifest is not None:
            target.with_name("package.json").write_bytes(pnpm_manifest)
        if composer_manifest is not None:
            target.with_name("composer.json").write_bytes(composer_manifest)
        if gem_manifest is not None:
            target.with_name("Gemfile").write_bytes(gem_manifest)
        if pub_manifest is not None:
            target.with_name("pubspec.yaml").write_bytes(pub_manifest)
        if yarn_manifest is not None:
            target.with_name("package.json").write_bytes(yarn_manifest)
        after, coverage, _, _ = load_inventory(target, pin_lookup=pin_lookup, **options)
        if yarn_manifest is not None:
            from scripts.yarn_fix import complete, validate_selection
            if (not complete(coverage) or coverage["manifest_sha256"] != evidence["project_sha256"]
                    or coverage["lockfile_sha256"] != evidence["after_sha256"]):
                raise ValueError("yarn_graph_changed")
            validate_selection(before, after, evidence)
        if pub_manifest is not None:
            from scripts.pub_fix import validate_selection
            if (coverage["provider"] != "pub" or coverage.get("manifest_sha256") != evidence["project_sha256"]
                    or coverage["input_sha256"] != evidence["after_sha256"]):
                raise ValueError("pub_graph_changed")
            validate_selection(before, after, evidence)
        if gem_manifest is not None:
            if (coverage["provider"] != "bundler" or coverage.get("manifest_sha256") != evidence["project_sha256"]
                    or coverage["input_sha256"] != evidence["after_sha256"]):
                raise ValueError("gem_graph_changed")
        if composer_manifest is not None:
            if (coverage["provider"] != "composer" or not coverage.get("composer_graph")
                    or coverage["manifest_sha256"] != evidence["project_sha256"]
                    or coverage["input_sha256"] != evidence["after_sha256"]
                    or [c["properties"] for c in after["components"]] != [c["properties"] for c in before["components"]]):
                raise ValueError("composer_graph_changed")
        if nuget_project is not None:
            from scripts.nuget_fix import confirm_graph
            from scripts.xml_inventory import read_xml_inventory
            project = target.with_name("Review.csproj")
            project.write_bytes(nuget_project)
            declarations = read_xml_inventory(project, include_dev=True)
            confirm_graph(before, after, coverage, declarations, evidence)
    if pnpm_manifest is not None:
        from scripts.pnpm_ci import confirm_graph
        confirm_graph(pnpm_manifest, before, after, coverage, evidence)
    if uv_manifest is not None:
        from scripts.uv_fix import _graph
        if (coverage.get("manifest_sha256") != hashlib.sha256(uv_manifest).hexdigest()
                or coverage["provider"] != "uv.lock" or coverage["completeness"] != "complete"
                or coverage["input_sha256"] != evidence["after_sha256"]):
            raise ValueError("Unexpected uv inventory")
        _graph(after, uv_expected)
    if pin_manifest is not None:
        graph = coverage.get("pin_graph", {})
        if coverage.get("manifest_sha256") != hashlib.sha256(pin_manifest).hexdigest():
            raise ValueError("Missing or changed root declarations")
        if graph.get("status") != "resolved":
            return {"status": "blocked", "reason": "proposed_graph_incomplete", "pin_graph": graph}
    return verify_inventory(before, after, coverage, evidence, provider, directory, source_findings,
                            nuget=nuget_project is not None, pin_graph=graph if pin_manifest is not None else None)


def verify_inventory(before, after, coverage, evidence, provider, directory, source_findings, *,
                     nuget=False, pin_graph=None):
    """Confirm exact package changes and rescan all versions in a freshly parsed proposal."""
    changes = {a["purl"]: a["target_purl"] for a in evidence["actions"] if a["status"] == "proposed"}
    proposed = Counter(c["purl"] for c in after["components"])
    expected = Counter(changes.get(c["purl"], c["purl"]) for c in before["components"])
    allowed = {"composer": {"composer_platform_not_verified"},
               "pub": {"pub_sdk_constraints_not_verified", "pub_transitive_paths_unknown"},
               "bundler": {"bundler_platform_selection_unknown", "version_ranges_not_validated"},
               "cargo": {"cargo_features_and_target_unknown"},
               "gomod": {"go_requirements_are_minimum_versions", "go_indirect_paths_unknown"}}.get(
                   coverage["provider"], {"transitive_closure_not_established"})
    if nuget:
        allowed = {"version_ranges_not_validated"}
    if coverage["provider"] == "maven-repository":
        allowed = set()
    if (not changes or proposed != expected or set(changes) & set(proposed)
            or set(coverage["reasons"]) - allowed):
        raise ValueError("Unexpected update scope")
    if coverage["provider"] in {"npm", "cargo", "gomod", "composer", "bundler", "pub"}:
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
            **({"pin_graph": pin_graph} if pin_graph is not None else {}),
            "input_sha256": coverage["input_sha256"], "completeness": coverage["completeness"],
            "remaining": [{"purl": p, "advisory": a} for p, a in sorted(remaining)],
            "removed": [{"purl": p, "advisory": a} for p, a in sorted(previous - remaining)]}


def prepare(path, directory, bom, inventory, data, plan, findings, gaps, options, provider, registries,
            *, candidates=None, python_checker=False, require_checks=False, uv_resolver=None):
    if inventory["provider"] == "pnpm":
        from scripts import pnpm_ci
        return pnpm_ci.prepare(path, directory, bom, inventory, plan, findings, gaps, options,
                               provider, registries["npm"])
    if uv_resolver and inventory["provider"] == "uv.lock":
        from scripts import uv_fix
        return uv_fix.prepare(path, directory, bom, inventory, plan, findings, gaps, options,
                              provider, registries["pypi"], uv_resolver)
    npm, cargo = inventory["provider"] == "npm", inventory["provider"] == "cargo"
    registry = registries.get("cargo" if cargo else "npm" if npm else "pypi")
    if (data is None and not cargo) or not registry or registry.info["mode"] == "disabled":
        return "not_requested", None
    allowed = {"cargo_features_and_target_unknown"} if cargo else {"transitive_closure_not_established"}
    if (gaps or set(inventory["reasons"]) - allowed or (cargo and not inventory.get("manifest_sha256"))
            or "pin_graph" in inventory and inventory["pin_graph"]["status"] != "resolved"):
        return "incomplete_inputs", None
    lookups = {"lookup_release": registry.lookup, "lookup_findings": provider.checked}
    hashed = inventory["provider"] == "pinned_requirements" and hashed_fix.requested(data)
    if cargo:
        from scripts import cargo_fix
        raw, manifest = declaration_bytes(path), declaration_bytes(path.with_name("Cargo.toml"), 1024 * 1024)
        if (hashlib.sha256(raw).hexdigest() != inventory["input_sha256"]
                or hashlib.sha256(manifest).hexdigest() != inventory["manifest_sha256"]):
            raise ValueError("Cargo inputs changed before verification")
        updated, evidence = cargo_fix.propose_updates(raw, manifest, plan, **lookups)
    elif hashed:
        raw = data
        updated, evidence = hashed_fix.propose_updates(
            raw, plan, lookup_release=registry.graph_lookup, lookup_findings=provider.checked,
            python_version=options["python_version"])
    elif npm:
        raw = path.read_bytes()
        direct = npm_fix.propose_updates(data, raw, plan, **lookups,
                                         node_version=options["node_version"], libc=options["libc"])
        if direct[1].get("reason") == "non_leaf_package" and len(plan["actions"]) == 1:
            # Only the two exact releases are needed. Never search for or
            # substitute a different version to make the child graph fit.
            from scripts import npm_stable
            direct = npm_stable.propose_updates(data, raw, plan, **lookups,
                                                node_version=options["node_version"], libc=options["libc"])
    else:
        raw = data
        direct = python_fix.propose_updates(raw, plan, **lookups, python_version=options["python_version"])
    if npm and direct[1].get("strategy") == "unchanged_npm_dependencies":
        updated, evidence = direct
    elif not cargo and not hashed:
        updated, evidence = _alternatives(raw, data, plan, options, provider, registry, direct,
                                          npm=npm, candidates=candidates)
    status = evidence["status"]
    evidence["project_tests"] = "not_run"
    constraints = evidence.get("constraints", {})
    if updated != raw:
        missing = constraints.get("missing_requires_dist")
        if constraints.get("unresolved_dependencies") or (missing and not python_checker and not hashed):
            status = "incomplete_constraints"
        else:
            params = {}
            if "pin_graph" in inventory:
                roots = declaration_bytes(path.with_name("requirements.in"), 1024 * 1024)
                if hashlib.sha256(roots).hexdigest() != inventory["manifest_sha256"]:
                    raise ValueError("Python roots changed")
                params.update(pin_manifest=roots, pin_lookup=registry.graph_lookup)
            evidence["rescan"] = _rescan(path, updated, bom, evidence, options, provider, directory, findings, **params)
            if evidence["rescan"]["status"] != "passed":
                status = "incomplete_constraints"
            elif hashed:
                # The release record alone cannot prove the hashes of either archive.
                status = evidence["status"] = "requires_wheel_validation"
                evidence["wheel_validation"] = "pending"
            elif missing:
                # PyPI may omit requirements. Only the built-in offline wheel resolver can fill this gap.
                status = "requires_wheel_validation"
                evidence["wheel_validation"] = "pending"
    if status == "incomplete_constraints":
        reason = evidence.get("rescan", {}).get("reason", status)
        evidence.update(reason=reason, status=status)
        for item in evidence["actions"]:
            if item["status"] == "proposed":
                item.update(status="blocked", reasons=[reason])
    evidence.update(apply_eligible=status == "proposed" and not (python_checker or require_checks),
                    before_sha256=hashlib.sha256(raw).hexdigest(),
                    after_sha256=hashlib.sha256(updated).hexdigest())
    write_json(directory / "proposal.json", evidence)
    ready = status in {"proposed", "requires_wheel_validation"} and updated != raw
    return status, (path, raw, updated) if ready else None
