"""Recheck immutable CI inventory evidence. No checkout, schedules or notifications."""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import requests
from packageurl import PackageURL
from packaging.requirements import Requirement

from scripts import advisory_source, ci, ci_diff, ci_html, npm_fix, python_fix, risk
from scripts.ci_data import Advisories, NpmReleases, Releases, _document
from scripts.discovery import DependencyPaths, MAX_INPUTS, check_path
from scripts.inventory import target_environment
from scripts.mitigations import validate_policy
from scripts.npm_paths import instance_ref
from scripts.package_metadata import _compatible_tags
from scripts.polyglot import (_ROOT, _cdx_package, INSTALLED_EXPORTS, LOCAL_CATALOGS, SNAPSHOTS, SNAPSHOT_FIELDS,
                              snapshot_module)
from scripts.reachability_result import INVENTORY_VERSION, inventory_result
from scripts.remediation import PLAN_PREFIXES, build_plan
from scripts.scan_summary import atomic_output, write_json
from scripts.watch_events import compare_project, previous_mitigations, severity, validate_observation


# Deno's approved components use ordinary npm coordinates with either advisory source.
_PUBLIC_SNAPSHOTS = {"deno", "gleam"}
_SCOPED_OSV = {"vcpkg", "github-actions", *SNAPSHOTS} - _PUBLIC_SNAPSHOTS - LOCAL_CATALOGS
_INVENTORY_ONLY = {"rebar", *_PUBLIC_SNAPSHOTS, *_SCOPED_OSV, *LOCAL_CATALOGS}
_SAVED_PATHS = {"hex", "conan", *_INVENTORY_ONLY}
_SNAPSHOT_BUILDS = {name + "_build" for name in SNAPSHOTS} | {"mix_build"}


def _saved_records(project):
    # A Mix approval adds evidence that is absent from an ordinary lock scan.
    return project["provider"] in SNAPSHOTS or project["provider"] == "github-actions" or "mix_build" in project


def _require(condition):
    if not condition:
        raise ValueError("Invalid saved DepReach report")


def _text(value):
    _require(isinstance(value, str) and value and len(value) <= 8192 and value.isprintable())
    return value


def _strings(items):
    _require(isinstance(items, list))
    return [_text(item) for item in items]


def _read(path):
    check_path(path)
    _require(path.stat().st_nlink == 1)
    return _document(path)


def _release_id(manifest, purl, target):
    key = ["release_metadata_available", manifest, purl, target]
    return hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()


def _check_node_ref(provider, package, ref):
    """Scoped services support plain pnpm snapshots or ordinary npm installations."""
    _require(package.type == "npm" and not package.qualifiers)
    name = f"{package.namespace}/{package.name}" if package.namespace else package.name
    if provider == "pnpm":
        digest = hashlib.sha256(f"{name}@{package.version}".encode()).hexdigest()
        _require(ref == "depreach:pnpm:" + digest)
    else:
        location = ref.removeprefix("npm-instance:")
        _require(npm_fix._LOCATION.fullmatch(location) and ref == instance_ref(location)
                 and location.removeprefix("node_modules/").rsplit("/node_modules/", 1)[-1] == name)


def _nuget_target(component, package):
    """Keep just the target identity needed to distinguish restored package instances."""
    from scripts.nuget_assets import component_ref, valid_target

    _require(package.type == "nuget" and not package.namespace and not package.qualifiers)
    fields = {}
    properties = component.get("properties")
    _require(isinstance(properties, list))
    for prop in properties:
        key = prop["name"]
        if key in ("depreach:framework", "depreach:rid"):
            _require(key not in fields)
            fields[key] = _text(prop["value"])
    tfm, rid = fields["depreach:framework"], fields.get("depreach:rid")
    _require(valid_target(tfm, rid))
    target = tfm + ("/" + rid if rid else "")
    _require(component["bom-ref"] == component_ref(target, package.name, package.version))
    return target, [{"name": key, "value": value} for key, value in fields.items()]


_SERVICE_LOCKS = {("Cargo.lock", "cargo"): "pkg:cargo/",
                  ("composer.lock", "composer"): "pkg:composer/",
                  ("Gemfile.lock", "bundler"): "pkg:gem/",
                  ("packages.lock.json", "nuget"): "pkg:nuget/"}


def _bun_package(component):
    """Rebuild the npm identity. The opaque slot hash cannot imply a package name."""
    from scripts.bun_lock import VERSION, _NAME

    ref, name, version = component["bom-ref"], component["name"], component["version"]
    group = _text(component["group"]) if "group" in component else None
    qualified = f"{group}/{name}" if group else name
    _require(re.fullmatch(r"depreach:bun:[0-9a-f]{64}", ref)
             and "/" not in name and len(qualified) <= 214 and _NAME.fullmatch(qualified)
             and len(version) <= 256 and VERSION.fullmatch(version))
    return PackageURL(type="npm", namespace=group, name=name, version=version)


def _check_bun_graph(bom, project, include_dev):
    """Check the saved lock projection before using its root for any new findings."""
    from scripts.bun_lock import _MAX_EDGES, _MAX_PACKAGES, graph_digest

    reasons = set(project["inventory_reasons"])
    blocked = reasons & {"bun_manifest_missing", "bun_manifest_invalid", "bun_manifest_mismatch",
                         "bun_workspaces_unconfirmed", "bun_resolution_unsupported"}
    _require(project["installed_tree_verified"] is False and "bun_installation_not_verified" in reasons
             and project["completeness"] == ("partial" if bom["components"] else "unknown")
             and ("no_versioned_components" in reasons) == (not bom["components"])
             and project["inventory_reasons"] == sorted(reasons)
             and ("bun_manifest_missing" in reasons) == (project["manifest_sha256"] is None)
             and len(blocked) <= 1)
    if blocked:
        _require(all(edge["ref"] != _ROOT for edge in bom["dependencies"]))
    _require(len(bom["components"]) <= _MAX_PACKAGES
             and sum(len(edge["dependsOn"]) for edge in bom["dependencies"]) <= _MAX_EDGES
             and project["bun_graph_sha256"] == graph_digest(bom, {**project, "include_dev": include_dev}))


def _project_bom(bom, project, *, scoped=False, include_dev=True):
    """Keep package identities, bound build targets and recorded edges. Drop opaque properties."""
    _require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5")
    clean = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
             "metadata": {}, "components": [], "dependencies": []}
    refs, parents = set(), set()
    by_package = defaultdict(list)
    root = bom["metadata"].get("component")
    # npm and pnpm share PURLs. Only the service profile fixes the shape
    # of their installation references (other scans can include workspaces).
    node = scoped and project["provider"] in ("npm", "pnpm")
    service_lock = scoped and (project["manifest"], project["provider"]) in _SERVICE_LOCKS
    pub_calls = project["provider"] == "pub" and "dart_calls" in project
    swift_calls = project["provider"] == "swift" and "swift_calls" in project
    if pub_calls or swift_calls:
        _require(type(bom["version"]) is int and bom["version"] == 1
                 and root == {"type": "application", "bom-ref": _ROOT, "name": "project"})
    bun = project["provider"] == "bun"
    actions = project["provider"] == "github-actions"
    _require(actions == ("actions_inventory" in project))
    if actions:
        from scripts.actions_inventory import validate_saved
        validate_saved(project, bom)
    conan = project["provider"] == "conan"
    vcpkg = project["provider"] == "vcpkg"
    _require(vcpkg == (project.get("manifest", "").rsplit("/", 1)[-1] == "vcpkg.json")
             and vcpkg == ("vcpkg_build" in project))
    if vcpkg:
        from scripts import vcpkg_build
        _require(include_dev)
        vcpkg_build.validate_saved(project, bom)
    snapshot = None
    manifest_name = project.get("manifest", "").rsplit("/", 1)[-1]
    for adapter, filename in SNAPSHOTS.items():
        selected = project["provider"] == adapter
        _require(selected == (manifest_name == filename)
                 and selected == (adapter + "_counts" in project)
                 and selected == (adapter + "_graph_sha256" in project)
                 and (selected or adapter + "_build" not in project))
        if selected:
            snapshot = snapshot_module(adapter)
            snapshot.validate_saved(project, bom, include_dev)
    rebar = project["provider"] == "rebar"
    _require(rebar == (project.get("manifest", "").rsplit("/", 1)[-1] == "rebar.lock")
             and rebar == ("rebar_counts" in project)
             and (rebar or "rebar_build" not in project))
    if rebar:
        from scripts import rebar_build
        _require("rebar_build" not in project or include_dev)
        rebar_build.validate_saved(project, bom)
    gradle = "gradle_build" in project and "jvm_calls" in project
    if gradle:
        from scripts import gradle_graph
        _require(include_dev and project["provider"] == "gradle" and project["manifest"] == "gradle.lockfile")
        # Check the complete canonical lock projection before retaining configuration labels.
        gradle_graph.runtime(bom)
    _require(conan == (project.get("manifest", "").rsplit("/", 1)[-1] == "conan.lock")
             and conan == ("conan_build" in project))
    if conan:
        from scripts import conan_build
        _require(include_dev and project["instances"] <= 10_000)
    mix = project["provider"] == "hex"
    approved_mix = "mix_build" in project
    _require(mix == (project.get("manifest", "").rsplit("/", 1)[-1] == "mix.lock")
             and (mix or not approved_mix))
    if mix:
        _require(root == {"type": "application", "bom-ref": _ROOT, "name": "project"}
                 and project["completeness"] != "complete" and project["instances"] <= 10_000)
        if approved_mix:
            from scripts import mix_build
            _require(include_dev and "open_risks_sha256" in project)
            mix_build.validate_saved(project, bom)
        else:
            _require("hex_roots_unknown" in project["inventory_reasons"]
                     and project.get("manifest_sha256") is None)
    _require(bun == (project.get("manifest", "").rsplit("/", 1)[-1] == "bun.lock")
             and bun == ("bun_graph_sha256" in project))
    if bun:
        _require(root == {"type": "application", "bom-ref": _ROOT, "name": "project"})
    composer = project["provider"] == "composer"
    if "composer_graph" in project:
        _require(composer)
    if composer:
        _require(project["manifest"].split("/")[-1] == "composer.lock"
                 and root is not None and root["bom-ref"] == _ROOT)
    assets = project["provider"] == "nuget-assets"
    go_build = project["provider"] == "go-list"
    if go_build:
        from scripts import go_graph, go_list
        _require(project["manifest"].split("/")[-1] == "go-deps.json")
        versions = {}
    targets = {}
    if assets or go_build or service_lock or scoped and project["provider"] in ("maven", "gomod"):
        _require(root is not None and root["bom-ref"] == _ROOT)
    if node:
        expected = instance_ref("") if project["provider"] == "npm" else _ROOT
        _require(root is not None and root["bom-ref"] == expected)
    if root is not None:
        ref = _text(root["bom-ref"])
        refs.add(ref)
        name = _text(root["name"])
        if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", name):
            name = "project"
        clean["metadata"]["component"] = {"type": "application", "bom-ref": ref, "name": name}
    _require(isinstance(bom["components"], list) and len(bom["components"]) == project["instances"])
    for ordinal, component in enumerate(bom["components"], 1):
        ref = _text(component["bom-ref"])
        _require(ref not in refs and component["type"] == "library")
        _require(bun == ref.startswith("depreach:bun:"))
        _require(actions == ref.startswith("depreach:github-actions:"))
        for adapter in SNAPSHOTS:
            _require((project["provider"] == adapter) == ref.startswith(f"depreach:{adapter}:"))
        refs.add(ref)
        if "purl" not in component:
            _require(not (node or assets or go_build or service_lock or bun or mix or conan or rebar or vcpkg)
                     and "component_without_purl" in project["lookup_issues"])
            clean["components"].append({"type": "library", "bom-ref": ref, "name": "unresolved"})
            continue
        _text(component["name"])
        _text(component["version"])
        if actions:
            pkg = PackageURL.from_string(component["purl"])
        elif conan:
            pkg = conan_build.package(component)
        elif vcpkg:
            pkg = vcpkg_build.package(component)
        elif snapshot:
            pkg = snapshot.package(component)
        else:
            pkg = _bun_package(component) if bun else _cdx_package(component)
        _require(pkg is not None and pkg.to_string() == component["purl"])
        if mix:
            _require(pkg.type == "hex" and ref == f"depreach:hex:{ordinal}"
                     and approved_mix == ("properties" in component))
        if composer:
            _require(pkg.type == "composer" and pkg.namespace and not pkg.qualifiers and not pkg.subpath
                     and ref == f"depreach:composer:{ordinal}")
        if node:
            _check_node_ref(project["provider"], pkg, ref)
        if service_lock or scoped and project["provider"] in ("maven", "gomod"):
            _require(ref == f'depreach:{project["provider"]}:{ordinal}')
        if service_lock:
            _require(pkg.name and not pkg.qualifiers and not pkg.subpath
                     and bool(pkg.namespace) == (pkg.type == "composer"))
            if pkg.namespace:
                _require(re.fullmatch(r"[a-z0-9_][a-z0-9_.-]*", pkg.namespace))
        if go_build:
            module = f"{pkg.namespace}/{pkg.name}"
            name = ref.removeprefix("go-import:")
            _require(pkg.type == "golang" and pkg.namespace and not pkg.qualifiers and not pkg.subpath
                     and go_list._path(module) and "+" not in module and go_list._HOST.fullmatch(module.split("/")[0])
                     and go_list._version(module, pkg.version)
                     and versions.setdefault(module, pkg.version) == pkg.version
                     and name != ref and go_list._path(name)
                     and (name == module or name.startswith(module + "/")))
        by_package[component["purl"]].append(ref)
        kept = {key: component[key] for key in
                ("type", "bom-ref", "name", "version", "group", "purl") if key in component}
        if actions or conan or gradle or rebar or approved_mix or vcpkg or (snapshot and "properties" in component):
            kept["properties"] = component["properties"]
        if pub_calls or swift_calls:
            prop, = component["properties"]
            key = "scope" if pub_calls else "source"
            choices = ("main", "dev", "transitive") if pub_calls else ("github.com",)
            _require(prop.keys() == {"name", "value"} and prop["name"] == "depreach:" + key
                     and prop["value"] in choices)
            kept["properties"] = [prop]
        if assets:
            targets[ref], kept["properties"] = _nuget_target(component, pkg)
        if composer and "composer_graph" in project:
            scope, = component["properties"]
            _require(scope.keys() == {"name", "value"})
            kept["properties"] = [scope]
        clean["components"].append(kept)
    _require(sorted(by_package) == project["packages"])
    _require(isinstance(bom["dependencies"], list))
    for edge in bom["dependencies"]:
        ref = _text(edge["ref"])
        children = _strings(edge["dependsOn"])
        _require(ref in refs and ref not in parents and set(children) <= refs and len(set(children)) == len(children))
        if service_lock or composer or bun or mix or conan:
            _require(_ROOT not in children and ref not in children)
        if mix and not approved_mix:
            _require(ref != _ROOT)
        if bun or mix:
            _require(children and children == sorted(children))
        if assets:
            _require(all(child in targets and (ref == _ROOT or targets[ref] == targets[child]) for child in children))
        parents.add(ref)
        clean["dependencies"].append({"ref": ref, "dependsOn": children})
    if mix:
        _require(sum(len(e["dependsOn"]) for e in clean["dependencies"]) <= 50_000)
    if conan:
        conan_build.validate_saved(clean, project)
    if bun:
        _check_bun_graph(clean, project, include_dev)
        if scoped:
            _require(DependencyPaths(clean, provider="bun").previous.keys() == refs)
    elif composer:
        from scripts.composer_projection import validate_saved
        validate_saved(clean, project, include_dev=include_dev)
    elif service_lock:
        _require(DependencyPaths(clean, provider=project["provider"]).previous.keys() == refs)
    if project["provider"] in ("maven-tree", "maven-repository"):
        from scripts.maven_tree import retain_context

        _require(root is not None and root["bom-ref"] == _ROOT)
        if retain_context(bom, clean):
            _require("maven_tree_incomplete" in project["inventory_reasons"])
        if project["provider"] == "maven-repository":
            _require(project["manifest"] == "pom.xml" and project["completeness"] == "complete"
                     and not project["inventory_reasons"] and len(by_package) == len(clean["components"]))
    if go_build:
        # A saved graph must still describe import edges from this build.
        # DependencyPaths below derives the witnesses again from those edges.
        edges = {ref: [] for ref in refs}
        for edge in clean["dependencies"]:
            _require(_ROOT not in edge["dependsOn"])
            edges[edge["ref"]] = edge["dependsOn"]
        _require(not go_graph._cyclic(edges))
        if project["completeness"] == "complete":
            proof = DependencyPaths(clean, provider="go-list")
            _require(not project["inventory_reasons"] and proof.previous.keys() == refs)
    return clean, by_package


def _validate_observations(summary, rows):
    """Check current full findings separately from historical risk projections."""
    advisory_source.validate(summary, rows)
    if "findings_sha256" not in summary:
        # Older reports predate both digest fields. A partly stripped report
        # must not silently select the legacy severity comparison.
        _require("risk" not in summary and all("open_risks_sha256" not in p for p in summary["projects"]))
        return
    source = summary["advisories"]["source"]
    expected = inventory_result()
    versions = set()
    for row in rows:
        validate_observation(row, source=source)
        # Older CI used the Python analyzer's default version on this shared
        # placeholder. Reviewed call evidence has its own fields and scope.
        reach = row["reachability"]
        version = reach["analyzer_version"]
        _require(type(version) is str and (
            version == INVENTORY_VERSION or re.fullmatch(r"python-static-v[0-9]{1,4}(?:\.[0-9]{1,4})?", version)))
        versions.add(version)
        _require(len(versions) == 1 and reach == {**expected, "analyzer_version": version})
    for previous in summary.get("unconfirmed", []):
        # A previous incomplete observation can intentionally omit its level.
        if "severity" in previous:
            _require(previous["severity"] is not None and severity(previous) == previous["severity"])


def _observations(previous, summary, read, *, compare_projects=False, snapshots=None):
    from scripts import risk_comparison

    rows, checksum = read(previous / "findings.json")
    _require(summary.get("findings_sha256", checksum) == checksum)
    _require(type(rows) is list and type(summary["findings"]) is int and len(rows) == summary["findings"])
    _validate_observations(summary, rows)
    grouped = _by_project(rows)
    total = 0
    for number, project in enumerate(summary["projects"], 1):
        if project.get("status") != "scanned":
            continue
        values = grouped.pop(project["manifest"], [])
        if summary["advisories"]["source"] in ("osv", "purl"):
            _require(len({(row["purl"], row["cve"]) for row in values}) == len(values))
        checked = project["versions_checked"]
        _require(type(checked) is int and len({row["purl"] for row in values}) <= checked <= len(project["packages"]))
        _require(type(project["findings"]) is int and project["findings"] == len(values))
        total += checked
        if compare_projects or _saved_records(project):
            folder = f"project-{number:04d}"
            _require(folder == project["artifacts"])
            saved, _ = read(previous / folder / "findings.json")
            _require(json.dumps(saved, sort_keys=True) == json.dumps(values, sort_keys=True))
    _require(not grouped and type(summary["versions_checked"]) is int and total == summary["versions_checked"])
    risk_comparison.validate(previous, summary, rows, read, snapshots=snapshots)
    return rows, checksum


def check_explanation_source(root, summary):
    """Some historical plan-only inputs never included an advisory inventory."""
    if "advisories" not in summary:
        if not summary["projects"] and summary.get("findings") == 0:
            rows, checksum = _read(root / "findings.json")
            _require(rows == [] and summary.get("findings_sha256", checksum) == checksum)
            return []
        _require(not {"findings", "findings_sha256", "versions_checked", "projects_scanned", "scope"}.intersection(summary)
                 and not any("open_risks_sha256" in p for p in summary["projects"]))
        return []
    rows, _ = _observations(root, summary, _read, compare_projects=True)
    return rows


def _finding(row, packages):
    """Retain only previous evidence needed for comparison and notification identity."""
    path, purl = row["manifest"], row["purl"]
    refs = sorted(_strings(row["component_refs"]))
    _require(refs and refs == sorted(packages[path].get(purl, [])))
    _require(row.get("fingerprint") == ci_diff.fingerprint(row))
    item = {"manifest": path, "purl": purl, "component_refs": refs,
            "cve": _text(row["cve"]), "aliases": _strings(row.get("aliases", [])),
            "fingerprint": row["fingerprint"]}
    if level := severity(row):
        item["severity"] = level
    for field in ("osv_fix_versions", "vdb_fix_versions"):
        if field in row:
            item[field] = _strings(row[field])
    return item


def _by_project(findings):
    result = defaultdict(list)
    for row in findings:
        result[row["manifest"]].append(row)
    return result


def _load(previous, *, read=None, include_imports=False, replay=None, snapshots=None):
    """Validate all report files before contacting a data provider.

    A summary hash binds SBOM bytes to this run. This checks consistency, not
    authenticity. Operators must supply their own trusted scan artifacts.
    """
    read = read or _read
    summary, digest = read(previous / "summary.json")
    _require(summary["format"] == "depreach.ci" and summary["schema_version"] == 1)
    _require(summary["scope"] == "declarative_inventory" and summary["errors"] == [] and
             summary["status"] in ("scanned", "observed", "incomplete", "policy_failed"))
    _require(summary["coverage"] in ("complete_for_inputs", "partial"))
    _require(isinstance(summary["include_dev"], bool))
    _require(type(summary.get("inventory_precedes_update", False)) is bool)
    for key in ("python_version", "target_os", "target_cpu", "node_version", "libc"):
        if summary[key] is not None:
            _text(summary[key])
    _strings(summary["excluded_directories"])
    _require(isinstance(summary["skipped"], list))
    summary["skipped"] = [{"path": ci_diff._relative(item["path"]), "reason": _text(item["reason"])}
                          for item in summary["skipped"]]
    _require(summary["advisories"]["source"] in ("osv", "vdb", "purl"))
    if "mitigations_sha256" in summary:
        _require(re.fullmatch(r"[a-f0-9]{64}", summary["mitigations_sha256"]))
    _require(isinstance(summary["projects"], list) and 0 < len(summary["projects"]) <= MAX_INPUTS)
    _require(len(summary["projects"]) == summary["projects_scanned"])
    if "project_directory" in summary:
        from scripts.ci_components import valid_path
        _require(valid_path(summary["project_directory"]) and not summary["skipped"] and len(summary["projects"]) == 1)
        project = summary["projects"][0]
        profile = (project["manifest"], project["provider"])
        prefixes = {("requirements.txt", "pinned_requirements"): "pkg:pypi/",
                    ("pnpm-lock.yaml", "pnpm"): "pkg:npm/",
                    ("package-lock.json", "npm"): "pkg:npm/"}
        read_only = {("pom.xml", "maven"): "pkg:maven/", ("maven-deps.json", "maven-tree"): "pkg:maven/",
                     ("go.mod", "gomod"): "pkg:golang/", ("go-deps.json", "go-list"): "pkg:golang/",
                     ("bun.lock", "bun"): "pkg:npm/",
                     **_SERVICE_LOCKS}
        if profile == ("bun.lock", "bun"):
            from scripts.ci_components import _SCANS
            _require(set(project["inventory_reasons"]) == _SCANS["bun.lock"][1]
                     and summary.get("verification", "not_run") == "not_run")
        if profile in _SERVICE_LOCKS:
            from scripts.ci_components import _SCANS
            limits = _SCANS[profile[0]][1]
            omit_unknown = not summary["include_dev"] and profile[1] != "composer"
            dev_gap = "dev_scope_not_distinguishable"
            _require(project["completeness"] == "partial" and project["inventory_reasons"]
                     and set(project["inventory_reasons"]) <= limits | {dev_gap}
                     and (dev_gap in project["inventory_reasons"]) == omit_unknown
                     and summary.get("verification", "not_run") == "not_run")
        if profile in read_only:
            _require(project["packages"] and project["update"] == "not_requested"
                     and not summary["applied"] and not summary.get("delivery"))
        prefixes.update(read_only)
        _require(profile in prefixes and all(purl.startswith(prefixes[profile]) for purl in project["packages"]))
    boms, packages = {}, {}
    reported = set(_strings(summary.get("reported_releases", [])))
    _require(all(re.fullmatch(r"[a-f0-9]{64}", identity) for identity in reported))
    for number, project in enumerate(summary["projects"], 1):
        path = ci_diff._relative(project["manifest"])
        directory = f"project-{number:04d}"
        _require(path == project["manifest"] and path not in boms)
        _require(project["artifacts"] == directory and project["status"] == "scanned")
        _require(project["completeness"] in ("complete", "partial", "unknown"))
        _text(project["provider"])
        if project["provider"] == "bun":
            _require(summary["coverage"] == "partial" and project["update"] == "not_requested")
        _strings(project["inventory_reasons"])
        _strings(project["lookup_issues"])
        _require(re.fullmatch(r"[a-f0-9]{64}", project["input_sha256"]))
        if project.get("manifest_sha256") is not None:
            _require(re.fullmatch(r"[a-f0-9]{64}", project["manifest_sha256"]))
        _require(0 <= project["versions_checked"] <= len(project["packages"]))
        bom, checksum = read(previous / directory / "sbom.json")
        _require(project["sbom_sha256"] == checksum)
        boms[path], packages[path] = _project_bom(bom, project, scoped="project_directory" in summary,
                                                  include_dev=summary["include_dev"])
        if project["provider"] in _SAVED_PATHS:
            _require(summary["coverage"] == "partial")
        if project["provider"] in _INVENTORY_ONLY or "mix_build" in project:
            _require("findings_sha256" in summary and type(summary["versions_checked"]) is int
                     and type(summary["projects_scanned"]) is int and type(summary["findings"]) is int
                     and type(project["findings"]) is int
                     and type(project["versions_checked"]) is int
                     and (project["lookup_issues"] or project["versions_checked"] == len(project["packages"])))
        if (project["provider"] in _SCOPED_OSV and project["packages"]
                and summary["advisories"]["source"] != "osv"):
            _require(project["versions_checked"] == 0 and "vdb_unsupported_package" in project["lookup_issues"])
        if "rebar_build" in project:
            _require(project["manifest"] == "rebar.lock" and project["update"] == "not_requested"
                     and len(summary["projects"]) == 1 and not summary["skipped"] and not summary["applied"]
                     and not summary.get("inventory_precedes_update")
                     and all(summary[k] is None for k in ("target_os", "target_cpu", "node_version", "libc")))
        if project["provider"] in ("conan", "vcpkg") or not _SNAPSHOT_BUILDS.isdisjoint(project):
            _require(len(summary["projects"]) == 1 and not summary["skipped"] and not summary["applied"]
                     and not summary.get("inventory_precedes_update")
                     and all(summary[k] is None for k in ("target_os", "target_cpu", "node_version", "libc")))
        if project.get("update") in ("proposed", "incomplete_constraints", "requires_wheel_validation"):
            # A CI proposal already disclosed this exact candidate in its report.
            proposal, _ = read(previous / directory / "proposal.json")
            for action in proposal["actions"]:
                # The candidate was observed even when a later constraint
                # check prevented applying it. Rechecking it is not a new release.
                stopped = (project["update"] == proposal.get("status") == "incomplete_constraints"
                           and action["status"] == "blocked"
                           and proposal.get("reason") in ("incomplete_constraints", "proposed_graph_incomplete")
                           and action.get("reasons") == [proposal["reason"]])
                if action["status"] == "proposed" or stopped:
                    _require(action["purl"] in packages[path])
                    reported.add(_release_id(path, action["purl"], _text(action["target_purl"])))
    if "github_actions" in summary or any(p["provider"] == "github-actions" for p in summary["projects"]):
        from scripts.actions_scan import validate_run
        validate_run(summary)
    rows, checksum = _observations(previous, summary, read, snapshots=snapshots)
    findings = [_finding(row, packages) for row in rows]
    projects = {p["manifest"]: p for p in summary["projects"]}
    go_paths, inventory_paths = {}, {}
    for row, item in zip(rows, findings):
        name = item["manifest"]
        project = projects[name]
        public = project["provider"] in _PUBLIC_SNAPSHOTS
        selected_osv = (public or "mix_build" in project) and summary["advisories"]["source"] == "osv"
        actions = project["provider"] == "github-actions"
        if project["provider"] in LOCAL_CATALOGS:
            _require(row["source"] == summary["advisories"]["source"] == "purl"
                     and "installation_paths" not in row and row["reachability"] == inventory_result())
        if actions or public or project["provider"] in INSTALLED_EXPORTS:
            adapter = project["provider"]
            calls = public and adapter + "_build" in project and adapter + "_calls" in project
            _require("installation_paths" not in row
                     and {k for k in row if k.endswith("_evidence")} == ({adapter + "_call_evidence"} if calls else set())
                     and row["reachability"] == inventory_result())
        if project["provider"] in _SCOPED_OSV or "mix_build" in project or public:
            pkg = PackageURL.from_string(item["purl"])
            package = f"{pkg.namespace}/{pkg.name}" if (actions or public) and pkg.namespace else pkg.name
            _require(row["package"] == package and row["installed_version"] == pkg.version)
        if project["provider"] in _SCOPED_OSV or selected_osv:
            records = row["source_records"]
            _require(row["source"] == summary["advisories"]["source"] == "osv"
                     and type(records) is list and all(type(r["matched"]) is bool for r in records)
                     and any(r["matched"] for r in records))
            if _saved_records(project):
                from scripts.osv import _match
                labels = {item["cve"], *item["aliases"]}
                _require(len(labels) == 1 + len(item["aliases"]))
                fixes = set()
                for record in records:
                    _require(record.keys() == {"id", "modified", "matched", "ranges", "versions"}
                             and _text(record["id"]) in labels)
                    applies, gaps, hints = _match([record], pkg)
                    if (public or actions or project["provider"] in INSTALLED_EXPORTS
                            or (project["provider"] == "renv" and "bioconductor" in project.get("renv_build", {}))):
                        _require(gaps <= set(project["lookup_issues"]))
                    if (selected_osv or actions) and summary["advisories"].get("mode") == "network":
                        # The server queried this version. Retain the finding, including
                        # gaps when the local range comparison cannot confirm it.
                        _require("sha256" not in summary["advisories"] and record["matched"]
                                 and gaps <= set(project["lookup_issues"]))
                        if not applies and not gaps:
                            # Flattened rows can hide an empty row or an unresolved Git interval.
                            _require(set(project["lookup_issues"]) & {
                                "osv_server_disagreement", "osv_affected_versions_missing", "osv_range_unresolved"})
                    else:
                        _require(applies == record["matched"])
                    if record["matched"]:
                        fixes.update(hints)
                _require(sorted(fixes) == item["osv_fix_versions"])
        if project["provider"] in _SAVED_PATHS:
            if name not in inventory_paths:
                inventory_paths[name] = DependencyPaths(boms[name], provider=project["provider"])
            expected = inventory_paths[name].for_finding(item)
            _require(json.dumps(row["dependency_paths"], sort_keys=True) == json.dumps(expected, sort_keys=True))
        if "go_package_evidence" not in row:
            continue
        from scripts.go_scope import previous_count
        _require(project["provider"] == "go-list" and summary["advisories"]["source"] == "osv"
                 and summary.get("findings_sha256") == checksum)
        if name not in go_paths:
            go_paths[name] = DependencyPaths(boms[name], provider="go-list")
        count = previous_count(row, go_paths[name], inventory_complete=project["completeness"] == "complete")
        if include_imports and count is not None:
            item["go_import_count"] = count
    by_project = _by_project(findings)
    pending = _by_project(_finding(row, packages) for row in summary.get("unconfirmed", []))
    mitigations = {}
    for project in summary["projects"]:
        path = project["manifest"]
        risks, checksum = read(previous / project["artifacts"] / "open-risks.json")
        _require(project.get("open_risks_sha256", checksum) == checksum)
        mitigations[path] = previous_mitigations(risks, by_project[path], pending[path],
                                                 legacy="open_risks_sha256" not in project)
    if replay is not None:
        replay(summary, rows, boms)
    return {"summary": summary, "findings": findings}, boms, pending, digest, reported, mitigations


def _release_status(registry, provider, target, python_version):
    """Only inspect published metadata. Never fetch an artifact or execute a build."""
    name = f"{target.namespace}/{target.name}" if target.namespace else target.name
    version = target.version
    try:
        release = registry.lookup(name, version)
    except (ValueError, OSError, RuntimeError, requests.RequestException):
        return "release_lookup_failed"
    if release is None:
        return "release_not_found"
    if target.type == "cargo":
        if release.get("name") != name or release.get("vers") != version:
            return "release_identity_mismatch"
        if release.get("yanked") is not False:
            return "release_yanked_or_unknown"
    elif target.type == "golang":
        if release.get("Path") != name or release.get("Version") != version:
            return "release_identity_mismatch"
        if not (release.get("Sum") and release.get("GoModSum")):
            return "incomplete_release_metadata"
    elif target.type == "pypi":
        env = target_environment({"python_full_version": python_version})
        _, reason = python_fix._wheel(release, name, version, env, set(_compatible_tags(env)))
        if reason:
            return reason
        requirements = release["info"].get("requires_dist")
        if not isinstance(requirements, list):
            return "incomplete_release_metadata"
        try:
            for requirement in requirements:
                Requirement(requirement)
        except (ValueError, TypeError):
            return "incomplete_release_metadata"
    else:
        if release.get("name") != name or release.get("version") != version:
            return "release_identity_mismatch"
        if any(release.get(field) for field in ("deprecated", "withdrawn", "yanked")):
            return "deprecated_release"
        dist = release.get("dist")
        if not isinstance(dist, dict):
            return "incomplete_release_metadata"
        try:
            npm_fix._dist(name, version, dist.get("tarball"), dist.get("integrity"))
        except npm_fix._Blocked:
            return "invalid_release_distribution"
    try:
        if provider.checked(target.to_string()):
            return "candidate_has_findings"
    except (ValueError, OSError, RuntimeError, requests.RequestException):
        return "candidate_lookup_incomplete"
    return "available"


def _release_checks(report, manifest, plan, registries, provider, gaps):
    for action in plan["actions"]:
        if action["status"] != "review_candidate":
            continue
        package = PackageURL.from_string(action["purl"])
        registry = registries.get(package.type)
        if registry is None or registry.info["mode"] == "disabled":
            continue
        target = package._replace(version=action["candidate_version"])
        if gaps or package.qualifiers or package.subpath:
            status = "incomplete_inputs"
        else:
            status = _release_status(registry, provider, target, report["python_version"])
        yield {"manifest": manifest, "purl": action["purl"], "target_purl": target.to_string(),
               "candidate_version": target.version, "status": status, "verification": "not_run"}


def _release_events(checks, reported):
    for check in checks:
        if check["status"] != "available":
            continue
        identity = _release_id(check["manifest"], check["purl"], check["target_purl"])
        if identity not in reported:
            reported.add(identity)
            yield {**check, "id": identity, "kind": "release_metadata_available", "status": "open",
                   "next_action": "Rescan a clean checkout and test the proposed update."}


def _recheck(output, before, boms, provider, registries, *, pending, mitigations, policy, signals=None):
    old = before["summary"]
    report = {key: old[key] for key in ("format", "schema_version", "excluded_directories", "skipped",
                                       *ci_diff._CONTEXT)}
    if "project_directory" in old:
        report["project_directory"] = old["project_directory"]
    if "github_actions" in old:
        report["github_actions"] = old["github_actions"]
    report.update(projects=[], errors=[], applied=[], advisories=provider.info, inventory_reused=True)
    if old.get("applied") or old.get("inventory_precedes_update"):
        report["inventory_precedes_update"] = True
    report["releases"] = {key: reg.info for key, reg in registries.items()}
    rows, checks, events, unconfirmed = [], [], {}, []
    by_project = _by_project(before["findings"])
    today = datetime.now(timezone.utc).date()
    for project in old["projects"]:
        manifest = project["manifest"]
        directory = output / project["artifacts"]
        bom = boms[manifest]
        write_json(directory / "sbom.json", bom)
        # A missing version cannot be a bridge in a path to another package.
        paths = DependencyPaths(bom, provider=project["provider"])
        findings, checked, gaps = ci._matches(bom, paths, provider, manifest, inventory_paths=True,
                                              inventory_complete=project["completeness"] == "complete")
        if project["provider"] in ("maven-tree", "nuget-assets"):
            # The inventory is fixed during a recheck. Recover the previous
            # comparison evidence from that SBOM, never from saved display paths.
            routes = {row["purl"]: row["dependency_paths"] for row in findings}
            for previous in by_project[manifest]:
                if previous["purl"] in routes:
                    previous["dependency_paths"] = routes[previous["purl"]]
        if signals is not None:
            signals.enrich(findings)
        if provider.info.get("update") == "failed":
            gaps.append("database_refresh_failed")
        plan = build_plan([row for row in findings if row["purl"].startswith(PLAN_PREFIXES)])
        checks.extend(_release_checks(report, manifest, plan, registries, provider, gaps))
        write_json(directory / "findings.json", findings)
        write_json(directory / "plan.json", plan)
        changes, risks, missing = compare_project(
            by_project[manifest], findings, pending[manifest], plan,
            previous=mitigations[manifest], policy=policy, today=today,
            # A local record is exact even when another release has no entry.
            # Compare the observed severities while retaining all report gaps.
            old_complete=not project["lookup_issues"] or old["advisories"]["source"] == "purl",
            complete=not gaps or provider.info["source"] == "purl")
        unconfirmed.extend(missing)
        events.update((event["id"], event) for event in changes)
        write_json(directory / "open-risks.json", risks)
        summary = {k: project[k] for k in ("manifest", "artifacts", "provider", "input_sha256",
                                           "status", "completeness", "inventory_reasons", "instances", "packages")}
        if "composer_graph" in project:
            summary["composer_graph"] = project["composer_graph"]
        for field in ("conan_build", "rebar_build", "rebar_counts", "vcpkg_build", "actions_inventory",
                      *SNAPSHOT_FIELDS, *sorted(_SNAPSHOT_BUILDS)):
            if field in project:
                summary[field] = project[field]
        if project["provider"] == "bun":
            summary.update(bun_graph_sha256=project["bun_graph_sha256"], installed_tree_verified=False)
        summary.update(manifest_sha256=project.get("manifest_sha256"),
                       sbom_sha256=hashlib.sha256((directory / "sbom.json").read_bytes()).hexdigest(),
                       open_risks_sha256=hashlib.sha256((directory / "open-risks.json").read_bytes()).hexdigest(),
                       versions_checked=checked, findings=len(findings), lookup_issues=gaps, update="not_requested")
        report["projects"].append(summary)
        rows.extend(findings)
    ci._summarize(report, rows, argparse.Namespace(new_only=False, require_complete=False, fail_on="never"))
    if (any(p["lookup_issues"] for p in report["projects"]) or
            any(check["status"] in ("release_lookup_failed", "candidate_lookup_incomplete") for check in checks)):
        report.update(status="incomplete", coverage="partial", exit_code=3)
    report["unconfirmed"] = unconfirmed
    if signals is not None:
        report["risk"] = signals.summarize(rows, rows)
    if unconfirmed and report["status"] == "scanned":
        report["status"] = "observed"
    return {"summary": report, "findings": rows}, checks, [events[key] for key in sorted(events)]


def _event_policy(report, events, args):
    """Gate this recheck's deduplicated changes, never the saved observation."""
    selected = sorted(set(args.fail_on_event))
    if not selected and not args.require_complete:
        return
    counts = Counter(event["kind"] for event in events)
    _require(counts.keys() <= ci_html.WATCH_LABELS.keys())
    matched = {kind: counts[kind] for kind in sorted(counts) if "any" in selected or kind in selected}
    blocked = args.require_complete and (report["coverage"] != "complete_for_inputs" or bool(report["unconfirmed"])
                                        or bool(report.get("inventory_precedes_update"))
                                        or report.get("risk", {}).get("coverage") == "partial")
    report["event_policy"] = {"fail_on_event": selected, "require_complete": args.require_complete,
                              "matched": matched, "coverage_blocked": blocked}
    # Preserve observation failures and incomplete lookups even on a policy hit.
    if report["exit_code"] == 0:
        if blocked:
            report.update(status="incomplete", exit_code=3)
        elif matched:
            report.update(status="policy_failed", exit_code=1)


def _policy_counts(policy, separator=" · "):
    gate = "blocked" if policy["coverage_blocked"] else "passed" if policy["require_complete"] else "off"
    count = sum(policy["matched"].values())
    return f'{count} matched {"event" if count == 1 else "events"}{separator}coverage gate {gate}'


def _markdown(report, watch):
    """Include the validated service scope, never package names, advisory IDs or policy text."""
    events = Counter(event["kind"] for event in watch["events"])
    lines = ["## DepReach · Saved SBOM recheck", "",
             "The checkout was not scanned or changed. No application tests ran and no pull requests were created or updated.",
             "", "| Projects | Versions checked | Current findings | Changes | Unconfirmed findings |",
             "|---|---|---|---|---|",
             f'| {len(report["projects"])} | {report["versions_checked"]:d} | {report["findings"]:d} | '
             f'{len(watch["events"])} | {len(report["unconfirmed"])} |', ""]
    if verified := watch.get("previous_risk_sha256"):
        names = " and ".join(key.upper() for key in ("kev", "epss") if key in verified)
        lines += [f"Previous {names} evidence reproduced from the original snapshots.", ""]
    if previous := watch.get("previous_advisories"):
        kind = "local PURL" if previous.get("source") == "purl" else "OSV"
        lines += [f"Previous {kind} snapshot replayed · Versions checked {previous['versions_checked']} · "
                  f"Findings reproduced {previous['findings']}", ""]
    if directory := report.get("project_directory"):
        lines += [f"This recheck covers only the saved inventory for service `{directory}`.", ""]
    if report.get("inventory_precedes_update"):
        lines += ["This inventory predates an applied change. Scan the updated checkout to replace it.", ""]
    if policy := watch.get("event_policy"):
        lines += [f"**Event policy** · {_policy_counts(policy)}", ""]
    if report["coverage"] != "complete_for_inputs":
        lines += ["Coverage is partial. Review the saved inventory and lookup gaps in summary.json.", ""]
    if report["unconfirmed"]:
        lines += ["Unconfirmed findings remain open. Check the original advisories before closing any risk.", ""]
    if events:
        lines.extend(f"- {label} · {events[kind]}" for kind, label in ci_html.WATCH_LABELS.items() if events[kind])
        lines.append("")
    lines.append("See index.html and watch.json for changes. SARIF includes only current findings.")
    return "\n".join(lines + risk.markdown(report)) + "\n"


def _run(args, output):
    watch = {"format": "depreach.watch", "schema_version": 1, "events": []}
    stage = "previous_report"
    try:
        def replay(summary, rows, boms):
            nonlocal stage
            from scripts import advisory_replay
            stage = "previous_advisories"
            watch["previous_advisories"] = advisory_replay.verify(args.previous_advisories.absolute(), summary, rows, boms)

        snapshots = None
        if args.previous_kev or args.previous_epss:
            from scripts.risk_replay import Snapshots
            stage = "previous_risk"
            snapshots = Snapshots(args.previous_kev, args.previous_epss, outside=(args.previous.absolute(), output))
        stage = "previous_report"
        before, boms, pending, digest, reported, mitigations = _load(
            args.previous.absolute(), include_imports=True, replay=replay if args.previous_advisories else None,
            snapshots=snapshots)
        if snapshots is not None:
            stage = "previous_risk"
            snapshots.confirm()
        watch["previous_summary_sha256"] = digest
        stage = "mitigations"
        policy = None
        if args.mitigations:
            policy, policy_digest = _read(args.mitigations.absolute())
            validate_policy(policy)
        elif "mitigations_sha256" in before["summary"] or any(mitigations.values()):
            raise ValueError("Supply the trusted mitigation policy for this run")
        stage = "risk"
        signals = risk.load(args)
        stage = "advisories"
        if args.purl_advisories:
            from scripts.build_calls import Inputs
            from scripts.purl_catalog import Index
            project, = before["summary"]["projects"]
            _require(project["provider"] in LOCAL_CATALOGS and project["provider"] + "_build" in project)
            catalog_inputs = Inputs(args.previous, output)
            provider = Index(*catalog_inputs.document(args.purl_advisories))
        else:
            provider = Advisories(args.source, snapshot=args.advisories, offline=args.offline)
        stage = "releases"
        registries = {"pypi": Releases(snapshot=args.releases, network=args.allow_pypi),
                      "npm": NpmReleases(snapshot=args.npm_releases, network=args.allow_npm)}
        if args.cargo_releases or args.allow_cargo:
            from scripts.cargo_registry import CargoReleases
            registries["cargo"] = CargoReleases(snapshot=args.cargo_releases, network=args.allow_cargo)
        if args.go_releases:
            from scripts.go_releases import GoReleases
            registries["golang"] = GoReleases(args.go_releases.absolute(), outside=(args.previous.absolute(), output))
        stage = "recheck"
        after, checks, events = _recheck(output, before, boms, provider, registries, pending=pending,
                                         mitigations=mitigations, policy=policy, signals=signals)
        if args.purl_advisories:
            catalog_inputs.confirm()
        stage = "comparison"
        for item in before["findings"]:
            item.pop("go_import_count", None)
        diff = ci_diff.compare_runs(before, after)
        _require(not diff["resolved"])
        events.extend(_release_events(checks, reported))
        report = after["summary"]
        if "project_directory" in report:
            watch["project_directory"] = report["project_directory"]
        report["reported_releases"] = sorted(reported)
        if args.mitigations:
            report["mitigations_sha256"] = policy_digest
        _event_policy(report, events, args)
        if "event_policy" in report:
            watch["event_policy"] = report["event_policy"]
        watch.update(status=report["status"], coverage=report["coverage"], events=events,
                     release_checks=checks, unconfirmed=len(report["unconfirmed"]), exit_code=report["exit_code"])
        if snapshots is not None:
            stage = "previous_risk"
            snapshots.confirm()
            watch["previous_risk_sha256"] = snapshots.digests
        stage = "export"
        write_json(output / "diff.json", diff)
        write_json(output / "findings.json", after["findings"])
        report["findings_sha256"] = hashlib.sha256((output / "findings.json").read_bytes()).hexdigest()
        write_json(output / "results.sarif", ci._sarif(after["findings"], directory=report.get("project_directory")))
        with atomic_output(output / "summary.md") as temporary:
            temporary.write_text(_markdown(report, watch), encoding="utf-8")
            ci_html.write_report(output, report, after["findings"], watch=watch)
        write_json(output / "summary.json", report)
    except Exception as exc:
        watch.update(status="error", exit_code=4, coverage="unknown", events=[],
                     error={"stage": stage, "kind": type(exc).__name__})
        _event_policy(watch, [], args)
    write_json(output / "watch.json", watch)
    detail = " | " + _policy_counts(watch["event_policy"], " | ") if "event_policy" in watch else ""
    print(f"DepReach watch {watch['status']} | {len(watch['events'])} events | {watch['coverage']}{detail}")
    return watch["exit_code"]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach watch", description=__doc__, allow_abbrev=False)
    parser.add_argument("previous", type=Path, help="Previous depreach ci or watch report directory")
    parser.add_argument("-o", "--output", required=True, type=Path, help="New report directory")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--source", choices=("vdb", "osv"), help="Advisory provider (default VDB)")
    source.add_argument("--advisories", type=Path, help="Local OSV JSON snapshot")
    source.add_argument("--purl-advisories", type=Path, action="append",
                        help="External exact advisory catalog for an approved package URL inventory")
    parser.add_argument("--previous-kev", type=Path, action="append",
                        help="Verify the saved KEV evidence against the original local catalog")
    parser.add_argument("--previous-epss", type=Path, action="append",
                        help="Verify the saved EPSS evidence against the original local CSV or CSV.gz")
    parser.add_argument("--previous-advisories", type=Path, action="append",
                        help="Replay the original OSV or local PURL snapshot before consulting the new source")
    pypi = parser.add_mutually_exclusive_group()
    pypi.add_argument("--releases", type=Path, help="Local PyPI version metadata")
    pypi.add_argument("--allow-pypi", action="store_true", help="Send candidate names and versions to PyPI")
    npm = parser.add_mutually_exclusive_group()
    npm.add_argument("--npm-releases", type=Path, help="Local npm version metadata")
    npm.add_argument("--allow-npm", action="store_true", help="Send candidate names and versions to npm")
    cargo = parser.add_mutually_exclusive_group()
    cargo.add_argument("--cargo-releases", type=Path, help="Local JSON array of crates.io sparse index records")
    cargo.add_argument("--allow-cargo", action="store_true", help="Send crate names to index.crates.io")
    parser.add_argument("--go-releases", type=Path, help="Local trusted go mod download -json capture")
    parser.add_argument("--mitigations", type=Path, help="Trusted mitigation policy, required on subsequent rechecks")
    parser.add_argument("--fail-on-event", action="append", default=[], choices=(*ci_html.WATCH_LABELS, "any"),
                        help="Exit 1 for matching changes in this recheck. Repeat to select more kinds.")
    parser.add_argument("--require-complete", action="store_true",
                        help="Exit 3 for stale inventory, gaps in coverage or unconfirmed findings")
    risk.add_arguments(parser, policy=False)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)
    args.source = args.source or "vdb"
    for key in ("previous_kev", "previous_epss"):
        if values := getattr(args, key):
            if len(values) != 1:
                parser.error("Supply --" + key.replace("_", "-") + " only once")
            setattr(args, key, values[0])
    if args.purl_advisories:
        if not args.offline or len(args.purl_advisories) != 1:
            parser.error("Use --purl-advisories once with --offline")
        args.purl_advisories = args.purl_advisories[0]
    if args.previous_advisories:
        if len(args.previous_advisories) != 1:
            parser.error("Supply --previous-advisories only once")
        args.previous_advisories = args.previous_advisories[0]
        if ".." in args.previous_advisories.parts or str(args.previous_advisories).startswith(("//", "\\\\")):
            parser.error("Supply a local previous advisory snapshot without parent traversal")
    risk.validate(parser, args)
    if args.offline and (args.source == "osv" or args.allow_pypi or args.allow_npm or args.allow_cargo):
        parser.error("--offline cannot contact OSV, PyPI, npm or crates.io")
    try:
        output = args.output.absolute()
        check_path(output, allow_missing=True)
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        return _run(args, output)
    except (ValueError, OSError):
        print("DepReach could not create the watch report", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
