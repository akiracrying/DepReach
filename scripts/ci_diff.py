"""Compare report identities within the declared CI scan scope."""
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from itertools import chain, count
from pathlib import PurePosixPath, PureWindowsPath

from packageurl import PackageURL
from packaging.utils import canonicalize_name


_CONTEXT = ("scope", "include_dev", "python_version", "target_os", "target_cpu", "node_version", "libc")
_CATEGORIES = ("new", "resolved", "unchanged", "new_advisories", "uncertain",
               "added_instances", "removed_instances")


def _relative(value):
    if not isinstance(value, str) or not value.isprintable():
        raise ValueError("Invalid CI manifest path")
    path = PurePosixPath(value.replace("\\", "/"))
    if not path.parts or path.is_absolute() or PureWindowsPath(value).drive or ".." in path.parts:
        raise ValueError("CI manifests must be repository-relative")
    return path.as_posix()


def _package(purl):
    if not isinstance(purl, str):
        raise ValueError("Expected an installed PURL")
    package = PackageURL.from_string(purl)
    if not package.version:
        raise ValueError("Expected a versioned PURL")
    if package.type == "pypi":
        package = package._replace(name=canonicalize_name(package.name))
    return package


def _ids(row):
    aliases = row.get("aliases", [])
    if not isinstance(aliases, list):
        raise ValueError("Invalid advisory aliases")
    values = [row.get("cve"), *aliases]
    return {value.upper() if value.upper().startswith(("CVE-", "GHSA-")) else value
            for value in values if isinstance(value, str) and value and value.isprintable()}


def _digest(manifest, purl, ids):
    primary = min(ids, key=lambda key: (not key.startswith("CVE-"), key), default=None)
    data = json.dumps(["depreach.ci.v1", manifest, purl, primary], separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def fingerprint(finding: dict) -> str:
    """Stable across checkout locations, instance order and mutable advisory text."""
    return _digest(_relative(finding["manifest"]), _package(finding["purl"]).to_string(), _ids(finding))


def _snapshot(info):
    digest = info.get("sha256")
    if isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        return "sha256", digest.lower()
    value = info.get("snapshot_time")
    if info.get("source") == "vdb" and isinstance(value, str) and "T" in value:
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is not None:
                return "snapshot_time", stamp
        except ValueError:
            pass
    return None


def _same_source(base, head, same_run):
    left, right = (side.get("advisories", {}) for side in (base, head))
    if left.get("source") not in ("vdb", "osv", "purl") or left.get("source") != right.get("source"):
        return False
    a, b = _snapshot(left), _snapshot(right)
    if a or b:
        return a == b
    return same_run is True and left.get("mode") == right.get("mode")


_MAX_NPM_GAPS = 2048


def npm_gap_ids(issues):
    """Keep distinct missing edges even when their human-readable reason is identical."""
    ids = set()
    for issue in issues:
        # An issue can contain a locator or version expression. Do not copy raw values into reports.
        encoded = json.dumps(["depreach.npm.gap.v1", issue], sort_keys=True, separators=(",", ":"))
        ids.add(hashlib.sha256(encoded.encode()).hexdigest())
        if len(ids) > _MAX_NPM_GAPS:
            return None
    return sorted(ids)


def _new_npm_gaps(base, head):
    if head.get("provider") != "npm" or not head.get("inventory_reasons"):
        return False
    before, after = (project.get("npm_gap_ids") for project in (base, head))
    for ids in (before, after):
        if (not isinstance(ids, list) or not 1 <= len(ids) <= _MAX_NPM_GAPS
                or not all(isinstance(item, str) and re.fullmatch("[a-f0-9]{64}", item) for item in ids)):
            # Old or truncated summaries cannot establish continuity across changed inputs.
            digest = head.get("input_sha256")
            return not (isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
                        and digest == base.get("input_sha256"))
    return not set(after).issubset(before)


def _inventory(summary, rows, side, gaps):
    projects, packages = {}, {}
    counts = Counter(row["manifest"] for row in rows)
    if summary.get("errors") or summary.get("status") == "error":
        gaps.add((None, f"{side}_scan_error"))
    if summary.get("advisories", {}).get("update") == "failed":
        gaps.add((None, f"{side}_refresh_failed"))
    if summary.get("findings", len(rows)) != len(rows):
        gaps.add((None, f"{side}_finding_count_mismatch"))
    for project in summary["projects"]:
        path = _relative(project["manifest"])
        if path in projects:
            raise ValueError("Duplicate CI manifest")
        projects[path] = project
        if project.get("status") != "scanned":
            gaps.add((path, f"{side}_project_not_scanned"))
            continue
        if project.get("completeness") not in ("complete", "partial"):
            gaps.add((path, f"{side}_unknown_coverage"))
        if project.get("lookup_issues"):
            gaps.add((path, f"{side}_lookup_incomplete"))
        if project.get("findings", counts[path]) != counts[path]:
            gaps.add((path, f"{side}_finding_count_mismatch"))
        values = project.get("packages")
        if not isinstance(values, list) or not values:
            gaps.add((path, f"{side}_package_inventory_missing"))
            continue
        if project.get("versions_checked") != len(values) or len(values) != len(set(values)):
            gaps.add((path, f"{side}_package_count_mismatch"))
        packages[path] = {_package(value).to_string() for value in values}
    for row in rows:
        path = row["manifest"]
        if _package(row["purl"]).to_string() not in packages.get(path, set()):
            gaps.add((path, f"{side}_finding_outside_inventory"))
    return projects, packages


def _coverage(base, head, old_projects, projects, gaps):
    if not old_projects or not projects:
        gaps.add((None, "empty_project_inventory"))
    if any(base.get(key) != head.get(key) for key in _CONTEXT):
        gaps.add((None, "scan_scope_changed"))
    if set(base.get("excluded_directories", [])) != set(head.get("excluded_directories", [])):
        gaps.add((None, "directory_scope_changed"))
    if (head.get("coverage") == "unknown"
            or base.get("coverage") == "complete_for_inputs" and head.get("coverage") == "partial"):
        gaps.add((None, "reduced_coverage"))
    old_skips = {(s["path"], s["reason"]) for s in base.get("skipped", [])}
    for skipped, _ in old_skips:
        previous = _relative(skipped)
        for path in projects.keys() - old_projects.keys():
            if path == previous or path.startswith(previous + "/"):
                gaps.add((path, "base_input_previously_skipped"))
    for skip in head.get("skipped", []):
        if (skip["path"], skip["reason"]) not in old_skips:
            gaps.add((_relative(skip["path"]), "new_skipped_input"))
    for path, old in old_projects.items():
        if path not in projects:
            gaps.add((path, "project_missing"))
            continue
        current = projects[path]
        if old.get("provider") != current.get("provider"):
            gaps.add((path, "inventory_provider_changed"))
        if old.get("completeness") == "complete" and current.get("completeness") != "complete":
            gaps.add((path, "reduced_inventory_coverage"))
        if (set(current.get("inventory_reasons", [])) - set(old.get("inventory_reasons", []))
                or _new_npm_gaps(old, current)):
            gaps.add((path, "additional_inventory_gaps"))


def _groups(old_rows, rows):
    """Join aliases across both snapshots within each manifest and package."""
    by_id, groups, sequence = {}, {}, count()
    for side, findings in (("base", old_rows), ("head", rows)):
        for row in findings:
            package = _package(row["purl"])
            scope = (row["manifest"], package._replace(version=None).to_string())
            ids = _ids(row)
            matches = {by_id[scope, key] for key in ids if (scope, key) in by_id}
            first = min(matches) if matches else next(sequence)
            if not matches:
                # Missing advisory IDs have no safe match, even on the same PURL.
                groups[first] = {"ids": set(), "base": defaultdict(list), "head": defaultdict(list)}
            group = groups[first]
            for other in matches - {first}:
                merged = groups.pop(other)
                ids.update(merged["ids"])
                for source in ("base", "head"):
                    for purl, items in merged[source].items():
                        group[source][purl].extend(items)
            group["ids"].update(ids)
            group[side][package.to_string()].append(row)
            for key in ids:
                by_id[scope, key] = first
    return groups.values()


def _baseline_unknown(path, gaps, existing_project):
    """Unrelated losses in head do not erase evidence of a newly added pin."""
    for gap in gaps:
        reason = gap["reason"]
        if reason == "project_missing" and not existing_project:
            return True
        if gap["manifest"] not in (path, None):
            continue
        if reason.startswith("base_") or reason in {
            "scan_scope_changed", "directory_scope_changed", "empty_project_inventory",
            "inventory_provider_changed",
        }:
            return True
    return False


def _instances(rows):
    """Only native npm lock locations are stable across these two inventories."""
    indexed = {}
    for row in rows:
        refs = row.get("component_refs")
        if not isinstance(refs, list) or not refs:
            return None
        paths = {path["component_ref"]: path for path in row.get("installation_paths", [])}
        for ref in refs:
            if not isinstance(ref, str) or not ref.startswith("npm-instance:"):
                return None
            indexed.setdefault(ref, (row, paths.get(ref)))
    return indexed


def _build_contexts(groups, old_projects, projects, gaps):
    """Collect gaps before classifying any removals, regardless of report order."""
    from scripts.build_diff import instances

    exports = {"maven-deps.json": ("pkg:maven/", "maven-tree"),
               "project.assets.json": ("pkg:nuget/", "nuget-assets")}
    for group in groups:
        old, current = group["base"], group["head"]
        for purl in old.keys() & current.keys():
            path = current[purl][0]["manifest"]
            rule = exports.get(PurePosixPath(path).name)
            if not rule or not purl.startswith(rule[0]):
                continue
            contexts = []
            for side, records, inventory in (("base", old, old_projects), ("head", current, projects)):
                index = None
                if inventory.get(path, {}).get("provider") == rule[1]:
                    index = instances(records[purl], purl)
                if not index:
                    gaps.add((path, side + "_build_context_unverified"))
                contexts.append(index)
            if all(contexts):
                group.setdefault("contexts", {})[purl] = contexts


def _instance_delta(result, old, current, purl, ids, contexts):
    path = current[0]["manifest"]
    if not ids:
        return
    if contexts:
        if not result["same_source"]:
            return
        before, after = contexts
        evidence_name = "dependency_path"
    elif (purl.startswith("pkg:npm/")
          and PurePosixPath(path).name in ("package-lock.json", "npm-shrinkwrap.json")):
        before, after = _instances(old), _instances(current)
        evidence_name = "installation_path"
    else:
        return
    if not before or not after:
        return
    digest = _digest(path, purl, ids)
    for category, source, other in (("added_instances", after, before), ("removed_instances", before, after)):
        if category == "removed_instances" and not result["comparable"]:
            continue
        if category == "added_instances" and _baseline_unknown(path, result["coverage_regressions"], True):
            continue
        for key in sorted(source.keys() - other.keys()):
            row, evidence = source[key]
            ref = evidence["component_ref"] if contexts else key
            result[category].append({
                "manifest": path, "purl": row["purl"], "cve": row.get("cve"),
                "aliases": row.get("aliases", []), "severity": row.get("severity"),
                "fingerprint": digest, "component_ref": ref, evidence_name: evidence,
                **({"risk": row["risk"]} if "risk" in row else {}),
                "instance_fingerprint": hashlib.sha256((digest + "\0" + key).encode()).hexdigest(),
            })


def _partition(group, result, old_packages, packages):
    old, current, ids = group["base"], group["head"], group["ids"]
    for purl in old.keys() & current.keys():
        _instance_delta(result, old[purl], current[purl], purl, ids, group.get("contexts", {}).get(purl))
    removed, added = old.keys() - current.keys(), current.keys() - old.keys()
    # A lexical pairing of simultaneous version changes would invent history.
    # Even a 1:1 change requires addition and removal in the package inventories.
    previous = replacement = None
    if len(removed) == len(added) == 1:
        before, after = next(iter(removed)), next(iter(added))
        path = old[before][0]["manifest"]
        if (path in packages and path in old_packages
                and before not in packages[path] and after not in old_packages[path]):
            previous, replacement = before, after
    ambiguous = bool(removed and added and replacement is None)
    for side, source in (("base", old), ("head", current)):
        for purl, rows in source.items():
            if side == "base" and (purl in current or purl == previous):
                continue
            for row in rows:
                path = row["manifest"]
                item = {**row, "fingerprint": _digest(path, purl, ids)}
                reason, category = None, "uncertain"
                if not ids:
                    reason = "advisory_identity_missing"
                elif ambiguous and (purl in removed or purl in added):
                    reason = "ambiguous_version_transition"
                elif side == "base":
                    if current:
                        reason = "advisory_still_present"
                    elif result["coverage_regressions"]:
                        reason = "coverage_incomplete"
                    elif not result["same_source"]:
                        reason = "advisory_snapshot_changed_or_unknown"
                    elif purl in packages.get(path, set()):
                        reason = "same_input_lookup_disagrees"
                    else:
                        category = "resolved"
                elif purl in old:
                    category = "unchanged"
                elif purl == replacement:
                    category, reason = "unchanged", "advisory_persists_after_version_change"
                    item["previous_purls"] = [previous]
                elif _baseline_unknown(path, result["coverage_regressions"], path in old_packages):
                    reason = "coverage_incomplete"
                elif purl in old_packages.get(path, set()):
                    if result["same_source"]:
                        reason = "same_input_lookup_disagrees"
                    else:
                        category, reason = "new_advisories", "new_advisory_for_existing_package"
                else:
                    category = "new"
                if reason:
                    item["diff_reason"] = reason
                if category == "uncertain":
                    item["diff_side"] = side
                result[category].append(item)


def compare_runs(base: dict, head: dict, *, same_run=False) -> dict:
    """Compare two {summary, findings} objects. same_run requires one shared provider."""
    gaps = set()
    old_rows, rows = ([{**row, "manifest": _relative(row["manifest"])} for row in run["findings"]]
                      for run in (base, head))
    before, after = base["summary"], head["summary"]
    old_projects, old_packages = _inventory(before, old_rows, "base", gaps)
    projects, packages = _inventory(after, rows, "head", gaps)
    if before.get("project_directory") != after.get("project_directory"):
        # Service-local manifests and installation refs cannot identify the
        # same dependency across different services or a whole-repo scan.
        gaps.add((None, "directory_scope_changed"))
        groups = chain(_groups(old_rows, []), _groups([], rows))
    else:
        _coverage(before, after, old_projects, projects, gaps)
        groups = _groups(old_rows, rows)
        _build_contexts(groups, old_projects, projects, gaps)
    same = _same_source(before, after, same_run)
    result = {"schema_version": 1, "same_source": same, "comparable": same and not gaps,
              "coverage_regressions": [{"manifest": path, "reason": reason}
                                       for path, reason in sorted(gaps, key=lambda x: (x[0] or "", x[1]))],
              **{name: [] for name in _CATEGORIES}}
    for group in groups:
        _partition(group, result, old_packages, packages)
    for key in _CATEGORIES:
        result[key].sort(key=lambda row: (row["manifest"], row["purl"], row["fingerprint"],
                                          row.get("component_ref", "")))
    return result
