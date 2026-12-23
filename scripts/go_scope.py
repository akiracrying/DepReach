"""Relate version-specific OSV package declarations to one exported Go build.

Only import paths are compared. No symbol, platform or runtime assessment
is implied, and module-level findings remain open independently of this data.
"""
import json

from packageurl import PackageURL

from scripts.go_osv import REASONS, _MAX_BYTES, _MAX_ITEMS, valid_import


def _scope(scope, owner):
    if (type(scope) is not dict or type(scope.get("paths")) is not list
            or len(scope["paths"]) > _MAX_ITEMS
            or any(not valid_import(path, owner) for path in scope["paths"])
            or sum(map(len, scope["paths"])) > _MAX_BYTES
            or scope["paths"] != sorted(set(scope["paths"]))
            or type(scope.get("reasons")) is not list
            or not all(type(reason) is str and reason in REASONS for reason in scope["reasons"])
            or any(type(scope.get(k)) is not bool for k in ("complete", "platform_restricted", "symbols_declared"))):
        return {"paths": [], "complete": False, "reasons": ["go_osv_imports_invalid"],
                "platform_restricted": False, "symbols_declared": False}
    return scope


def compare(row, scope, *, inventory_complete):
    """Match exact, reachable import nodes. Keep unconnected package entries inconclusive."""
    package = PackageURL.from_string(row["purl"])
    owner = f"{package.namespace}/{package.name}"
    scope = _scope(scope, owner)
    affected = {"go-import:" + path for path in scope["paths"]}
    reasons = set(scope["reasons"])
    if not affected or not scope["complete"]:
        reasons.add("go_advisory_scope_incomplete")
    if not inventory_complete:
        reasons.add("go_build_export_incomplete")
    refs = set(row["component_refs"])
    connected = set()
    for path in row.get("dependency_paths", ()):
        ref = path["component_ref"]
        steps = path["steps"]
        if (ref in refs and path["status"] == "resolved" and steps and not path.get("truncated")
                and steps[-1]["to"] == ref and steps[-1]["purl"] == row["purl"]):
            connected.add(ref)
    if not refs or connected != refs:
        reasons.add("go_unresolved_import_path")
    imported = sorted(affected & connected)
    status = "imported" if imported else "unknown" if reasons else "not_in_export"
    return {"status": status, "complete": not reasons, "reasons": sorted(reasons),
            "affected_packages": scope["paths"], "imported_refs": imported,
            "platform_restricted": scope["platform_restricted"], "symbols_declared": scope["symbols_declared"],
            "calls_evaluated": False, "platform_evaluated": False, "runtime_proven": False, "is_reachable": None}


def previous_count(row, paths, *, inventory_complete):
    """Rebuild the previous intersection from trusted scope and checked SBOM edges."""
    data = row["go_package_evidence"]
    if (row.get("source") != "osv" or not row["purl"].startswith("pkg:golang/")
            or type(data) is not dict or type(data.get("reasons")) is not list
            or not all(type(reason) is str for reason in data["reasons"])):
        raise ValueError("Invalid Go package evidence")
    issues = [reason for reason in data["reasons"] if reason in REASONS]
    scope = {"paths": data["affected_packages"], "complete": bool(data["affected_packages"]) and not issues,
             "platform_restricted": data["platform_restricted"], "symbols_declared": data["symbols_declared"],
             "reasons": issues}
    package = PackageURL.from_string(row["purl"])
    if _scope(scope, f"{package.namespace}/{package.name}") != scope:
        raise ValueError("Invalid saved Go advisory scope")
    expected = compare({**row, "dependency_paths": paths.for_finding(row)}, scope,
                       inventory_complete=inventory_complete)
    if json.dumps(data, sort_keys=True, allow_nan=False) != json.dumps(expected, sort_keys=True):
        raise ValueError("Inconsistent Go package evidence")
    return len(expected["imported_refs"]) if expected["complete"] else None
