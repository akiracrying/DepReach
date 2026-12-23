"""Relate version-specific OSV package declarations to one exported Go build.

Only import paths are compared. No symbol, platform or runtime assessment
is implied, and module-level findings remain open independently of this data.
"""
from packageurl import PackageURL

from scripts import go_list
from scripts.go_osv import REASONS


def _scope(scope, owner):
    if (type(scope) is not dict or type(scope.get("paths")) is not list
            or len(scope["paths"]) > 128
            or any(not go_list._path(path) or not (path == owner or path.startswith(owner + "/"))
                   for path in scope["paths"])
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
