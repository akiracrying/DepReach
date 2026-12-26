"""Bind a Composer dependency path to two declarations and the selected lock scope."""
import hashlib
import json
from collections import deque


def attach(inventory, lock, manifest, root):
    """Use only the parsed lock that supplied the component references."""
    from scripts.composer_graph import REASONS, roots

    if "content-hash" not in lock:
        inventory.reasons.add("composer_content_hash_missing")
        return
    if inventory.reasons - {"version_ranges_not_validated", "composer_root_requirements_unknown",
                            "composer_platform_requirement_unmodeled"}:
        return
    try:
        direct = roots(manifest, lock, include_dev=inventory.include_dev)
    except ValueError as exc:
        reason = str(exc)
        inventory.reasons.add(reason if reason in REASONS else "composer_manifest_invalid")
        return
    refs = {row["group"] + "/" + row["name"]: row["bom-ref"] for row in inventory.components}
    if not direct or not refs.keys() >= set(direct):
        return
    inventory.edges[root] = {refs[name] for name in direct}
    inventory.reasons.difference_update({"version_ranges_not_validated", "composer_root_requirements_unknown"})
    inventory.reasons.add("composer_platform_not_verified")
    if lock.get("platform") or inventory.include_dev and lock.get("platform-dev"):
        inventory.reasons.add("composer_platform_requirement_unmodeled")


def _check(condition):
    if not condition:
        raise ValueError("Invalid Composer graph")


def describe(bom, metadata, *, include_dev):
    """Summarize only connected package graphs and bind the scope to the stored SBOM."""
    root = bom["metadata"]["component"]["bom-ref"]
    _check(root == "depreach:root" and type(include_dev) is bool)
    packages = {}
    scopes = {}
    for number, row in enumerate(bom["components"], 1):
        ref = row["bom-ref"]
        prop, = row["properties"]
        scope = prop["value"]
        _check(ref == f"depreach:composer:{number}" and prop["name"] == "depreach:scope"
               and (scope == "runtime" or include_dev and scope == "dev") and number <= 4096)
        packages[ref] = row["purl"]
        scopes[ref] = scope
    _check(packages and len(set(packages.values())) == len(packages))
    edges, incoming, production = {}, {ref: 0 for ref in packages}, set()
    for entry in bom["dependencies"]:
        parent, children = entry["ref"], entry["dependsOn"]
        _check((parent == root or parent in packages) and parent not in edges
               and children and children == sorted(set(children)))
        for child in children:
            _check(child in packages and child != parent and (
                parent == root or scopes[parent] == "dev" or scopes[child] == "runtime"))
            incoming[child] += 1
            if scopes[child] == "runtime" and (parent == root or scopes[parent] == "runtime"):
                production.add(child)
        edges[parent] = children
    _check(root in edges and sum(incoming.values()) <= 32768 and all(incoming.values()))
    # Only the root can start the topological traversal. Orphans and cycles
    # either leave an entry without a parent or prevent the walk finishing.
    queue, seen = deque([root]), 0
    while queue:
        for child in edges.get(queue.popleft(), ()):
            incoming[child] -= 1
            if not incoming[child]:
                seen += 1
                queue.append(child)
    _check(seen == len(packages))
    # In a DAG every runtime package must have a runtime parent or be a
    # production root. A path through require-dev alone cannot establish one.
    _check(production == {ref for ref, scope in scopes.items() if scope == "runtime"})
    data = [metadata["input_sha256"], metadata["manifest_sha256"], include_dev, packages, scopes, edges]
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return {"direct": len(edges[root]), "transitive": seen - len(edges[root]),
            "development": sum(s == "dev" for s in scopes.values()),
            "sha256": hashlib.sha256(raw).hexdigest()}


def validate_saved(bom, project, *, include_dev):
    """A plain lockfile report cannot acquire a root when rechecked."""
    reasons = set(project["inventory_reasons"])
    if "composer_graph" not in project:
        _check("composer_root_requirements_unknown" in reasons
               and "composer_platform_not_verified" not in reasons
               and all(row["ref"] != "depreach:root" for row in bom["dependencies"]))
        return
    graph = project["composer_graph"]
    _check(isinstance(graph, dict) and project.get("manifest_sha256") and project["completeness"] == "partial"
           and reasons - {"composer_platform_requirement_unmodeled"} == {"composer_platform_not_verified"}
           and all(type(graph[key]) is int for key in ("direct", "transitive", "development"))
           and describe(bom, project, include_dev=include_dev) == graph)
