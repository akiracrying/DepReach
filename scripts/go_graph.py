"""Build a package import graph while matching advisories by Go module version."""
from collections import Counter, deque

from packageurl import PackageURL


def _cyclic(edges):
    """Topological elimination keeps cycle checks linear and avoids recursion."""
    incoming = Counter(child for names in edges.values() for child in names)
    pending = deque(name for name in edges if not incoming[name])
    while pending:
        for target in edges[pending.popleft()]:
            incoming[target] -= 1
            if not incoming[target]:
                pending.append(target)
    return any(incoming.values())


def project(inventory, parsed, root):
    packages, local, std = parsed["packages"], parsed["local"], parsed["standard"]
    reasons = inventory.reasons
    reasons.update(parsed["reasons"])
    roots = parsed["roots"]
    if not roots:
        reasons.add("go_list_no_root")
    # Keep one node for each imported package. Collapsing packages to a module
    # here could combine unrelated imports into a path that does not exist.
    refs = {path: inventory.add(PackageURL.from_string(purl), ref="go-import:" + path)
            for path, purl in sorted(packages.items())}
    edges = {name: set() for name in local | packages.keys()}
    missing = 0
    for name in edges:
        for other in parsed["imports"].get(name, ()):
            if other in std:
                continue
            if other not in edges:
                missing += 1
                reasons.add("go_list_import_missing")
            elif other in local and name in packages:
                # A dependency importing the application requires keeping
                # application nodes, which this projection omits.
                reasons.add("go_list_back_import")
            else:
                edges[name].add(other)
    if _cyclic(edges):
        reasons.add("go_list_import_cycle")
        edges = {name: set() for name in edges}

    # Collapse only local packages actually imported by the requested roots.
    pending = deque(roots)
    seen = set(roots)
    direct = set()
    while pending:
        for other in edges[pending.popleft()]:
            if other in refs:
                direct.add(other)
            elif other not in seen:
                seen.add(other)
                pending.append(other)
    if local - seen:
        reasons.add("go_list_local_unconnected")
    for child in direct:
        inventory.edges[root].add(refs[child])
    for name, ref in refs.items():
        for other in edges[name]:
            inventory.edges[ref].add(refs[other])
    distance = {name: 1 for name in direct}
    pending = deque(direct)
    while pending:
        name = pending.popleft()
        for other in edges[name]:
            if other not in distance:
                distance[other] = distance[name] + 1
                pending.append(other)
    if len(distance) != len(packages):
        reasons.add("go_list_unconnected_package")
    if any(n > 64 for n in distance.values()):
        reasons.add("go_list_path_limit")
    return {"roots": len(roots), "local_packages": len(local), "standard_packages": len(std),
            "external_packages": len(packages), "modules": len(set(packages.values())),
            "connected_packages": len(distance), "missing_imports": missing,
            "edges": sum(map(len, inventory.edges.values()))}
