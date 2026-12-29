"""Join first-party API call candidates to this scan's declared inventory.

The result is a triage hint. Neither a matching import nor a call to a
dependency's parent establishes a path to any specific advisory target.
"""
from bisect import bisect_left
from dataclasses import dataclass
import re
import sys

from packageurl import PackageURL

from scripts import dependency_explain, discovery, npm_inventory
from scripts.node_resolution import BUILTINS
from scripts.npm_explain_paths import _place


_PINS = re.compile(r"requirements(?:-.+)?\.txt")


@dataclass(frozen=True)
class _Index:
    manifest: str
    components: dict
    graph: object
    locations: set
    root_name: str | None
    pnpm_roots: dict | None = None


def prepare(bom, project):
    """Index one validated watch._load projection for all its findings."""
    manifest = project["manifest"]
    filename = manifest.rsplit("/", 1)[-1]
    npm = filename in discovery.NPM
    if not npm and not _PINS.fullmatch(filename):
        return "unsupported"
    if npm:
        if project["completeness"] != "complete" or project["inventory_reasons"]:
            return "unknown"
    elif (set(project["inventory_reasons"]) - {"transitive_closure_not_established"}
          or project.get("pin_graph", {}).get("status") == "incomplete"):
        return "unknown"
    try:
        graph = dependency_explain._graph(project, bom)
        components, locations, names = {}, set(), set()
        for component in bom["components"]:
            ref, name = component["bom-ref"], component["name"]
            if ref in components:
                return "unknown"
            components[ref] = component
            if npm:
                # This profile has a single application root. Workspace source
                # locations can resolve imports against a different tree.
                location = _place(ref)
                if (not location.startswith("node_modules/") or len(location) > 2048
                        or location.count("/") > 192):
                    return "unknown"
                locations.add(location)
            else:
                if (name in names or component["purl"] != PackageURL(
                        type="pypi", name=name, version=component["version"]).to_string()):
                    return "unknown"
                names.add(name)
        root_name = bom["metadata"]["component"]["name"] if npm else None
        return _Index(manifest, components, graph, locations, root_name)
    except (ValueError, KeyError, TypeError):
        return "unknown"


def prepare_pnpm(bom, project, *, package, lock, include_dev):
    """Join a single root importer to exact selected snapshot IDs, never npm filesystem paths."""
    from hashlib import sha256
    from scripts import npm_fix, pnpm_fix

    try:
        if (project["provider"] != "pnpm" or project["manifest"].split("/")[-1] != "pnpm-lock.yaml"
                or project["completeness"] != "complete" or project["inventory_reasons"]
                or "workspace_files" in project or type(include_dev) is not bool
                or sha256(package).hexdigest() != project["manifest_sha256"]
                or sha256(lock).hexdigest() != project["input_sha256"]):
            return "unknown"
        # This bounded v9 profile rejects aliases, peer variants, optional or
        # platform-dependent packages, workspaces and inconsistent declarations.
        root = pnpm_fix._manifest(package, None)
        if "engines" in root:
            return "unknown"
        data = pnpm_fix.Lock(lock).data
        incoming = pnpm_fix._graph(data, root)
        origins, children = {}, {}
        for key, sources in incoming.items():
            for source in sources:
                if source[0] == "importers":
                    if include_dev or source[2] == "dependencies":
                        origins[key] = source[3]
                else:
                    children.setdefault(source[1], set()).add(key)

        def ref(key):
            return "depreach:pnpm:" + sha256(key.encode()).hexdigest()

        edges = {"depreach:root": sorted(map(ref, origins))}
        expected, pending = {}, list(origins)
        while pending:
            key = pending.pop()
            identity = ref(key)
            if identity in expected:
                continue
            name, _, version = key.rpartition("@")
            namespace, _, short = name.rpartition("/")
            purl = PackageURL(type="npm", namespace=namespace or None, name=short, version=version).to_string()
            expected[identity] = (namespace, short, version, purl)
            if key in children:
                edges[identity] = sorted(map(ref, children[key]))
                pending.extend(children[key])
        components = {item["bom-ref"]: item for item in bom["components"]}
        graph = {edge["ref"]: sorted(edge["dependsOn"]) for edge in bom["dependencies"]}
        if (bom["metadata"]["component"]["bom-ref"] != "depreach:root"
                or len(components) != len(bom["components"]) or type(project["instances"]) is not int
                or len(components) != project["instances"] or project["packages"] != sorted(v[3] for v in expected.values())
                or len(graph) != len(bom["dependencies"]) or graph != edges
                or {r: (c.get("group", ""), c["name"], c["version"], c["purl"])
                    for r, c in components.items()} != expected):
            return "unknown"
        roots = {ref(key): name for key, name in origins.items()
                 if name != root.get("name") and name not in BUILTINS}
        return _Index(project["manifest"], components, dependency_explain._graph(project, bom),
                      set(), root.get("name"), roots)
    except (npm_fix._Blocked, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError):
        return "unknown"


def _pnpm_name(index, ref, path):
    from scripts.reach_explain import _same

    _same(path, index.graph.path(ref))
    if (index.pnpm_roots is None or path["status"] != "resolved" or not path["steps"]
            or any(step["alternate_parents"] or step["omitted_parent_count"] for step in path["steps"])):
        return None
    # Only the direct importer edge can supply a name, even for a nested finding.
    return index.pnpm_roots.get(path["steps"][0]["to"])


def _npm_name(index, row, ref, path):
    if path["status"] != "resolved" or path["truncated"] or path["reasons"]:
        return None
    # Replay the exact recorded route from the SBOM, including alternate
    # parents. Declaration aliases must also agree with ancestor lookup.
    index.graph.verified({"purl": row["purl"], "component_refs": [ref], "installation_paths": [path]})
    for step in path["steps"]:
        if npm_inventory._resolve(step["from"], step["declared_name"], index.locations) != step["to"]:
            return None
    name = path["steps"][0]["declared_name"]
    if name != index.root_name and name not in BUILTINS:
        return name
    return None


def _python_name(index, ref, path):
    if path != index.graph.path(ref):
        return None
    if index.graph.root is None:
        # A flat file records pins selected under the scan's markers. Match
        # only a same-spelling import candidate and never invent a root edge.
        name = index.components[ref]["name"]
    elif path["status"] == "resolved" and not any(s["omitted_parent_count"] for s in path["steps"]):
        name = index.components[path["steps"][0]["to"]]["name"]
    else:
        return None
    if name.isidentifier() and name not in sys.stdlib_module_names:
        return name
    return None


def link(row, ref, bom, calls):
    """Select up to five calls for this copy, preserving original coordinates."""
    try:
        manifest = row["manifest"]
        filename = manifest.rsplit("/", 1)[-1]
        npm = filename in discovery.NPM
        pnpm = filename == "pnpm-lock.yaml"
        if pnpm and not isinstance(bom, _Index):
            return "unknown", []
        if not npm and not pnpm and not _PINS.fullmatch(filename):
            return "unsupported", []
        index = bom
        if isinstance(bom, dict):
            # A single validated row can also be inspected without a prebuilt
            # index. Use prepare with the full project for multi-row scans.
            index = prepare(bom, {
                "manifest": manifest, "provider": "npm" if npm else "pinned_requirements",
                "packages": [c["purl"] for c in bom["components"]],
                "completeness": "complete" if npm else "partial", "inventory_reasons": [],
                "input_sha256": row["installation_paths"][0]["input_sha256"] if npm else None,
            })
        if not isinstance(index, _Index) or manifest != index.manifest or not calls:
            return "unknown", []
        component = index.components[ref]
        package = component["name"]
        if pnpm and component.get("group"):
            package = component["group"] + "/" + package
        if (row["purl"], row["package"], row["installed_version"]) != (
                component["purl"], package, component["version"]):
            return "unknown", []
        refs = row["component_refs"]
        i = bisect_left(refs, ref)
        if refs[i] != ref:
            return "unknown", []
        path = row["installation_paths" if npm else "dependency_paths"][i]
        if pnpm:
            name = _pnpm_name(index, ref, path)
        else:
            name = _npm_name(index, row, ref, path) if npm else _python_name(index, ref, path)
        if name:
            matches = [call for call in calls if call["package"] == name][:5]
            if matches:
                return ("parent_call" if len(path["steps"]) > 1 else "package_call"), matches
    except (IndexError, ValueError, KeyError, TypeError):
        pass
    return "unknown", []
