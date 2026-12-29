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


_PYTHON_LOCKS = frozenset({"uv.lock", "poetry.lock", "Pipfile.lock"})


@dataclass(frozen=True)
class _Index:
    manifest: str
    components: dict
    graph: object
    locations: set
    root_name: str | None
    importer_roots: dict | None = None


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


def _uv_roots(inventory, graph, config):
    from collections import Counter
    from scripts import python_locks

    components = inventory.components
    root = graph.rows[graph.root]
    declared = Counter()
    for raw in config["project"]["dependencies"]:
        req = python_locks.Requirement(raw)
        if inventory.active(str(req.marker) if req.marker else None):
            declared[python_locks._name(req.name)] += 1
    edges = Counter(python_locks._name(e["name"]) for e in root["dependencies"]
                    if inventory.active(e.get("marker")))
    roots = {}
    for ref in inventory.edges["python:root"]:
        component = components[ref]
        name = component["name"]
        if (declared[name] != 1 or edges[name] != 1 or len(graph.by_name[name]) != 1
                or not name.isidentifier() or name in sys.stdlib_module_names or name == inventory.root["name"]):
            continue
        row = graph.rows[graph.by_name[name][0]]
        if (row["name"] == name and row["version"] == component["version"]
                and row["source"]["registry"].rstrip("/") == "https://pypi.org/simple"):
            roots[ref] = name
    return roots


def _poetry_imports(inventory, data, config):
    dependencies = config["tool"]["poetry"]["dependencies"]
    roots = {}
    for ref in inventory.edges["python:root"]:
        component = inventory.components[ref]
        name = component["name"]
        row = data["package"][int(ref.rsplit("#", 1)[1])]
        if (name.isidentifier() and name not in sys.stdlib_module_names and name in dependencies
                and row["name"] == name and row["version"] == component["version"]):
            roots[ref] = name
    return roots


def prepare_python_lock(bom, project, *, lock, manifest, python, include_dev):
    """Join a verified active root requirement to an explicit same-spelling import only."""
    from hashlib import sha256
    import json
    from scripts import python_locks, python_pin_graph, watch
    from scripts.reach_explain import _same

    class Inventory(python_locks._Inventory):
        def active(self, marker, extra=""):
            if marker is None:
                return True
            # The summary pins Python, not the host's other PEP 508 marker values.
            parsed = python_locks.Marker(marker)
            python_pin_graph._marker_extras(parsed, self.environment, root=True)
            return python_pin_graph._active(parsed, self.environment)

    try:
        provider = project["provider"]
        if (provider not in _PYTHON_LOCKS or project["manifest"].rsplit("/", 1)[-1] != provider
                or type(include_dev) is not bool or not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", python)
                or sha256(lock).hexdigest() != project["input_sha256"]
                or sha256(manifest).hexdigest() != project["manifest_sha256"]):
            return "unknown"
        if provider == "Pipfile.lock":
            data = json.loads(python_locks._decode(lock), object_pairs_hook=python_locks._unique_object)
        else:
            data = python_locks.tomllib.loads(python_locks._decode(lock))
        config = python_locks.tomllib.loads(python_locks._decode(manifest))
        # A second resolver or override can change the selected release without changing the lock.
        if provider != "Pipfile.lock":
            tools = config.get("tool", {})
            if (tools.get("uv", {}) != {} or (provider == "uv.lock" and "poetry" in tools)
                    or "source" in tools.get("poetry", {})):
                return "unknown"
        if len(data["default" if provider == "Pipfile.lock" else "package"]) > 4096:
            return "unknown"
        environment = {"python_full_version": python, "python_version": ".".join(python.split(".")[:2])}
        inventory = Inventory(provider, environment, include_dev)
        if provider in ("poetry.lock", "Pipfile.lock"):
            expected = ("partial", ["transitive_closure_not_established"])
            reader = python_locks._pipfile if provider == "Pipfile.lock" else python_locks._poetry
            reader(inventory, data, manifest)
        else:
            expected = ("complete", [])
            if len(config["project"]["dependencies"]) > 512:
                return "unknown"
            graph = python_locks._UvGraph(inventory, data, config)
            graph.walk()
        selected = inventory.export()
        meta = selected.pop("depreach")
        if ((meta["completeness"], meta["reasons"]) != expected
                or (project["completeness"], project["inventory_reasons"]) != expected):
            return "unknown"
        # The brief receives watch's projection without source properties.
        # Bind the original scan_summary.write_json bytes before comparing that projection.
        raw = json.dumps(selected, indent=2, ensure_ascii=False).encode()
        if project["sbom_sha256"] not in (sha256(raw).hexdigest(), sha256(raw.replace(b"\n", b"\r\n")).hexdigest()):
            return "unknown"
        projected, _ = watch._project_bom(selected, project, include_dev=include_dev)
        _same(bom, projected)
        components = inventory.components
        if (type(project["instances"]) is not int or len(components) != project["instances"]
                or project["packages"] != sorted(c["purl"] for c in components.values())):
            return "unknown"
        if provider == "Pipfile.lock":
            roots = {ref: components[ref]["name"] for ref in inventory.edges["python:root"]
                     if components[ref]["name"].isidentifier() and components[ref]["name"] not in sys.stdlib_module_names}
        elif provider == "poetry.lock":
            roots = _poetry_imports(inventory, data, config)
        else:
            roots = _uv_roots(inventory, graph, config)
        return _Index(project["manifest"], components, dependency_explain._graph(project, selected),
                      set(), inventory.root["name"], roots)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError,
            python_locks.UndefinedComparison, python_locks.UndefinedEnvironmentName):
        return "unknown"


def prepare_yarn(bom, project, *, path, package, lock, include_dev):
    """Replay the bounded Classic inventory. A lock resolution is not an installed copy."""
    from hashlib import sha256
    import json
    from scripts import yarn_lock
    from scripts.ci_data import _unique
    from scripts.reach_explain import _same

    try:
        if (project["manifest"] != "yarn.lock" or project["provider"] != "yarn"
                or type(include_dev) is not bool or "workspace_files" in project):
            return "unknown"
        selected = yarn_lock.read_yarn_lock(path, include_dev=include_dev)
        meta = selected.pop("depreach")
        if meta["lockfile_version"] != "1":
            return "unsupported"
        if (meta["completeness"] != "complete" or project["completeness"] != "complete"
                or project["inventory_reasons"] or meta["lockfile_sha256"] != sha256(lock).hexdigest()
                or meta["manifest_sha256"] != sha256(package).hexdigest()
                or meta["manifest_sha256"] != project["manifest_sha256"]
                or meta["input_sha256"] != project["input_sha256"]):
            return "unknown"
        _same(bom, selected)
        components = {item["bom-ref"]: item for item in selected["components"]}
        # Each descriptor group keeps its own ref. The summary lists unique PURLs.
        if (len(components) != len(selected["components"])
                or type(project["instances"]) is not int or len(components) != project["instances"]
                or project["packages"] != sorted({c["purl"] for c in components.values()})):
            return "unknown"
        manifest = json.loads(package.decode("utf-8-sig"), object_pairs_hook=_unique)
        if ("workspaces" in manifest or "resolutions" in manifest or "peerDependencies" in manifest
                or ("packageManager" in manifest and not manifest["packageManager"].startswith("yarn@1."))):
            return "unknown"
        # Classic registry aliases can resolve to the right PURL under a different import name.
        _, entries = yarn_lock._parse(lock)
        for group, row in entries.items():
            if "peerDependencies" in row or any("@npm:" in descriptor for descriptor in group):
                return "unknown"
        importer, = meta["importers"]
        if importer["path"] != ".":
            return "unknown"
        roots = {}
        for edge in importer["dependencies"]:
            ref, name = edge["ref"], edge["name"]
            if ref in roots or name != _package_name(components[ref]):
                return "unknown"
            if name != manifest.get("name") and name not in BUILTINS:
                roots[ref] = name
        return _Index(project["manifest"], components, dependency_explain._graph(project, selected),
                      set(), manifest.get("name"), roots)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OSError):
        return "unknown"


def _package_name(component):
    if component.get("group"):
        return component["group"] + "/" + component["name"]
    return component["name"]


def _importer_name(index, ref, path):
    from scripts.reach_explain import _same

    _same(path, index.graph.path(ref))
    if (index.importer_roots is None or path["status"] != "resolved" or not path["steps"]
            or any(step["alternate_parents"] or step["omitted_parent_count"] for step in path["steps"])):
        return None
    # Only the direct importer edge can supply a name, even for a nested finding.
    return index.importer_roots.get(path["steps"][0]["to"])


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
        importer = filename in _PYTHON_LOCKS or filename in ("pnpm-lock.yaml", "yarn.lock")
        if importer and not isinstance(bom, _Index):
            return "unknown", []
        if not npm and not importer and not _PINS.fullmatch(filename):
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
        package = _package_name(component) if importer else component["name"]
        if (row["purl"], row["package"], row["installed_version"]) != (
                component["purl"], package, component["version"]):
            return "unknown", []
        refs = row["component_refs"]
        i = bisect_left(refs, ref)
        if refs[i] != ref:
            return "unknown", []
        path = row["installation_paths" if npm else "dependency_paths"][i]
        if importer:
            if filename in _PYTHON_LOCKS and len(path["steps"]) != 1:
                return "unknown", []
            name = _importer_name(index, ref, path)
        else:
            name = _npm_name(index, row, ref, path) if npm else _python_name(index, ref, path)
        if name:
            matches = [call for call in calls if call["package"] == name][:5]
            if matches:
                return ("parent_call" if len(path["steps"]) > 1 else "package_call"), matches
    except (IndexError, ValueError, KeyError, TypeError):
        pass
    return "unknown", []
