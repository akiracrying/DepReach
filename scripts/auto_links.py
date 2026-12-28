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
        if not npm and not _PINS.fullmatch(filename):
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
        if (row["purl"], row["package"], row["installed_version"]) != (
                component["purl"], component["name"], component["version"]):
            return "unknown", []
        refs = row["component_refs"]
        i = bisect_left(refs, ref)
        if refs[i] != ref:
            return "unknown", []
        path = row["installation_paths" if npm else "dependency_paths"][i]
        name = _npm_name(index, row, ref, path) if npm else _python_name(index, ref, path)
        if name:
            matches = [call for call in calls if call["package"] == name][:5]
            if matches:
                return ("parent_call" if len(path["steps"]) > 1 else "package_call"), matches
    except (IndexError, ValueError, KeyError, TypeError):
        pass
    return "unknown", []
