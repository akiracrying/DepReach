"""Reconstruct npm installation paths for the anonymous dependency review."""
from pathlib import PurePosixPath
from urllib.parse import unquote

from packageurl import PackageURL

from scripts.npm_inventory import DEPENDENCY_FIELDS, NAME, VERSION, _location
from scripts.npm_paths import InstallationPaths, instance_ref


def _check(condition):
    if not condition:
        raise ValueError("Invalid npm path evidence")


def _place(ref):
    path = unquote(ref.removeprefix("npm-instance:"), errors="strict")
    _check(instance_ref(path) == ref and path.isprintable())
    return _location(path)


class InstallationEvidence:
    """Rebuild the location-ordered BFS once, using only the captured CycloneDX edges."""

    def __init__(self, bom, project):
        root = instance_ref("")
        filename = PurePosixPath(project["manifest"]).name
        _check(project["provider"] == "npm" and filename in ("package-lock.json", "npm-shrinkwrap.json")
               and bom["metadata"]["component"]["bom-ref"] == root
               and (project["completeness"] == "complete") == (not project["inventory_reasons"]))
        locations, instances = {root: ""}, []
        for component in bom["components"]:
            ref = component["bom-ref"]
            _check(ref not in locations)
            location = locations[ref] = _place(ref)
            purl = component.get("purl")
            if purl is None:
                # A path through an unidentified installation stays unknown.
                name, version = "", None
            else:
                package = PackageURL.from_string(purl)
                name = (package.namespace + "/" if package.namespace else "") + package.name
                version = package.version
                _check(package.type == "npm" and not package.qualifiers and not package.subpath
                       and NAME.fullmatch(name) and VERSION.fullmatch(version)
                       and name == component["name"] and version == component["version"])
            instances.append({"location": location, "purl": purl, "name": name, "version": version})

        edges, seen = [], set()
        for row in bom["dependencies"]:
            parent = row["ref"]
            _check(parent in locations and parent not in seen and row["dependsOn"] == sorted(set(row["dependsOn"])))
            seen.add(parent)
            for child in row["dependsOn"]:
                _check(child != root and child in locations)
                # The SBOM elides declaration details. They cannot change the
                # chosen parent or instance, and are never evidence for a model.
                edges.append({"from": locations[parent], "to": locations[child], "status": "resolved",
                              "kind": "", "optional": False, "name": ""})
        _check(seen == locations.keys())
        self._paths = InstallationPaths({
            "instances": instances, "edges": edges, "lockfile": filename,
            "input_sha256": project["input_sha256"], "tree_complete": project["completeness"] == "complete",
        })

    def verified(self, row):
        paths = self._paths.for_finding(row)
        actual = row["installation_paths"]
        _check("dependency_paths" not in row and type(actual) is list and len(actual) == len(paths))
        for expected, saved in zip(paths, actual):
            _check(type(saved["tree_complete"]) is bool and type(saved["truncated"]) is bool
                   and type(saved["steps"]) is list and len(saved["steps"]) == len(expected["steps"]))
            for canonical, step in zip(expected["steps"], saved["steps"]):
                # Declared aliases can differ from canonical names. Check the
                # local field shape, then discard it from the comparison.
                kind = step["kind"]
                _check(kind in DEPENDENCY_FIELDS and type(step["optional"]) is bool
                       and (kind == "peerDependencies" or step["optional"] == (kind == "optionalDependencies"))
                       and type(step["omitted_parent_count"]) is int and NAME.fullmatch(step["declared_name"])
                       and step == {**canonical, "kind": kind, "optional": step["optional"],
                                    "declared_name": step["declared_name"]})
            _check(saved == {**expected, "steps": saved["steps"]})
        return paths
