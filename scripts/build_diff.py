"""Compare verified build contexts across two exports without reusing their local references."""
from hashlib import sha256
import json

from packageurl import PackageURL


def _ordered(path):
    """Canonicalize just the order of the bounded NuGet alternatives before validation."""
    steps = path["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= 64:
        raise ValueError
    result = []
    for step in steps:
        parents = step["alternate_parents"]
        if (not isinstance(parents, list) or len(parents) > 16
                or not all(isinstance(item, str) and len(item) <= 128 for item in parents)):
            raise ValueError
        result.append(dict(step, alternate_parents=sorted(parents)) if parents else step)
    return dict(path, steps=result)


def _key(path):
    if "target" in path:
        # A restore has one instance of a package per framework/RID. A
        # different shortest route to that same instance is not a new copy.
        identity = ["nuget", path["target"]]
    else:
        # The caller already partitions by exact leaf PURL. Keep the entire
        # Maven route, including type and classifier, across ancestor upgrades.
        route = []
        for step in path["steps"]:
            package = PackageURL.from_string(step["purl"])
            route.append([package._replace(version=None).to_string(), step["scope"], step["optional"]])
        identity = ["maven", route]
    return sha256(json.dumps(identity, separators=(",", ":")).encode("ascii")).hexdigest()


def instances(rows, purl):
    """Index one manifest and version, abstaining if any recorded copy is ambiguous."""
    # build_paths uses ci_diff's path validator. Import at call time so ci_diff
    # can also import this module while the comparison helpers are initialized.
    from scripts import build_paths

    if not isinstance(rows, (list, tuple)) or not rows or not isinstance(rows[0], dict):
        return None
    first = rows[0]
    manifest = first.get("manifest")
    if not isinstance(manifest, str):
        return None
    nuget = manifest.rsplit("/", 1)[-1] == "project.assets.json"
    try:
        prepared = []
        for row in rows:
            if not isinstance(row, dict) or row.get("manifest") != manifest or row.get("purl") != purl:
                return None
            refs, paths = row["component_refs"], row["dependency_paths"]
            if (not isinstance(refs, list) or not isinstance(paths, list)
                    or not 1 <= len(refs) == len(paths) <= 20_000):
                return None
            prepared.append(dict(row, dependency_paths=[_ordered(path) for path in paths]) if nuget else row)

        # Every reference must have the same proven route across all of its
        # advisories. A single missing or conflicting route voids this side.
        verified = set()
        for observation in build_paths.instances(prepared, purl):
            if observation["relationship"] not in ("direct", "transitive"):
                return None
            verified.add(observation["component_ref"])
        if len(verified) != len(first["component_refs"]):
            return None
        result = {}
        for path in first["dependency_paths"]:
            if path["component_ref"] not in verified:
                return None
            key = _key(path)
            if key in result:
                return None
            result[key] = (first, path)
        return result
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return None
