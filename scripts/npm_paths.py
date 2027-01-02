"""Installation evidence from the selected npm lock tree, independent of call paths."""
from collections import defaultdict, deque
from urllib.parse import quote


MAX_PATH_DEPTH = 64
MAX_PATH_TEXT = 32768
MAX_ALTERNATE_PARENTS = 16


def instance_ref(location):
    """Share exactly one location encoding between the SBOM and its evidence."""
    if not location:
        return "npm-instance:root"
    # A workspace directory named 'root' must not collide with the application.
    return "npm-instance:" + ("%72oot" if location == "root" else quote(location, safe="/@"))


class InstallationPaths:
    """One deterministic BFS per scan. Materialize bounded paths only for findings."""

    def __init__(self, inventory):
        self._scope = {
            "scope": "npm_lockfile",
            "lockfile": inventory.get("lockfile"),
            "input_sha256": inventory.get("input_sha256"),
            "tree_complete": inventory.get("tree_complete") is True,
        }
        instances = {item["location"]: item for item in inventory["instances"]}
        self._by_ref = {instance_ref(loc): item for loc, item in instances.items()}
        self._omitted = {instance_ref(item["location"]) for item in inventory.get("omitted", [])}
        outgoing = defaultdict(list)
        for edge in inventory.get("edges", []):
            if edge["status"] == "resolved" and edge["to"] in instances:
                outgoing[edge["from"]].append(edge)

        # Never infer a root edge from a hoisted location. Ignore other
        # predecessors that are themselves disconnected from the root.
        self._steps = {}
        parents = defaultdict(set)
        queue = deque([""])
        while queue:
            location = queue.popleft()
            for edge in sorted(outgoing[location], key=lambda e: (e["to"], e["kind"], e["name"])):
                target = edge["to"]
                if target == location:
                    continue
                parents[target].add(location)
                if target in self._steps:
                    continue
                item = instances[target]
                # Omit raw specs and registry URLs, which can contain credentials.
                self._steps[target] = {
                    "from": location, "to": target, "kind": edge["kind"],
                    "optional": edge["optional"], "declared_name": edge["name"],
                    "name": item["name"], "version": item["version"], "purl": item["purl"],
                }
                queue.append(target)

        # Other incoming parents can include back edges. They are not a count
        # of distinct root-to-target paths. Bound repeated evidence on shared nodes.
        for target, step in self._steps.items():
            alternatives = sorted(parents[target] - {step["from"]})
            step["alternate_parents"] = alternatives[:MAX_ALTERNATE_PARENTS]
            step["omitted_parent_count"] = max(0, len(alternatives) - MAX_ALTERNATE_PARENTS)

    def for_finding(self, finding):
        return [self._path(ref, finding.get("purl")) for ref in sorted(set(finding.get("component_refs", [])))]

    def _path(self, ref, purl):
        record = {**self._scope, "component_ref": ref, "status": "unknown", "steps": [],
                  "alternate_parents": [], "truncated": False, "reasons": []}
        item = self._by_ref.get(ref)
        if item is None:
            record["reasons"].append("instance_omitted" if ref in self._omitted else "unknown_component_ref")
            return record
        if not purl or item["purl"] != purl:
            record["reasons"].append("component_purl_mismatch")
            return record
        location = item["location"]
        if location not in self._steps:
            record["reasons"].append("no_locked_path_from_root")
            return record

        reverse = []
        remaining = MAX_PATH_TEXT
        while location:
            if len(reverse) >= MAX_PATH_DEPTH:
                record["reasons"].append("path_depth_limit")
                record["truncated"] = True
                return record
            step = self._steps[location]
            if not step["purl"]:
                # Keep the first identity gap encountered walking back from this copy.
                if len(step["from"]) + len(step["to"]) <= remaining:
                    record["identity_gap"] = {"from": step["from"], "to": step["to"]}
                record["reasons"].append("intermediate_package_identity_missing")
                return record
            remaining -= sum(len(value) for value in step.values() if isinstance(value, str))
            remaining -= sum(map(len, step["alternate_parents"]))
            if remaining < 0:
                record["reasons"].append("path_text_limit")
                record["truncated"] = True
                return record
            reverse.append(step)
            location = step["from"]

        record.update(status="resolved", steps=reverse[::-1], alternate_parents=reverse[0]["alternate_parents"])
        if not record["tree_complete"]:
            record["reasons"].append("incomplete_lock_tree")
        if any(step["omitted_parent_count"] for step in reverse):
            record["reasons"].append("alternate_parent_limit")
            record["truncated"] = True
        return record
