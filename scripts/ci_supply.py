"""Compare npm lock metadata from the same two captures used for CI matching."""
from collections import Counter
from pathlib import PurePosixPath

from scripts import npm_supply, supply_diff
from scripts.discovery import NPM


_MAX_RECORDS = 50_000
_MAX_TEXT = 16 * 1024 * 1024
_UNKNOWN = ([], ["npm_inventory_invalid"])
_EMPTY = ([], [])


def _paths(summary):
    manifests, unknown = {}, False
    for project in summary["projects"]:
        path = PurePosixPath(project["manifest"])
        if path.name in NPM:
            manifests[path.parent] = (str(path), project["status"] == "scanned")
    for gap in summary["skipped"]:
        path = PurePosixPath(gap["path"])
        if path.name in NPM or path.name == "package.json":
            manifests[path.parent] = (str(path), False)
        elif gap["reason"] in ("depth_limit", "directory_read_error", "linked_entry_skipped"):
            unknown = True
    return manifests, unknown


class Comparison:
    def __init__(self):
        self.rows = {}
        self.remaining = _MAX_RECORDS
        self.text = _MAX_TEXT

    def add(self, manifest, inventory, *, baseline):
        # Exclude resolved addresses, tokens, arbitrary lock metadata and raw hashes
        # from persisted outputs. Keep only the redacted observations in memory.
        if len(inventory["instances"]) > self.remaining:
            self.rows[baseline, manifest] = ([], ["npm_supply_limit"])
            return
        rows, gaps = npm_supply.capture(inventory)
        if not inventory["tree_complete"]:
            gaps.append("npm_inventory_incomplete")
        size = sum(len(r["purl"]) + len(r["location"]) + len(manifest) for r in rows)
        if size > self.text:
            self.rows[baseline, manifest] = ([], ["npm_supply_limit"])
            return
        self.remaining -= len(rows)
        self.text -= size
        self.rows[baseline, manifest] = (rows, gaps)

    def _side(self, paths, unknown, directory, baseline):
        if directory not in paths:
            return None, _UNKNOWN if unknown else _EMPTY
        manifest, scanned = paths[directory]
        return manifest, self.rows.get((baseline, manifest), _UNKNOWN) if scanned else _UNKNOWN

    def finish(self, base, head, *, fail_on):
        before, base_gap = _paths(base)
        after, head_gap = _paths(head)
        if not self.rows and not fail_on:
            return None
        projects, events, gaps = [], [], set()
        if base_gap or head_gap:
            gaps.add("npm_discovery_incomplete")
        for directory in sorted(before.keys() | after.keys(), key=str):
            old, prior = self._side(before, base_gap, directory, True)
            new, current = self._side(after, head_gap, directory, False)
            changes = supply_diff.compare(prior, current)
            events.extend({"manifest": new or old, **event} for event in changes.pop("events"))
            gaps.update(changes["gaps"])
            projects.append({"manifest": new or old, "base_manifest": old, "head_manifest": new, **changes})
        if not self.rows:
            gaps.add("npm_lock_required")
        counts = Counter(event["kind"] for event in events)
        coverage = "unsupported" if not self.rows else "partial" if gaps else "complete_for_inputs"
        summary = {"provider": "npm", "projects": len(projects), "coverage": coverage, "gaps": sorted(gaps),
                   "events": len(events), "counts": dict(sorted(counts.items())),
                   "fail_on": fail_on, "triggered": bool(fail_on and events)}
        return {"format": "depreach.supply-chain", "schema_version": 1,
                "projects": projects, "events": events, "summary": summary}
