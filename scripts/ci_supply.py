"""Compare npm and pnpm declarations using the same two captures as CI matching."""
from collections import Counter
from pathlib import PurePosixPath

from scripts import npm_supply, supply_diff
from scripts.discovery import NPM


_MAX_RECORDS = 50_000
_MAX_TEXT = 16 * 1024 * 1024
_UNKNOWN = ([], ["npm_inventory_invalid"])
_EMPTY = ([], [])


def manager(manifest):
    return "pnpm" if PurePosixPath(manifest).name == "pnpm-lock.yaml" else "npm"


def _order(key):
    return str(key[0]), key[1]


def provider(before, after):
    managers = {name for _, name in before.keys() | after.keys()}
    if len(managers) > 1:
        return "mixed"
    return next(iter(managers), "npm")


def label(summary):
    return {"npm": "npm", "pnpm": "pnpm", "mixed": "npm + pnpm"}[summary["provider"]]


def overlaps(before, after):
    managers = before.keys() | after.keys()
    return {path for path, name in managers if name == "npm" and (path, "pnpm") in managers}


def unconfirmed(summary):
    """Keep ambiguous pnpm members as gaps on their lock, not extra npm projects."""
    missing = {row["path"] for row in summary["skipped"] if row["reason"] == "unsupported_or_missing_lock"}
    owners = {}
    for project in summary["projects"]:
        members = project.get("unconfirmed_workspace_members")
        if members is None:
            continue
        path = PurePosixPath(project["manifest"])
        if (path.name != "pnpm-lock.yaml" or project["status"] != "scanned"
                or type(members) is not list or not members or len(members) > len(missing)
                or not all(type(member) is str for member in members) or members != sorted(set(members))):
            raise ValueError("Invalid workspace gaps")
        for member in members:
            relative = PurePosixPath(member)
            full = (path.parent / relative).as_posix()
            if (relative.is_absolute() or ".." in relative.parts or relative.as_posix() != member
                    or len(relative.parts) < 2 or relative.name != "package.json"
                    or full not in missing or full in owners):
                raise ValueError("Unbound workspace gap")
            owners[full] = project["manifest"]
    return owners


def _paths(summary):
    manifests, unknown = {}, False
    workspace_gaps = unconfirmed(summary)
    for project in summary["projects"]:
        path = PurePosixPath(project["manifest"])
        if path.name in NPM or path.name == "pnpm-lock.yaml":
            manifests[path.parent, manager(path)] = (str(path), project["status"] == "scanned")
    for gap in summary["skipped"]:
        if gap["path"] in workspace_gaps and gap["reason"] == "unsupported_or_missing_lock":
            continue
        path = PurePosixPath(gap["path"])
        if path.name in NPM or path.name in ("package.json", "pnpm-lock.yaml"):
            manifests[path.parent, manager(path)] = (str(path), False)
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
        name = manager(manifest)
        if name == "pnpm":
            from scripts import pnpm_supply
            rows, gaps = pnpm_supply.capture(inventory)
        else:
            rows, gaps = npm_supply.capture(inventory)
        if not inventory["tree_complete"]:
            gaps.append(name + "_inventory_incomplete")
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
        ambiguous = overlaps(before, after)
        incomplete = set(unconfirmed(base).values()) | set(unconfirmed(head).values())
        for directory in sorted(before.keys() | after.keys(), key=_order):
            old, prior = self._side(before, base_gap, directory, True)
            new, current = self._side(after, head_gap, directory, False)
            changes = supply_diff.compare(prior, current)
            if directory[0] in ambiguous:
                changes["gaps"] = sorted(set(changes["gaps"]) | {"npm_multiple_managers"})
            if (new or old) in incomplete:
                changes["gaps"] = sorted(set(changes["gaps"]) | {"pnpm_workspace_unconfirmed"})
            if directory[1] == "pnpm" and "pnpm_inventory_incomplete" in changes["gaps"]:
                # Missing declarations can hide a matching version. Count only
                # positive pairs and keep their evidence when either side has gaps.
                changes["added"] = changes["removed"] = 0
            events.extend({"manifest": new or old, **event} for event in changes.pop("events"))
            gaps.update(changes["gaps"])
            projects.append({"manifest": new or old, "base_manifest": old, "head_manifest": new, **changes})
        if not self.rows:
            gaps.add("npm_lock_required")
        counts = Counter(event["kind"] for event in events)
        coverage = "unsupported" if not self.rows else "partial" if gaps else "complete_for_inputs"
        summary = {"provider": provider(before, after), "projects": len(projects),
                   "coverage": coverage, "gaps": sorted(gaps),
                   "events": len(events), "counts": dict(sorted(counts.items())),
                   "fail_on": fail_on, "triggered": bool(fail_on and events)}
        return {"format": "depreach.supply-chain", "schema_version": 1,
                "projects": projects, "events": events, "summary": summary}
