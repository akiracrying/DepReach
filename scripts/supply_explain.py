"""Validate a saved npm comparison and project it onto anonymous, bounded facts.

The digests bind the supplied files to one CI report. They do not authenticate
the report or attest any downloaded archive. No checkout or registry is read.
"""
import json
import os
import re
import stat
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from packageurl import PackageURL

from scripts import ci_supply, npm_supply, supply_diff
from scripts.ci_data import _document
from scripts.discovery import MAX_INPUTS, NPM, check_path


_MAX_FILE = 32 * 1024 * 1024
_MAX_SKIPPED = 10_000
_MAX_RECORDS = ci_supply._MAX_RECORDS
_EVENT = {"manifest", "kind", "location", "purl", "previous_purl"}
_PROJECT = {"manifest", "base_manifest", "head_manifest", "compared", "added", "removed", "gaps"}


class _Lock(NamedTuple):
    index: int
    instances: int
    packages: set[str]
    incomplete: bool


class _Side(NamedTuple):
    locks: dict[str, _Lock]
    paths: dict[PurePosixPath, tuple[str, bool]]
    discovery_gap: bool


def _check(condition):
    if not condition:
        raise ValueError("invalid_supply_evidence")


def _read(path):
    check_path(path)
    before = path.lstat()
    _check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= _MAX_FILE)
    document, digest = _document(path)
    check_path(path)
    after = path.lstat()
    _check(os.path.samestat(before, after) and after.st_nlink == 1 and before.st_size == after.st_size
           and before.st_mtime_ns == after.st_mtime_ns)
    _check(type(document) is dict and type(document["schema_version"]) is int and document["schema_version"] == 1)
    return document, digest


def _manifest(value):
    # These are comparison keys only. Never resolve a supplied manifest on disk.
    _check(type(value) is str and 0 < len(value) <= 4096 and value.isprintable()
           and "\\" not in value and ":" not in value
           and all(part not in ("", ".", "..") for part in value.split("/")))
    return PurePosixPath(value)


def _number(value, maximum):
    _check(type(value) is int and 0 <= value <= maximum)
    return value


def _index(summary):
    _check(summary["format"] == "depreach.ci")
    _number(summary["exit_code"], 4)
    projects, skipped = summary["projects"], summary["skipped"]
    _check(type(projects) is list and len(projects) <= MAX_INPUTS
           and type(skipped) is list and len(skipped) <= _MAX_SKIPPED)
    locks, directories, manifests = {}, set(), set()
    for index, project in enumerate(projects, 1):
        manifest = project["manifest"]
        path = _manifest(manifest)
        _check(manifest not in manifests and project["status"] in ("scanned", "failed"))
        manifests.add(manifest)
        if path.name not in NPM:
            continue
        _check(path.parent not in directories)
        directories.add(path.parent)
        if project["status"] == "failed":
            continue
        _check(project["artifacts"] == f"project-{index:04d}" and project["provider"] == "npm")
        packages = project["packages"]
        instances = _number(project["instances"], 250_000)
        _check(type(packages) is list and len(packages) <= instances
               and all(type(p) is str and p.startswith("pkg:npm/") and len(p) <= 1024 for p in packages)
               and packages == sorted(set(packages)))
        completeness = project.get("completeness", "complete")
        _check(completeness in ("complete", "partial"))
        locks[manifest] = _Lock(index, instances, set(packages), completeness == "partial")
    for gap in skipped:
        if gap["path"] != ".":
            _manifest(gap["path"])
        _check(type(gap["reason"]) is str and len(gap["reason"]) <= 128)
    return _Side(locks, *ci_supply._paths(summary))


def _projects(rows, base, head):
    old, before, unknown_before = base
    new, after, unknown_after = head
    directories = sorted(before.keys() | after.keys(), key=str)
    _check(type(rows) is list and len(rows) == len(directories))
    gaps = set()
    if unknown_before or unknown_after:
        gaps.add("npm_discovery_incomplete")
    total, projects = 0, {}
    for directory, row in zip(directories, rows):
        _check(type(row) is dict and row.keys() == _PROJECT)
        previous, known_old = before.get(directory, (None, not unknown_before))
        current, known_new = after.get(directory, (None, not unknown_after))
        _check(row["base_manifest"] == previous and row["head_manifest"] == current
               and row["manifest"] == (current or previous))
        issues = row["gaps"]
        _check(type(issues) is list and len(issues) <= 128
               and all(type(g) is str and re.fullmatch(r"npm_[a-z0-9_]{1,80}", g) for g in issues)
               and issues == sorted(set(issues)))
        gaps.update(issues)
        compared, added, removed = (_number(row[k], _MAX_RECORDS) for k in ("compared", "added", "removed"))
        total += 2 * compared + added + removed
        _check(total <= _MAX_RECORDS)
        if not (known_old and known_new):
            _check("npm_inventory_invalid" in issues)
        if "npm_inventory_invalid" in issues:
            _check(compared == added == removed == 0)
        for observed, lock in ((compared + added, new.get(current)), (compared + removed, old.get(previous))):
            count = lock.instances if lock else 0
            _check(observed <= count and (issues or observed == count))
            if lock and lock.incomplete:
                _check("npm_inventory_incomplete" in issues or "npm_supply_limit" in issues)
        if current in new:
            projects[current] = row
    if not (old or new):
        gaps.add("npm_lock_required")
        coverage = "unsupported"
    else:
        coverage = "partial" if gaps else "complete_for_inputs"
    return projects, coverage, sorted(gaps)


def _package(purl, lock):
    _check(type(purl) is str and len(purl) <= 512 and purl in lock.packages)
    pkg = PackageURL.from_string(purl)
    name = f"{pkg.namespace}/{pkg.name}" if pkg.namespace else pkg.name
    _check(npm_supply._identity({"name": name, "version": pkg.version, "purl": purl}))
    return name


def _events(events, projects, old, new):
    _check(type(events) is list and len(events) <= 3 * _MAX_RECORDS)
    counts, locations = Counter(), defaultdict(dict)
    prior_slots, prior_releases = defaultdict(dict), defaultdict(set)
    previous_key = None
    for event in events:
        _check(type(event) is dict and event.keys() == _EVENT)
        manifest, location, kind = (event[key] for key in ("manifest", "location", "kind"))
        project = projects[manifest]
        _check(kind in supply_diff.KINDS and npm_supply._location(location))
        key = (str(PurePosixPath(manifest).parent), location, kind)
        _check(previous_key is None or previous_key < key)
        previous_key = key
        counts[kind] += 1
        purl, previous = event["purl"], event["previous_purl"]
        name = _package(purl, new[manifest])
        # A moved copy can use the same release from a different base location.
        # Only the catalogue for this directory can establish that identity.
        if previous is None:
            _check(kind == "install_script_added" and project["added"] > 0)
        else:
            _check(project["compared"] + project["removed"] > 0)
            _check(name == _package(previous, old[project["base_manifest"]]))
            prior_releases[manifest].add(previous)
            _check(len(prior_releases[manifest]) <= project["compared"] + project["removed"])
            if previous != purl:
                _check(kind in ("install_script_added", "source_changed") and project["compared"] > 0)
        # A script signal always identifies the previous slot (including
        # absence). A version transition also requires a same-slot comparison.
        # An exact-release source or SRI signal alone does not.
        if kind == "install_script_added" or previous != purl:
            _check(prior_slots[manifest].setdefault(location, previous) == previous)
        if kind == "integrity_removed":
            _check("npm_strong_integrity_missing" in project["gaps"])
        by_location = locations[manifest]
        identity, signals = by_location.setdefault(location, (purl, set()))
        _check(identity == purl and len(by_location) <= project["compared"] + project["added"])
        signals.add(kind)
        _check(not {"integrity_removed", "integrity_changed"} <= signals)
    for manifest, slots in prior_slots.items():
        added = sum(previous is None for previous in slots.values())
        _check(added <= projects[manifest]["added"] and len(slots) - added <= projects[manifest]["compared"])
    return dict(counts)


def _validate(root):
    summary, _ = _read(root / "summary.json")
    source, source_digest = _read(root / "supply-chain.json")
    base, base_digest = _read(root / "base/summary.json")
    _check(summary["supply_chain_sha256"] == source_digest and summary["supply_base_sha256"] == base_digest)
    _check(source.keys() == {"format", "schema_version", "projects", "events", "summary"}
           and source["format"] == "depreach.supply-chain")
    old, new = _index(base), _index(summary)
    projects, coverage, gaps = _projects(source["projects"], old, new)
    counts = _events(source["events"], projects, old.locks, new.locks)
    enabled = source["summary"]["fail_on"]
    _check(type(enabled) is bool)
    expected = {"provider": "npm", "projects": len(source["projects"]), "coverage": coverage,
                "gaps": gaps, "events": len(source["events"]), "counts": counts,
                "fail_on": enabled, "triggered": enabled and bool(counts)}
    # JSON comparison distinguishes integer counts from bool and float.
    for actual in (summary["supply_chain"], source["summary"]):
        _check(json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True))
    _check(enabled or coverage != "unsupported")
    if enabled and coverage != "complete_for_inputs":
        _check(summary["exit_code"] in (3, 4))
    elif expected["triggered"]:
        _check(summary["exit_code"] in (1, 3, 4))
    return summary["exit_code"], source["events"], expected, projects, new.locks


def _packet(event, summary, project):
    relation = ("no_previous_version" if event["previous_purl"] is None
                else "same_version" if event["previous_purl"] == event["purl"] else "different_version")
    return {"scope": "npm_supply_chain_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "lock_change", "value": {"kind": event["kind"], "version_relation": relation}},
        {"id": "e2", "kind": "comparison", "value": {
            "coverage": summary["coverage"], "project_gap_count": len(project["gaps"]),
            **{key: min(project[key], 10_000) for key in ("compared", "added", "removed")},
        }},
        {"id": "e3", "kind": "supply_policy", "value": {
            "enabled": summary["fail_on"], "triggered": summary["triggered"],
        }},
    ]}


def packets(root: Path, limit: int) -> tuple[int, list[tuple[int, int, dict]], Counter]:
    """Validate both inventories and every event before projecting the first packet."""
    try:
        _check(type(limit) is int and 1 <= limit <= 50 and ".." not in root.parts
               and not str(root).startswith(("\\\\", "//")))
        code, events, summary, projects, locks = _validate(root.absolute())
        result = []
        for index, event in enumerate(events[:limit], 1):
            manifest = event["manifest"]
            result.append((locks[manifest].index, index, _packet(event, summary, projects[manifest])))
        omitted = Counter(limit=len(events) - limit) if len(events) > limit else Counter()
        return code, result, omitted
    except (ValueError, OSError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError):
        raise ValueError("invalid_supply_evidence") from None
