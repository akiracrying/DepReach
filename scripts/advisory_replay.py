"""Reproduce the previous run's advisory observations from independently supplied bytes."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path

from scripts import advisory_source, watch
from scripts.discovery import DependencyPaths
from scripts.osv import OsvIndex


_ERROR = "The previous advisory snapshot does not reproduce the saved observations"
_MAX_LOOKUPS = 50_000
_FACTS = ("package", "installed_version", "purl", "source", "cve", "aliases", "source_records",
          "osv_fix_versions", "severity", "score", "description", "references")


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _count(record, key, expected):
    _require(type(record[key]) is int and record[key] == expected)


def _index(path, source):
    _require(source["source"] in ("osv", "purl") and source["mode"] == "snapshot")
    _require(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
    data, digest = watch._read(path.absolute())
    _require(digest == source["sha256"])
    if source["source"] == "purl":
        from scripts.purl_catalog import Index
        index = Index(data, digest)
        _require(index.info == source)
        return index
    if type(data) is dict:
        _require(data.get("next_page_token", "") == "" and "error" not in data)
        data = data["vulns"] if "vulns" in data else [data]
    _require(type(data) is list)
    _count(source, "records", len(data))
    index = OsvIndex(data)
    _count(source, "withdrawn", index.withdrawn)
    return index


def _digest(value):
    # Preserve JSON types, even when Python equality would not.
    raw = json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("ascii")).digest()


def _facts(row):
    if row["source"] == "purl":
        from scripts.purl_catalog import facts
        return _digest(facts(row))
    _require("purl_evidence" not in row)
    return _digest([row[key] for key in _FACTS])


def _go_evidence(row, scope, paths, project):
    from scripts.go_scope import compare

    # A cached module lookup can be shared by go.mod and several different
    # builds. Derive the intersection from this build's edges, never from
    # the affected package list or paths claimed in the saved finding.
    evidence = {"purl": row["purl"], "component_refs": row["component_refs"],
                "dependency_paths": paths.for_finding(row)}
    expected = compare(evidence, scope, inventory_complete=project["completeness"] == "complete")
    _require(_digest(row["go_package_evidence"]) == _digest(expected))


def _replay(index, summary, rows, boms):
    observed = {}
    for row in rows:
        key = row["manifest"], row["purl"], row["cve"]
        _require(key not in observed)
        observed[key] = row

    cache, seen, total = {}, set(), 0
    for project in summary["projects"]:
        manifest = project["manifest"]
        _require(manifest not in seen)
        seen.add(manifest)
        refs, issues = defaultdict(list), set()
        for component in boms[manifest]["components"]:
            if component.get("purl"):
                refs[component["purl"]].append(component["bom-ref"])
            else:
                issues.add("component_without_purl")
        if not refs:
            issues.add("no_versioned_components")
        if summary["advisories"]["source"] == "purl":
            _require(project["packages"] == sorted(refs))
        checked = findings = 0
        go_paths = None
        for purl, locations in refs.items():
            if purl not in cache:
                _require(len(cache) < _MAX_LOOKUPS)
                matches, gaps = index.lookup(purl)
                _require(len(matches) <= len(observed))
                cache[purl] = [(item["cve"], _facts(item), item.get("go_import_scope")) for item in matches], gaps
            expected, gaps = cache[purl]
            issues.update(gaps)
            # Match ci._matches: a positive observation with gaps still
            # counts, while an unresolved negative lookup does not.
            if expected or not gaps:
                checked += 1
            locations.sort()
            for advisory, digest, scope in expected:
                row = observed.pop((manifest, purl, advisory))
                _require(row["component_refs"] == locations and _facts(row) == digest)
                _require("go_import_scope" not in row)
                if scope is not None and project["provider"] == "go-list" and purl.startswith("pkg:golang/"):
                    if go_paths is None:
                        go_paths = DependencyPaths(boms[manifest], provider="go-list")
                    _go_evidence(row, scope, go_paths, project)
                else:
                    _require("go_package_evidence" not in row)
                findings += 1
        _require(project["lookup_issues"] == sorted(issues))
        _count(project, "findings", findings)
        _count(project, "versions_checked", checked)
        total += checked
    _require(not observed and seen == boms.keys())
    _count(summary, "versions_checked", total)
    _count(summary, "findings", len(rows))


def verify(path: Path, summary: dict, rows: list[dict], boms: dict[str, dict]) -> dict:
    """Check all saved active rows and negative lookups before a fresh provider is opened."""
    try:
        source = summary["advisories"]
        _require(type(rows) is list and isinstance(path, Path))
        if source["source"] == "purl":
            advisory_source.validate(summary, rows)
        index = _index(path, source)
        _replay(index, summary, rows, boms)
        metadata = {"source": "purl"} if source["source"] == "purl" else {"withdrawn": index.withdrawn}
        return {"sha256": source["sha256"], "records": source["records"], **metadata,
                "versions_checked": summary["versions_checked"], "findings": len(rows)}
    except (AttributeError, IndexError, KeyError, OSError, OverflowError, RuntimeError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
