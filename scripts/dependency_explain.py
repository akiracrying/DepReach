"""Reconstruct CI dependency paths and disclose only bounded counts and flags.

The supplied CI directory must be trusted. Its checksums establish consistency
between the saved artifacts, not the authenticity of their origin.
"""
from collections import Counter
import json
from pathlib import Path

from packageurl import PackageURL

from scripts import discovery, fleet_sources, polyglot, watch
from scripts.mitigations import _identifier
from scripts.osv import _match, package_key
from scripts.remediation import version_hint
from scripts.watch_events import _hints


_ERROR = "invalid_dependency_evidence"
_NON_SCAN = {"inventory_reused", "unconfirmed", "delivery", "verification", "inventory_precedes_update"}
_ECOSYSTEM = {
    "cargo": "cargo", "composer": "composer", "bundler": "gem", "nuget": "nuget", "nuget-assets": "nuget",
    "nuget-xml": "nuget", "gomod": "golang", "go-list": "golang", "gradle": "maven", "maven": "maven",
    "maven-tree": "maven", "maven-repository": "maven", "pub": "pub", "swift": "swift", "npm": "npm",
    "hex": "hex", "rebar": "hex", "conan": "conan", "vcpkg": "vcpkg", "renv": "cran",
    "dpkg": "deb", "apk": "apk", "wordpress": "generic/wordpress",
    "julia": "julia", "cabal": "hackage", "opam": "opam", "github-actions": "github", "gleam": "hex",
    "pnpm": "npm", "yarn": "npm", "bun": "npm", "deno": "npm", "pinned_requirements": "pypi", "pip-inspect": "pypi",
    **dict.fromkeys(discovery.PYTHON, "pypi"),
}


def _check(condition):
    if not condition:
        raise ValueError(_ERROR)


def _same(actual, expected):
    # False and 0, including in an omitted-parent count, are distinct here.
    _check(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True))


def _provider(project):
    if "actions_inventory" in project:
        # watch._load validates the workflow or metadata path and the complete projection.
        return "github-actions"
    name = project["manifest"].rsplit("/", 1)[-1]
    reader = discovery._reader(name)
    if reader == "other":
        return polyglot._provider(name)
    if reader == "python":
        return name if name in discovery.PYTHON else "pinned_requirements"
    if reader == "environment":
        return "pip-inspect"
    if reader == "xml":
        if name == "pom.xml":
            return "maven-repository" if project["provider"] == "maven-repository" else "maven"
        return "nuget-xml"
    return reader


def _pins(project, graph, bom):
    """Without requirements.in and a projection there is no evidence for a root edge."""
    for component in bom["components"]:
        _check(component["bom-ref"] == f'python:{component["name"]}@{component["version"]}')
    record = project.get("pin_graph")
    if graph.root is None:
        _check(not bom["dependencies"])
    if record is None:
        _check(graph.root is None)
        return
    _check(project["manifest"].rsplit("/", 1)[-1] == "requirements.txt" and project["manifest_sha256"]
           and record["status"] in ("resolved", "incomplete", "not_requested"))
    if graph.root is not None:
        _check(graph.root == polyglot._ROOT and record["status"] != "not_requested")
    edges = {entry["ref"]: entry["dependsOn"] for entry in bom["dependencies"]}
    counts = {"pins": len(bom["components"]), "edges": sum(map(len, edges.values())),
              "roots": len(edges.get(graph.root, ())), "reachable": len(graph.previous) - 1}
    _same({key: record[key] for key in counts}, counts)
    if record["status"] == "resolved":
        _check(counts["roots"] and counts["reachable"] == counts["pins"] and not record["reasons"])


def _graph(project, bom):
    provider = project["provider"]
    _check(provider == _provider(project))
    expected = _ECOSYSTEM.get(provider)
    if provider == "renv" and "bioconductor" in project.get("renv_build", {}):
        # Already validated against the independent release selection by watch._load.
        _check(all(purl.startswith(("pkg:cran/", "pkg:generic/bioconductor/")) for purl in project["packages"]))
    elif expected:
        _check(all(purl.startswith(f"pkg:{expected}/") for purl in project["packages"]))
    if provider == "npm":
        from scripts.npm_explain_paths import InstallationEvidence
        return InstallationEvidence(bom, project)
    graph = discovery.DependencyPaths(bom, provider=provider)
    if provider == "pinned_requirements":
        _pins(project, graph, bom)
    return graph


def _paths(row, graph, npm):
    refs = row["component_refs"]
    _check(refs == sorted(refs))
    if npm:
        _check("dependency_paths" not in row and "installation_paths" in row)
        paths = graph.verified(row)
    else:
        _check("installation_paths" not in row)
        paths = row["dependency_paths"]
        _check(type(paths) is list and len(paths) == len(refs))
        # Compare incrementally so malformed rows cannot cause us to expand
        # a whole collection of deep paths before the first discrepancy.
        for ref, path in zip(refs, paths):
            _same(path, graph.path(ref))
    _check(len(paths) == len(refs))
    direct = transitive = unknown = depth = 0
    alternate = False
    for path in paths:
        steps = path["steps"]
        if path["status"] == "unknown":
            _check(not steps)
            unknown += 1
            continue
        _check(path["status"] == "resolved" and steps)
        if len(steps) == 1:
            direct += 1
        else:
            transitive += 1
        depth = max(depth, len(steps))
        alternate |= any(step["alternate_parents"] or step["omitted_parent_count"] for step in steps)
    return {"instances": min(10000, len(refs)), "direct": min(10000, direct),
            "transitive": min(10000, transitive), "unknown": min(10000, unknown),
            "max_depth": min(10000, depth), "alternate_parents": alternate}


class _Hints:
    """Recheck only the evidence needed to count hints, within a run-wide work bound."""

    def __init__(self, source):
        self.source = source["source"]
        self.mode = source["mode"]
        modes = {"purl": ("snapshot",), "osv": ("snapshot", "network"), "vdb": ("local",)}
        _check(self.mode in modes[self.source])
        self.remaining = 100_000

    def _record(self, record, pkg):
        # OSV flattens all affected rows for each advisory into these two
        # lists. The union of matching versions and fixes is preserved.
        versions, ranges = record["versions"], record["ranges"]
        _check(type(versions) is list and type(ranges) is list)
        self.remaining -= 1 + len(versions) + len(ranges)
        _check(self.remaining >= 0 and all(type(v) is str and len(v) <= 256 for v in versions))
        for interval in ranges:
            events = interval.get("events", [])
            _check(type(events) is list)
            self.remaining -= len(events)
            _check(self.remaining >= 0)
            for item in events:
                _check(type(item) is dict and len(item) == 1)
                value = next(iter(item.values()))
                _check(type(value) is str and len(value) <= 256)
        applies, _, candidates = _match([record], pkg)
        # A server match can legitimately have no reproducible local match.
        server = self.mode == "network" and pkg.type not in (
            "vcpkg", "cran", "generic", "julia", "hackage", "opam", "deb", "apk")
        _check(record["matched"] is (server or applies))
        return candidates if record["matched"] else ()

    def count(self, row, pkg):
        _check(row["source"] == self.source and len(pkg.version) <= 256)
        if self.source == "purl":
            from scripts.purl_catalog import validate_finding
            validate_finding(row)
            return 0
        if self.source == "osv":
            records = row["source_records"]
            _check(type(records) is list and records and "vdb_fix_versions" not in row)
            identities = {row["cve"], *row["aliases"]}
            fixes = set()
            for record in records:
                _check(record["id"] in identities)
                fixes.update(self._record(record, pkg))
            _check(any(r["matched"] for r in records) and row["osv_fix_versions"] == sorted(fixes))
        else:
            hints = row.get("vdb_fix_versions", [])
            _check("osv_fix_versions" not in row and "source_records" not in row and len(hints) <= 1)
            if hints:
                prefix = pkg._replace(version=None).to_string()
                _check(version_hint(row["purl"], prefix, hints[0]) == hints[0])
        return min(10000, len(_hints([row])))


def _packet(project, row, paths, hints):
    _check(len(row["purl"]) <= 2048)
    pkg = PackageURL.from_string(row["purl"])
    if row["source"] == "purl":
        from scripts.purl_catalog import name
        expected = name(pkg)
    else:
        expected = package_key(pkg)[1]
    _check(row["installed_version"] == pkg.version and row["package"] == expected)
    reach = row["reachability"]
    _check(reach["status"] == "unsupported" and reach["is_reachable"] is None
           and reach["paths"] == [] and reach["reasons"] == ["inventory_only"])
    return {"scope": "dependency_paths_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "dependency_paths", "value": paths},
        {"id": "e2", "kind": "remediation_signals", "value": {
            "fix_hints": hints.count(row, pkg),
            "inventory_complete": project["completeness"] == "complete" and not project["inventory_reasons"],
            "lookup_complete": not project["lookup_issues"] and project["versions_checked"] == len(project["packages"]),
        }},
        {"id": "e3", "kind": "dependency_limits", "value": {"runtime_verified": False, "fix_verified": False}},
    ]}


def _packets(root, limit, priority):
    budget = fleet_sources.Budget()
    reader = fleet_sources._Reader(root, budget)
    summary, _ = reader(root / "summary.json")
    fleet_sources._preflight(summary, budget)
    _check(not (_NON_SCAN & summary.keys()) and not summary["applied"])
    _, boms, *_ = watch._load(root, read=reader)
    disabled = "github_actions" in summary and summary["advisories"].get("mode") == "disabled"
    hints = None if disabled else _Hints(summary["advisories"])
    rows, _ = reader(root / "findings.json")
    result, omitted, start = [], Counter(), 0
    selected = {}
    partial = bool(summary["skipped"])
    for number, project in enumerate(summary["projects"], 1):
        manifest = project["manifest"]
        _check(project["completeness"] != "complete" or not project["inventory_reasons"])
        partial |= (project["completeness"] != "complete" or bool(project["lookup_issues"])
                    or project.get("static_evidence", {}).get("status") == "incomplete")
        directory = root / f"project-{number:04d}"
        local = fleet_sources._Reader(directory, budget)
        findings, _ = local(directory / "findings.json")
        reader.states.update(local.states)
        end = start + project["findings"]
        _same(findings, rows[start:end])
        _check(len({row["purl"] for row in findings}) <= project["versions_checked"])
        start = end
        risks, _ = reader(directory / "open-risks.json")
        risk_by_id = fleet_sources._risk_index(risks)
        graph = _graph(project, boms[manifest])
        seen = set()
        for index, row in enumerate(findings, 1):
            _check(hints is not None)
            key = row["purl"], _identifier(row["cve"])
            _check(row["manifest"] == manifest and key in risk_by_id and key not in seen)
            seen.add(key)
            paths = _paths(row, graph, project["provider"] == "npm")
            packet = _packet(project, row, paths, hints)
            if (number, index) in priority:
                selected[number, index] = packet
            if len(result) < limit:
                result.append((number, index, packet))
            else:
                omitted["limit"] += 1
    _check(start == len(rows) and partial == (summary["coverage"] == "partial"))
    reader.confirm()
    if priority:
        _check(len(selected) == len(priority))
        ordered = [(n, i, selected[n, i]) for n, i in priority]
        result = (ordered + [item for item in result if item[:2] not in selected])[:limit]
    return summary["exit_code"], result, omitted


def packets(root: Path, limit: int, *, priority=()) -> tuple[int, list[tuple[int, int, dict]], Counter]:
    """Validate the entire run before exposing even one anonymous packet."""
    try:
        _check(type(limit) is int and 1 <= limit <= 50 and ".." not in root.parts
               and not str(root).startswith(("//", "\\\\")) and not any(":" in p for p in root.parts[1:]))
        _check(len(priority) <= 3 and all(len(pair) == 2 and all(type(n) is int and n > 0 for n in pair)
                                         for pair in priority))
        return _packets(root.absolute(), limit, priority)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError):
        raise ValueError(_ERROR) from None
