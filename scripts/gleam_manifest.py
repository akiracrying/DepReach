"""Read Gleam's locked graph and project only independently approved public Hex releases."""
import re

from packageurl import PackageURL
from semver import Version

from scripts.go_graph import _cyclic
from scripts.osv import public_hex_purl
from scripts.polyglot import _ROOT
from scripts.review_catalog import _SHA, _exact, _text


MAX_PACKAGES = 10_000
MAX_EDGES = 50_000
_NAME = re.compile(r"[a-z][a-z0-9_]{0,99}")
_NUMBER = r"(?:0|[1-9][0-9]{0,13})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_CLAUSE = re.compile(rf"(?:(==|>=|<=|>|<|~>) *)?({_NUMBER}\.{_NUMBER}(?:\.{_NUMBER})?)")
_OUTER = re.compile(r"[a-fA-F0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_FIELDS = {"name", "version", "build_tools", "requirements", "source"}
_GAPS = {"other": "gleam_unapproved_packages", "missing_edges": "gleam_missing_edges",
         "missing_roots": "gleam_missing_roots", "unrooted": "gleam_unrooted"}
_BASE = {"gleam_installation_unverified", "gleam_requirements_unverified"}
REASONS = frozenset({*_BASE, *_GAPS.values(), "gleam_registry_unapproved"})


def _require(ok):
    if not ok:
        raise ValueError("Invalid Gleam manifest, project, approval or parser limit exceeded")


def reasons(counts):
    gaps = _BASE | {reason for field, reason in _GAPS.items() if counts[field]}
    if not counts["approved"]:
        gaps.add("gleam_registry_unapproved")
    return gaps


def valid_name(value):
    return _text(value, 100, _NAME)


def valid_version(value):
    return _text(value, 44, _VERSION)


def _clauses(requirement):
    """Parse a conjunction of stable version constraints without evaluating code."""
    _require(_text(requirement, 256))
    result = []
    for clause in requirement.split(" and "):
        match = _CLAUSE.fullmatch(clause)
        _require(match)
        op, reference = match.groups()
        parts = tuple(map(int, reference.split(".")))
        _require(op == "~>" or len(parts) == 3)
        result.append((op, parts))
    return result


def _accepts(version, requirement):
    """Match the stable numeric subset of Hex requirements at a direct root."""
    _require(valid_version(version))
    actual = tuple(map(int, version.split(".")))
    for op, parts in _clauses(requirement):
        if op == "~>":
            major, minor = parts[:2]
            lower = parts if len(parts) == 3 else (major, minor, 0)
            upper = (major, minor + 1, 0) if len(parts) == 3 else (major + 1, 0, 0)
            if not lower <= actual < upper:
                return False
        else:
            if not {None: actual == parts, "==": actual == parts, ">=": actual >= parts,
                    ">": actual > parts, "<=": actual <= parts, "<": actual < parts}[op]:
                return False
    return True


def _source(spec):
    """Identify a root requirement without dereferencing any Git or local paths."""
    _require(type(spec) is dict)
    if spec.keys() == {"version"}:
        _require(_text(spec["version"], 256))
        return "hex"
    if spec.keys() == {"path"}:
        _require(_text(spec["path"], 4096))
        return "local"
    _require(spec.keys() in ({"git", "ref"}, {"git", "ref", "path"})
             and all(_text(v, 4096) for v in spec.values()))
    return "git"


def _entries(doc):
    _require(_exact(doc, {"packages", "requirements"}))
    rows, roots = doc["packages"], doc["requirements"]
    _require(type(rows) is list and len(rows) <= MAX_PACKAGES
             and type(roots) is dict and len(roots) <= MAX_PACKAGES)
    entries = {}
    remaining = MAX_EDGES - len(roots)
    for row in rows:
        _require(type(row) is dict and _FIELDS <= row.keys())
        name, version, children = row["name"], row["version"], row["requirements"]
        _require(valid_name(name) and name not in entries and _text(version, 256) and Version.is_valid(version))
        _require(type(children) is list and len(children) <= remaining and all(map(valid_name, children))
                 and len(set(children)) == len(children))
        remaining -= len(children)
        tools = row["build_tools"]
        _require(type(tools) is list and len(tools) <= 64 and all(_text(tool, 128) for tool in tools)
                 and ("otp_app" not in row or valid_name(row["otp_app"])))
        fields = row.keys() - _FIELDS - {"otp_app"}
        if row["source"] == "hex":
            _require(fields == {"outer_checksum"} and _text(row["outer_checksum"], 64, _OUTER))
        elif row["source"] == "local":
            _require(fields == {"path"} and _text(row["path"], 4096))
        else:
            _require(row["source"] == "git" and fields in ({"repo", "commit"}, {"repo", "commit", "path"})
                     and _text(row["repo"], 4096) and _text(row["commit"], 40, _COMMIT)
                     and ("path" not in row or _text(row["path"], 4096)))
        entries[name] = row
    for name, spec in roots.items():
        source = _source(spec)
        _require(valid_name(name) and (name not in entries or entries[name]["source"] == source))
    # Missing nodes are gaps. Cycles, even through unapproved entries, contradict a resolved graph.
    _require(not _cyclic({name: {n for n in row["requirements"] if n in entries}
                          for name, row in entries.items()}))
    return entries


def _approved(entries, packages):
    _require(type(packages) is list and 0 < len(packages) <= len(entries))
    selected, digests = {}, set()
    for approval in packages:
        _require(_exact(approval, {"name", "version", "outer_sha256"}))
        name, version, digest = approval["name"], approval["version"], approval["outer_sha256"]
        _require(valid_name(name) and name in entries and name not in selected and valid_version(version)
                 and _text(digest, 64, _SHA) and digest not in digests)
        row = entries[name]
        _require(row["version"] == version and row["source"] == "hex" and row["outer_checksum"].lower() == digest)
        package = PackageURL(type="hex", name=name, version=version)
        _require(public_hex_purl(package, package.to_string()))
        selected[name] = package
        digests.add(digest)
    return selected


def _roots(project, requirements, entries, selected):
    _require(type(project) is dict and valid_name(project.get("name")) and project["name"] not in entries
             and project["name"] not in requirements
             and all(project["name"] not in row["requirements"] for row in entries.values())
             and ("version" not in project or (_text(project["version"], 256) and Version.is_valid(project["version"])))
             and project.get("target", "erlang") in ("erlang", "javascript")
             and not project.keys() & {"overrides", "workspace", "dependency_overrides"}
             and not {"dev_dependencies", "dev-dependencies"} <= project.keys())
    if "gleam" in project:
        # A declaration can establish syntax, but the manifest does not prove which compiler ran.
        _clauses(project["gleam"])
    main = project.get("dependencies", {})
    dev = project.get("dev_dependencies", project.get("dev-dependencies", {}))
    _require(type(main) is dict and type(dev) is dict and len(main) + len(dev) == len(requirements)
             and main.keys() | dev.keys() == requirements.keys())
    for name, expected in requirements.items():
        declaration = main[name] if name in main else dev[name]
        if type(declaration) is str:
            declaration = {"version": declaration}
        _require(declaration == expected)
        if name in selected:
            _require(_accepts(selected[name].version, expected["version"]))
    return main.keys() & selected.keys(), dev.keys() & selected.keys()


def scopes(edges, main, dev):
    """Propagate each root group over known edges only. Shared packages retain both scopes."""
    def closure(roots):
        seen, pending = set(roots), list(roots)
        while pending:
            for child in edges[pending.pop()]:
                if child not in seen:
                    seen.add(child)
                    pending.append(child)
        return seen

    production, development = closure(main), closure(dev)
    labels = {(True, True): "both", (True, False): "main", (False, True): "dev", (False, False): "unknown"}
    return {name: labels[name in production, name in development] for name in edges}


def read_gleam(inv, doc, *, project=None, packages=None):
    """Retain anonymous counts until both the manifest and its project have an approved selection."""
    entries = _entries(doc)
    counts = dict(entries=len(entries), approved=0, other=len(entries), edges=0, missing_edges=0,
                  main_roots=0, dev_roots=0, missing_roots=0, unrooted=0)
    if packages is None:
        _require(project is None)
    else:
        _require(inv.include_dev)
        selected = _approved(entries, packages)
        main, dev = _roots(project, doc["requirements"], entries, selected)
        edges = {name: {child for child in entries[name]["requirements"] if child in selected}
                 for name in selected}
        groups = scopes(edges, main, dev)
        refs = {name: inv.add(selected[name], outer_sha256=entries[name]["outer_checksum"].lower(),
                              scope=groups[name]) for name in sorted(selected)}
        inv.gleam_roots = {"main": sorted(refs[name] for name in main), "dev": sorted(refs[name] for name in dev)}
        for name in main | dev:
            inv.link(_ROOT, [refs[name]])
        for name, targets in edges.items():
            for child in targets:
                inv.link(refs[name], [refs[child]])
            counts["edges"] += len(targets)
            counts["missing_edges"] += len(entries[name]["requirements"]) - len(targets)
        counts.update(approved=len(selected), other=len(entries) - len(selected), main_roots=len(main),
                      dev_roots=len(dev), missing_roots=len(doc["requirements"]) - len(main) - len(dev),
                      unrooted=sum(scope == "unknown" for scope in groups.values()))
    inv.reasons.update(reasons(counts))
    return counts
