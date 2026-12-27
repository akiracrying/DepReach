"""Project required Cabal unit edges using independently approved Hackage sources."""
from collections import defaultdict
import json
import re

from packageurl import PackageURL

from scripts.cabal_version import key, valid_name
from scripts.go_graph import _cyclic


_ROOT = "depreach:root"
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,255}")
_COMPONENT = re.compile(r"(?:lib|setup|(?:lib|exe|test|bench|flib):[A-Za-z0-9][A-Za-z0-9_-]{0,99})")
_SHA = re.compile(r"[0-9a-f]{64}")
_COMP_FIELDS = {"depends", "exe-depends", "bin-file"}
_FIELDS = {"type", "id", "pkg-name", "pkg-version", "pkg-revision", "flags", "style", "pkg-src",
           "pkg-cabal-sha256", "pkg-src-sha256", "dist-dir", "build-info", "components", "component-name",
           *_COMP_FIELDS}
REASONS = frozenset({"cabal_installation_unverified", "cabal_registry_unapproved", "cabal_pre_existing",
                     "cabal_unverified_unit", "cabal_missing_dependency"})


def valid_unit(value):
    return type(value) is str and _UNIT.fullmatch(value) is not None


def valid_component(value):
    return type(value) is str and _COMPONENT.fullmatch(value) is not None


def _require(ok):
    if not ok:
        raise ValueError("Invalid Cabal plan, selection or parser limit exceeded")


def _parts(row):
    if "components" in row:
        parts = row["components"]
        _require(type(parts) is dict and parts and not row.keys() & (_COMP_FIELDS | {"component-name"}))
        return parts
    return {row.get("component-name", "lib"): row}


def _units(rows, counts):
    """Charge every dependency mention, including excluded units and repeated edges."""
    _require(type(rows) is list and len(rows) <= 10_000)
    units = {}
    remaining = components = 50_000
    for row in rows:
        _require(type(row) is dict and valid_unit(row.get("id")) and row["id"] not in units
                 and row.get("type") in ("pre-existing", "configured", "installed"))
        if row["type"] == "pre-existing":
            counts["pre_existing"] += 1
            _require("components" not in row and "component-name" not in row)
        else:
            _require("components" in row or valid_component(row.get("component-name")))
            if row.get("style") == "local":
                counts["local"] += 1
        parts = _parts(row)
        components -= len(parts)
        _require(components >= 0)
        for component, part in parts.items():
            _require(valid_component(component) and type(part) is dict and "depends" in part
                     and (part is row or part.keys() <= _COMP_FIELDS))
            for field in ("depends", "exe-depends"):
                deps = part.get(field, [])
                _require(type(deps) is list and len(deps) <= remaining and all(map(valid_unit, deps)))
                remaining -= len(deps)
        units[row["id"]] = row
    counts["units"] = len(units)
    return units


def _selection(units, roots, packages):
    _require(type(roots) is list and 0 < len(roots) <= len(units) and all(map(valid_unit, roots))
             and len(set(roots)) == len(roots) and type(packages) is list and 0 < len(packages) <= len(units))
    for root in roots:
        row = units.get(root)
        _require(row is not None and row.keys() <= _FIELDS and row["type"] == "configured"
                 and row.get("style") == "local")
        src = row.get("pkg-src")
        _require(type(src) is dict and src.keys() == {"type", "path"} and src["type"] == "local"
                 and type(src["path"]) is str and src["path"])

    selected, sources = {}, {}
    for package in packages:
        _require(type(package) is dict and package.keys() == {"unit_id", "name", "version", "sha256"})
        uid, name, version, digest = (package[k] for k in ("unit_id", "name", "version", "sha256"))
        _require(valid_unit(uid) and uid in units and uid not in selected and valid_name(name)
                 and type(digest) is str and _SHA.fullmatch(digest))
        key(version)
        row = units[uid]
        _require(row.keys() <= _FIELDS and row["type"] in ("configured", "installed") and row.get("style") == "global"
                 and row.get("pkg-name") == name and row.get("pkg-version") == version
                 and row.get("pkg-src-sha256") == digest and sources.setdefault((name, version), digest) == digest)
        src = row.get("pkg-src")
        _require(type(src) is dict and src.keys() == {"type", "repo"} and src["type"] == "repo-tar")
        repo = src["repo"]
        _require(type(repo) is dict and repo.keys() == {"type", "uri"} and repo["type"] == "secure-repo"
                 and repo["uri"] in ("https://hackage.haskell.org", "https://hackage.haskell.org/"))
        if "components" in row:
            # A package-level unit ID cannot distinguish several library or executable targets.
            _require(row["components"].keys() in ({"lib"}, {"lib", "setup"}))
            selected[uid] = "lib+setup" if "setup" in row["components"] else "lib"
        else:
            selected[uid] = row["component-name"]
    return selected


def _kind(component, tool):
    if component == "setup":
        return "setup"
    if tool:
        return "tool"
    if component.startswith(("test:", "bench:")):
        return component.partition(":")[0]
    return "library"


def _links(inv, units, selected, roots, counts):
    # Labels belong to edges. Two local components can require the same public unit
    # in different roles even when the dependency graph has only one root edge.
    refs = {uid: f"depreach:cabal:{n}" for n, uid in enumerate(sorted(selected), 1)}
    incoming = defaultdict(set)
    edges = {ref: set() for ref in (*refs.values(), _ROOT)}
    for uid in (*roots, *refs):
        parent = refs.get(uid, _ROOT)
        for component, part in _parts(units[uid]).items():
            for field in ("depends", "exe-depends"):
                tool = field == "exe-depends"
                kind = _kind(component, tool)
                for dep in set(part.get(field, ())):
                    target = selected.get(dep, "")
                    eligible = target.startswith("exe:") if tool else (
                        target in ("lib", "lib+setup") or target.startswith("lib:"))
                    if not eligible:
                        counts["missing_edges"] += 1
                        continue
                    incoming[dep].add((parent, kind, component, uid if parent == _ROOT else ""))
                    edges[parent].add(refs[dep])
    _require(not _cyclic(edges))
    for uid, ref in refs.items():
        row = units[uid]
        pkg = PackageURL(type="hackage", name=row["pkg-name"], version=row["pkg-version"])
        records = sorted(incoming[uid])
        counts["setup"] += sum(kind == "setup" for _, kind, _, _ in records)
        counts["tools"] += sum(kind == "tool" for _, kind, _, _ in records)
        inv.add(pkg, ref=ref, unit_id=uid, component=selected[uid], source_sha256=row["pkg-src-sha256"],
                incoming=json.dumps(records, separators=(",", ":")))
    for parent, children in edges.items():
        counts["direct" if parent == _ROOT else "edges"] += len(children)
        for child in children:
            inv.link(parent, [child])


def read_cabal(inv, doc, *, roots=None, packages=None):
    """Keep anonymous counts until both the roots and public units have been approved."""
    _require(type(doc) is dict)
    counts = dict(units=0, pre_existing=0, local=0, approved=0, other=0, roots=0, edges=0, direct=0,
                  missing_edges=0, setup=0, tools=0)
    units = _units(doc.get("install-plan"), counts)
    if packages is None:
        _require(roots is None)
        inv.reasons.add("cabal_registry_unapproved")
    else:
        selected = _selection(units, roots, packages)
        _links(inv, units, selected, roots, counts)
        counts.update(approved=len(selected), roots=len(roots))
    counts["other"] = counts["units"] - counts["local"] - counts["pre_existing"] - counts["approved"]
    inv.reasons.add("cabal_installation_unverified")
    if counts["pre_existing"]:
        inv.reasons.add("cabal_pre_existing")
    if counts["other"] or counts["local"] > counts["roots"]:
        inv.reasons.add("cabal_unverified_unit")
    if counts["missing_edges"]:
        inv.reasons.add("cabal_missing_dependency")
    return counts
