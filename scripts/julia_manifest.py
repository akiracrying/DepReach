"""Project required Julia edges between independently approved General releases."""
import re

from packageurl import PackageURL

from scripts.go_graph import _cyclic
from scripts.julia_version import key, valid_name, valid_uuid


GENERAL_UUID = "23338594-aafe-5451-b93e-139f81909106"
_GENERAL_URL = "https://github.com/JuliaRegistries/General"
_SHA1 = re.compile(r"[a-f0-9]{40}")
_FIELDS = {"uuid", "version", "git-tree-sha1", "registries", "deps", "weakdeps", "extensions", "pinned", "apps"}
GAPS = {"other": "julia_unverified_package", "weak": "julia_weak_dependencies",
        "extensions": "julia_extensions", "missing_roots": "julia_missing_root",
        "missing_edges": "julia_missing_dependency"}
REASONS = frozenset({"julia_installation_unverified", "julia_registry_unapproved", *GAPS.values()})


def _require(ok):
    if not ok:
        raise ValueError("Invalid Julia manifest, project, approval or parser limit exceeded")


def _name(value):
    # Unapproved names can be Unicode. Never include these strings in the inventory.
    return type(value) is str and 0 < len(value) <= 256 and value.isprintable()


def _hash(value):
    return type(value) is str and _SHA1.fullmatch(value) is not None


def _declarations(row, counts, remaining, *, project=False):
    for field in ("deps", "weakdeps"):
        deps = row.get(field, {})
        _require(type(deps) is dict or (not project and type(deps) is list))
        remaining -= len(deps)
        _require(remaining >= 0 and all(map(_name, deps)))
        if type(deps) is dict:
            _require(all(map(valid_uuid, deps.values())))
            if project:
                _require(len(deps) <= 10_000 and len(set(deps.values())) == len(deps))
        else:
            _require(len(set(deps)) == len(deps))
        if field == "weakdeps":
            counts["weak"] += len(deps)
    extensions = row.get("extensions", {})
    _require(type(extensions) is dict)
    counts["extensions"] += len(extensions)
    _require(counts["extensions"] <= 10_000)
    for name, triggers in extensions.items():
        if type(triggers) is str:
            triggers = [triggers]
        _require(_name(name) and type(triggers) is list and 0 < len(triggers) <= remaining)
        _require(all(map(_name, triggers)))
        remaining -= len(triggers)
    return remaining


def _registry(row, registries):
    if "registries" not in row:
        # Older manifests omit registry metadata. An independent approval is
        # required in every format, including manifests naming General.
        _require(not registries)
        return
    names = row["registries"]
    if type(names) is str:
        names = [names]
    _require(type(names) is list and len(names) == 1 and _name(names[0]))
    registry = registries.get(names[0])
    _require(type(registry) is dict and registry.keys() <= {"uuid", "url"}
             and registry.get("uuid") == GENERAL_UUID
             and registry.get("url", _GENERAL_URL) in (_GENERAL_URL, _GENERAL_URL + ".git"))


def _selected(packages, entries, project, registries):
    _require(type(packages) is list and 0 < len(packages) <= len(entries))
    _require(not project.keys() & {"manifest", "workspace", "overrides", "compat-overrides"})
    _require("uuid" not in project or valid_uuid(project["uuid"]))
    _require("name" not in project or _name(project["name"]))
    sources = project.get("sources", {})
    _require(type(sources) is dict and len(sources) <= 10_000)
    source_ids = set()
    for field in ("deps", "weakdeps", "extras"):
        ids = project.get(field, {})
        _require(type(ids) is dict and len(ids) <= 10_000 and all(map(valid_uuid, ids.values())))
        source_ids.update(uuid for alias, uuid in ids.items() if alias in sources)
    selected = {}
    for package in packages:
        _require(type(package) is dict and package.keys() == {"name", "uuid", "version", "git_tree_sha1"})
        name, uuid = package["name"], package["uuid"]
        _require(valid_name(name) and name not in selected and valid_uuid(uuid) and uuid in entries
                 and name not in sources and uuid not in source_ids
                 and project.get("name") != name and project.get("uuid") != uuid)
        key(package["version"])
        actual, row = entries[uuid]
        # An allowlist rules out path, repository, revision and other source overrides.
        _require(actual == name and row.keys() <= _FIELDS and type(row.get("pinned", False)) is bool
                 and row.get("version") == package["version"] and _hash(package["git_tree_sha1"])
                 and row.get("git-tree-sha1") == package["git_tree_sha1"])
        _registry(row, registries)
        selected[name] = row
    return selected


def _links(inv, groups, selected, project, counts):
    refs = {}
    for name in sorted(selected):
        row = selected[name]
        pkg = PackageURL(type="julia", name=name, version=row["version"], qualifiers={"uuid": row["uuid"]})
        refs[name] = inv.add(pkg, git_tree_sha1=row["git-tree-sha1"])
    for name, uuid in project.get("deps", {}).items():
        # Pkg strips identical weak pairs only when reading a project.
        # A manifest retains its explicit required and weak declarations.
        if project.get("weakdeps", {}).get(name) == uuid:
            continue
        if name in selected and selected[name]["uuid"] == uuid:
            inv.link("depreach:root", [refs[name]])
            counts["roots"] += 1
        else:
            counts["missing_roots"] += 1
    for name, row in selected.items():
        deps = row.get("deps", {})
        for child in deps:
            # Name-only references must be unambiguous over *all* manifest entries.
            if type(deps) is list:
                matched = child in selected and len(groups[child]) == 1
            else:
                matched = child in selected and deps[child] == selected[child]["uuid"]
            if not matched:
                counts["missing_edges"] += 1
                continue
            _require(name != child)
            inv.link(refs[name], [refs[child]])
            counts["edges"] += 1
    _require(not _cyclic({ref: inv.edges.get(ref, ()) for ref in refs.values()}))


def read_julia(inv, doc, *, project=None, packages=None):
    """Keep anonymous counts until the project and General coordinates are approved."""
    _require(type(doc) is dict and doc.get("manifest_format") in ("2.0", "2.0.0", "2.1", "2.1.0"))
    key(doc.get("julia_version"))
    _require("project_hash" not in doc or _hash(doc["project_hash"]))
    groups, registries = doc.get("deps", {}), doc.get("registries", {})
    _require(type(groups) is dict and type(registries) is dict and len(groups) <= 10_000)
    counts = dict(entries=0, approved=0, other=0, edges=0, missing_edges=0, weak=0, extensions=0,
                  roots=0, missing_roots=0)
    entries = {}
    remaining = 50_000
    for name, rows in groups.items():
        _require(_name(name) and type(rows) is list and 0 < len(rows) <= 10_000 - len(entries))
        for row in rows:
            _require(type(row) is dict and valid_uuid(row.get("uuid")) and row["uuid"] not in entries)
            entries[row["uuid"]] = (name, row)
            remaining = _declarations(row, counts, remaining)
    counts["entries"] = len(entries)
    inv.reasons.add("julia_installation_unverified")
    if packages is None:
        _require(project is None)
        inv.reasons.add("julia_registry_unapproved")
    else:
        _require(type(project) is dict and not doc.keys() & {"sources", "workspace", "registry", "overrides"})
        _declarations(project, counts, remaining, project=True)
        selected = _selected(packages, entries, project, registries)
        counts["approved"] = len(selected)
        _links(inv, groups, selected, project, counts)
    counts["other"] = len(entries) - counts["approved"]
    inv.reasons.update(reason for field, reason in GAPS.items() if counts[field])
    return counts
