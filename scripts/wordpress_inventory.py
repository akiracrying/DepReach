"""Project an inert site export onto explicitly approved WordPress.org extensions."""
import json
import re
from typing import NamedTuple

from scripts import wordpress_version
from scripts.build_calls import require
from scripts.go_graph import _cyclic
from scripts.polyglot import _ROOT, _invalid_constant, _unique
from scripts.review_catalog import _exact, _text


MAX_EXTENSIONS = 2048
MAX_REQUIREMENTS = 8192
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?")
_STATUS = {"plugin": ("active", "inactive", "active-network"), "theme": ("active", "inactive", "parent")}


class Extension(NamedTuple):
    version: str
    status: str
    requires: tuple[str, ...]
    root: bool = False
    missing: int = 0


def valid_status(kind, status):
    return type(kind) is str and kind in _STATUS and status in _STATUS[kind]


def _slug(name):
    return _text(name, 128, _SLUG) and ".." not in name


def _themes(entries, other):
    """WordPress permits one active theme, optionally with one parent."""
    themes = {name: ext for (kind, name), ext in entries.items() if kind == "theme"}
    active = [ext for ext in themes.values() if ext.status == "active"]
    parents = [name for name, ext in themes.items() if ext.status == "parent"]
    require(len(active) <= 1 and len(parents) <= 1)
    for ext in themes.values():
        require(len(ext.requires) + ext.missing <= 1)
        if ext.status == "parent":
            require(not ext.requires and not ext.missing)
        for name in ext.requires:
            if name in themes:
                require(not themes[name].requires and not themes[name].missing)
                if ext.status == "active":
                    require(themes[name].status == "parent")
    if parents:
        # The active child can have been withheld from the public projection.
        require(active[0].requires == tuple(parents) if active else other > 0)


def _records(text):
    require(type(text) is str and len(text) <= 16 << 20 and text.count("[") + text.count("{") <= 50_000
            and text.count(",") <= 100_000)
    try:
        data = json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_constant,
                          parse_float=_invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid WordPress inventory") from None
    require(_exact(data, {"schema", "extensions"}) and type(data["schema"]) is int and data["schema"] == 1
            and type(data["extensions"]) is list and len(data["extensions"]) <= MAX_EXTENSIONS)
    entries, remaining = {}, MAX_REQUIREMENTS
    for row in data["extensions"]:
        require(_exact(row, {"kind", "slug", "version", "status", "requires"}))
        kind, slug, dependencies = row["kind"], row["slug"], row["requires"]
        require(valid_status(kind, row["status"]) and _slug(slug) and (kind, slug) not in entries
                and _text(row["version"], 256) and type(dependencies) is list and len(dependencies) <= remaining
                and all(_slug(name) and name != slug for name in dependencies)
                and len(set(dependencies)) == len(dependencies))
        remaining -= len(dependencies)
        entries[kind, slug] = Extension(row["version"], row["status"], tuple(sorted(dependencies)))
    _themes(entries, 0)
    return entries


def read(text, packages=None):
    """Withhold unapproved identities even as the target of an approved declaration."""
    entries = _records(text)
    if packages is None:
        return len(entries), {}
    require(type(packages) is list and 0 < len(packages) <= len(entries))
    selected = {}
    for item in packages:
        require(_exact(item, {"kind", "slug", "version", "origin", "root"}))
        kind, name = item["kind"], item["slug"]
        wordpress_version.package(kind, name, item["version"])
        require((kind, name) in entries and (kind, name) not in selected and type(item["root"]) is bool
                and item["origin"] == f"https://wordpress.org/{kind}s/{name}/"
                and entries[kind, name].version == item["version"])
        selected[kind, name] = entries[kind, name]._replace(root=item["root"])
    for (kind, name), ext in selected.items():
        links = tuple(child for child in ext.requires if (kind, child) in selected)
        selected[kind, name] = ext._replace(requires=links, missing=len(ext.requires) - len(links))
    return len(entries), selected


def project(inv, records, selected):
    """Construct the same canonical graph and coverage for live and replayed selections."""
    other = records - len(selected)
    require(other >= 0)
    _themes(selected, other)
    counts = dict(records=records, approved=len(selected), other=other, plugins=0, themes=0, inactive=0,
                  roots=0, requirements=0, edges=0, missing=0, unrooted=0)
    refs = {}
    for (kind, name), ext in sorted(selected.items()):
        pkg = wordpress_version.package(kind, name, ext.version)
        ref = inv.add(pkg, kind=kind, status=ext.status, root=str(ext.root).lower(), missing=str(ext.missing))
        refs[kind, name] = ref
        counts[kind + "s"] += 1
        counts["inactive"] += ext.status == "inactive"
        if ext.root:
            inv.link(_ROOT, [ref])
            counts["roots"] += 1
    for (kind, name), ext in selected.items():
        counts["requirements"] += len(ext.requires) + ext.missing
        require(counts["requirements"] <= MAX_REQUIREMENTS)
        counts["missing"] += ext.missing
        counts["edges"] += len(ext.requires)
        for child in ext.requires:
            inv.link(refs[kind, name], [refs[kind, child]])
    pending = list(inv.edges.get(_ROOT, ()))
    visited = set()
    while pending:
        ref = pending.pop()
        if ref not in visited:
            visited.add(ref)
            pending.extend(inv.edges.get(ref, ()))
    counts["unrooted"] = len(selected) - len(visited)
    inv.reasons.update(("wordpress_runtime_unverified", "wordpress_resolution_unverified"))
    if not selected:
        inv.reasons.add("wordpress_registry_unapproved")
    if _cyclic({ref: inv.edges.get(ref, ()) for ref in refs.values()}):
        inv.reasons.add("wordpress_dependency_cycle")
    for field, reason in (("other", "wordpress_unverified_extension"), ("unrooted", "wordpress_unrooted_extension"),
                          ("missing", "wordpress_missing_dependency")):
        if counts[field]:
            inv.reasons.add(reason)
    return counts
