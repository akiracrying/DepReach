"""Reconcile a single-root Dart package graph with its manifest, lock and public SBOM."""
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
import re

from semver import Version

from scripts import polyglot, pub_lock
from scripts.build_calls import require
from scripts.review_catalog import _exact, _text


_ROOT = polyglot._ROOT
_MAX_PACKAGES = pub_lock._MAX_PACKAGES
_MAX_EDGES = 50_000
_MAX_DEPTH = 64
_KIND = {"direct main": "direct", "direct dev": "dev", "transitive": "transitive"}
_FIELDS = {"name", "version", "kind", "source", "dependencies", "directDependencies"}


def _name(value):
    return _text(value, 256, pub_lock._NAME) and value not in pub_lock._RESERVED


def _version(value):
    return _text(value, 256) and value.isascii() and Version.is_valid(value)


def _names(values):
    require(type(values) is list and len(values) <= _MAX_PACKAGES and all(_name(v) for v in values))
    result = set(values)
    require(len(result) == len(values))
    return result


def _sdks(lock, deps):
    rows = deps["sdks"]
    require(type(rows) is list and 1 <= len(rows) <= 2)
    versions = {}
    for row in rows:
        require(_exact(row, {"name", "version"}) and row["name"] in ("Dart", "Flutter")
                and row["name"] not in versions and _version(row["version"]))
        versions[row["name"]] = row["version"]
    constraints = lock.get("sdks", {})
    require("Dart" in versions and type(constraints) is dict
            and constraints.keys() <= {name.lower() for name in versions}
            and all(_text(v, 1024) for v in constraints.values()))
    return [{"name": k, "version": v} for k, v in sorted(versions.items())]


def _connector(source, description, flutter):
    # Validate the source shape without opening paths or returning private coordinates.
    if source == "sdk":
        require(flutter and description == "flutter")
    elif source == "path":
        require(_exact(description, {"path", "relative"}) and _text(description["path"], 4096))
        relative = description["relative"]
        require(type(relative) is bool or relative in ("true", "false"))
        absolute = bool(re.match(r"^(?:[A-Za-z]:)?[/\\]", description["path"]))
        require((relative in (True, "true")) != absolute)
    else:
        require(source == "git" and type(description) is dict
                and {"url", "resolved-ref"} <= description.keys() <= {"url", "resolved-ref", "path", "ref"}
                and all(_text(value, 4096) for value in description.values())
                and re.fullmatch(r"[a-f0-9]{40}", description["resolved-ref"])
                and description["resolved-ref"] != "0" * 40)


def _declaration(name, spec, record):
    # Ranges are deliberately not evaluated. The lock and the export must
    # agree on the exact selection, including the origin of each direct edge.
    source, desc = record["source"], record["description"]
    if isinstance(spec, str):
        require(source == "hosted" and (spec == "" or _text(spec, 1024)))
        return
    require(type(spec) is dict and spec and spec.keys() <= {"version", source}
            and _text(spec.get("version", "any"), 1024) and (source == "hosted" or source in spec))
    if source == "hosted":
        hosted = spec.get("hosted", "https://pub.dev")
        if isinstance(hosted, dict):
            require(_exact(hosted, {"name", "url"}) and hosted["name"] == name)
            hosted = hosted["url"]
        require(_text(hosted, 128, pub_lock._PUBLIC))
    elif source == "git":
        git = spec["git"]
        if isinstance(git, str):
            git = {"url": git}
        require(type(git) is dict and "url" in git and git.keys() <= {"url", "ref", "path"}
                and git["url"] == desc["url"] and git.get("ref", "HEAD") == desc.get("ref", "HEAD")
                and git.get("path", ".") == desc.get("path", "."))
    elif source == "path":
        require(_text(spec["path"], 4096)
                and PurePosixPath(spec["path"].replace("\\", "/")) == PurePosixPath(desc["path"].replace("\\", "/")))
    else:
        require(source == "sdk" and spec["sdk"] == desc)


def _bind(lock, manifest, bom, flutter):
    records = lock["packages"]
    require(type(records) is dict and len(records) <= _MAX_PACKAGES and lock.keys() <= {"packages", "sdks"})
    require(not {"dependency_overrides", "workspace", "resolution"}.intersection(manifest))
    main, dev = manifest.get("dependencies", {}), manifest.get("dev_dependencies", {})
    require(type(main) is dict and type(dev) is dict and not main.keys() & dev.keys()
            and main.keys() | dev.keys() <= records.keys())
    inventory = polyglot._Inventory("pub", include_dev=True)
    connectors = Counter()
    packages = {}
    for name, row in records.items():
        require(_name(name) and _exact(row, {"source", "description", "dependency", "version"})
                and _version(row["version"]))
        kind = "direct main" if name in main else "direct dev" if name in dev else "transitive"
        require(row["dependency"] == kind)
        source = row["source"]
        if source == "hosted":
            pkg = pub_lock._coordinate(inventory, name, row)
            require(pkg is not None)
            ref = inventory.add(pkg, scope=pub_lock._SCOPES[kind])
            if kind != "transitive":
                inventory.link(_ROOT, [ref])
            packages[name] = {"ref": ref, "source": source, "purl": pkg.to_string()}
        else:
            _connector(source, row["description"], flutter)
            connectors[source] += 1
            packages[name] = {"ref": f"{source}:{connectors[source]}", "source": source}
        if kind != "transitive":
            _declaration(name, (main if name in main else dev)[name], row)
    projected = inventory.export(b"")
    require(all(bom.get(k) == projected[k] for k in ("metadata", "components", "dependencies")))
    return packages


def _edges(root, rows, packages, records, manifest):
    require(type(rows) is list and len(rows) == len(packages) + 1)
    edges, seen = [], set()
    for row in rows:
        require(type(row) is dict)
        name = row["name"]
        is_root = name == root
        fields = _FIELDS | ({"devDependencies"} if is_root else set())
        require(row.keys() in (fields, fields | {"dependencyConstraints"})
                and _name(name) and name not in seen and (is_root or name in packages))
        seen.add(name)
        direct = _names(row["directDependencies"])
        if is_root:
            ref, dev = _ROOT, _names(row["devDependencies"])
            require(row["kind"] == row["source"] == "root" and _version(row["version"])
                    and row["version"] == manifest.get("version", "0.0.0")
                    and direct == manifest.get("dependencies", {}).keys()
                    and dev == manifest.get("dev_dependencies", {}).keys())
        else:
            record = records[name]
            ref, dev = packages[name]["ref"], set()
            require(row["kind"] == _KIND[record["dependency"]]
                    and row["source"] == record["source"] and row["version"] == record["version"])
        children = _names(row["dependencies"])
        require(children == direct | dev and name not in children and children <= packages.keys()
                and len(edges) + len(children) <= _MAX_EDGES)
        if "dependencyConstraints" in row:
            constraints = row["dependencyConstraints"]
            require(type(constraints) is dict and constraints.keys() == children
                    and all(_text(v, 1024) for v in constraints.values()))
        for child in children:
            kind = ("dev" if child in dev else "main") if is_root else "dependency"
            edges.append({"from": ref, "to": packages[child]["ref"], "kind": kind})
    return sorted(edges, key=lambda e: (e["from"] != _ROOT, e["from"], e["to"]))


def paths(graph):
    """Keep a shortest predecessor for each selected installation and root scope."""
    previous, children, pending = {}, defaultdict(list), deque()
    for edge in graph["edges"]:
        if edge["from"] == _ROOT:
            pending.append((edge["to"], edge["kind"], _ROOT, 1))
        else:
            children[edge["from"]].append(edge["to"])
    while pending:
        ref, scope, parent, depth = pending.popleft()
        if (ref, scope) in previous:
            continue
        require(depth <= _MAX_DEPTH)
        previous[ref, scope] = parent
        pending.extend((child, scope, ref, depth + 1) for child in children[ref])
    return previous


def select(lock: dict, manifest: dict, deps: dict, bom: dict) -> dict:
    """Return a separate selection. Never promote lockfile completeness or expose private source names."""
    try:
        require(all(type(doc) is dict for doc in (lock, manifest, deps, bom)))
        fields = {"root", "packages", "sdks"}
        root = deps["root"]
        require(deps.keys() in (fields, fields | {"executables"}) and _name(root)
                and root == manifest["name"] and root not in lock["packages"])
        executables = deps.get("executables", [])
        require(type(executables) is list and len(executables) <= _MAX_PACKAGES
                and all(_text(item, 1024) for item in executables))
        sdks = _sdks(lock, deps)
        packages = _bind(lock, manifest, bom, any(s["name"] == "Flutter" for s in sdks))
        graph = {"sdks": sdks, "packages": sorted(packages.values(), key=lambda p: p["ref"]),
                 "edges": _edges(root, deps["packages"], packages, lock["packages"], manifest)}
        previous = paths(graph)
        for item in graph["packages"]:
            item["scopes"] = [s for s in ("dev", "main") if (item["ref"], s) in previous]
            require(item["scopes"])
        return graph
    except (ValueError, KeyError, TypeError):
        raise ValueError("Invalid Dart package selection") from None
