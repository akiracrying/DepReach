"""Validate a Conan 2 cache selection against a lock and independent public recipe approval."""
from collections import deque
from decimal import Decimal
import hashlib
import json
import re

from packageurl import PackageURL

from scripts.build_calls import require
from scripts.osv import conan_coordinate
from scripts.polyglot import _ROOT


_MAX_PACKAGES = 10_000
_MAX_EDGES = 50_000
_MAX_DEPTH = 64
_LOCK_KEYS = {"version", "requires", "build_requires", "python_requires", "config_requires", "overrides"}
_GRAPH_KEYS = {"nodes", "root", "overrides", "resolved_ranges", "replaced_requires", "error"}
_TRAITS = {"visible", "headers", "run", "libs"}
_OPTIONAL_TRAITS = {"transitive_headers", "transitive_libs"}
_EDGE_KEYS = _TRAITS | _OPTIONAL_TRAITS | {
    "ref", "require", "direct", "build", "test", "skip", "force", "package_id_mode",
}


def _locked(lock, public_recipes):
    require(type(lock) is dict and lock["version"] == "0.5" and lock.keys() <= _LOCK_KEYS
            and lock.get("python_requires", []) == [] and lock.get("config_requires", []) == []
            and lock.get("overrides", {}) == {})
    require(type(public_recipes) is list and 0 < len(public_recipes) <= _MAX_PACKAGES
            and all(type(ref) is str and len(ref) <= 234 for ref in public_recipes)
            and len(set(public_recipes)) == len(public_recipes))
    selected = {}
    for context, key in (("host", "requires"), ("build", "build_requires")):
        pins = lock.get(key, [])
        require(type(pins) is list and len(pins) <= _MAX_PACKAGES)
        for pin in pins:
            require(type(pin) is str and len(pin) <= 275)
            ref, sep, timestamp = pin.partition("%")
            require((context, ref) not in selected)
            if sep:
                require(re.fullmatch(r"[0-9]{1,16}(?:\.[0-9]{1,16})?", timestamp))
            selected[context, ref] = Decimal(timestamp) if sep else None
    require({ref for _, ref in selected} == set(public_recipes))
    return selected


def _digest(value, length):
    require(type(value) is str and len(value) == length and value.strip("0")
            and re.fullmatch(r"[0-9a-f]+", value))
    return value


def _configuration(node):
    # Settings and options can contain absolute paths or private names.
    data = {key: node[key] for key in ("settings", "options")}
    for fields in data.values():
        require(type(fields) is dict and len(fields) <= 1024)
        for key, value in fields.items():
            require(type(key) is str and 0 < len(key) <= 256 and key.isprintable()
                    and type(value) is str and len(value) <= 4096 and value.isprintable())
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def _instance(key, node, pins):
    require(node["recipe"] == node["binary"] == "Cache"
            and node.get("user") is None and node.get("channel") is None)
    name, version, context = node["name"], node["version"], node["context"]
    require(type(name) is str and type(version) is str and 0 < len(name) <= 100 and 0 < len(version) <= 100)
    pkg = PackageURL(type="conan", name=name, version=version)
    require(pkg.name == name and pkg.version == version and conan_coordinate(pkg))
    revision = _digest(node["rrev"], 32)
    ref = f"{name}/{version}#{revision}"
    require(node["ref"] == ref)
    timestamp = pins[context, ref]
    observed = node.get("rrev_timestamp")
    if observed is not None:
        require(type(observed) in (float, int) and 0 <= observed < 10**16
                and (timestamp is None or Decimal(str(observed)) == timestamp))
    return {"ref": "conan:" + key, "name": name, "version": version, "context": context,
            "recipe_revision": revision, "package_id": _digest(node["package_id"], 40),
            "package_revision": _digest(node["prev"], 32), "configuration_sha256": _configuration(node)}


def _packages(nodes, pins):
    require(type(nodes) is dict and 1 < len(nodes) <= _MAX_PACKAGES + 1 and "0" in nodes)
    packages, identities, binaries = {}, {}, {}
    for key, node in nodes.items():
        require(type(key) is str and re.fullmatch(r"0|[1-9][0-9]{0,8}", key)
                and type(node) is dict and node["id"] == key and node["context"] in ("host", "build")
                and node["test"] is False and node["invalid_build"] is False and node["info_invalid"] is None
                and node.get("vendor", False) is False
                and node.get("python_requires") in (None, {}) and node.get("system_requires", {}) == {})
        if key == "0":
            require(node["recipe"] in ("Consumer", "Cli") and node["ref"] == "conanfile"
                    and node["context"] == "host"
                    and all(node.get(field) is None for field in
                            ("name", "version", "user", "channel", "binary", "package_id", "rrev", "prev")))
            _configuration(node)
            continue
        item = _instance(key, node, pins)
        # Multiple competing versions within the same context need visibility semantics.
        identity = (item["context"], item["name"])
        require(identity not in identities)
        identities[identity] = node["ref"]
        # One cache binary cannot have two observed package revisions in a single selection.
        binary = (node["ref"], item["package_id"])
        require(binaries.setdefault(binary, item["package_revision"]) == item["package_revision"])
        packages[key] = item
    require({(context, ref) for (context, _), ref in identities.items()} == pins.keys())
    return packages


def _edges(nodes, packages):
    children = {key: [] for key in nodes}
    indegree = dict.fromkeys(nodes, 0)
    indirect = []
    remaining = _MAX_EDGES
    for parent, node in nodes.items():
        dependencies = node["dependencies"]
        require(type(dependencies) is dict and len(dependencies) <= remaining)
        remaining -= len(dependencies)
        for child, edge in dependencies.items():
            require(child != parent and child in packages and type(edge) is dict
                    and edge.keys() <= _EDGE_KEYS
                    and all(type(edge[k]) is bool for k in _TRAITS.intersection(edge))
                    and all(edge.get(k) is None or type(edge[k]) is bool for k in _OPTIONAL_TRAITS)
                    and (edge.get("package_id_mode") is None or type(edge["package_id_mode"]) is str)
                    and type(edge["build"]) is bool and type(edge["direct"]) is bool
                    and edge["test"] is False and edge["skip"] is False and edge["force"] is False)
            target = packages[child]
            context = "build" if edge["build"] else node["context"]
            require(target["context"] == context
                    and edge["ref"] == edge["require"] == f'{target["name"]}/{target["version"]}')
            if edge["direct"]:
                children[parent].append(child)
                indegree[child] += 1
            else:
                indirect.append((parent, child))

    # Visit only the root. Cycles, unreachable packages and excess depth invalidate the selection.
    pending, order, depths = deque(["0"]), [], {"0": 0}
    while pending:
        parent = pending.popleft()
        order.append(parent)
        for child in children[parent]:
            depths[child] = max(depths.get(child, 0), depths[parent] + 1)
            require(depths[child] <= _MAX_DEPTH)
            indegree[child] -= 1
            if indegree[child] == 0:
                pending.append(child)
    require(len(order) == len(nodes))

    if indirect:
        # Conan also serializes propagated requirements. Verify their ancestry with bounded
        # bitsets (one bit per node), then discard them to avoid inventing shorter paths.
        index = {key: bit for bit, key in enumerate(order)}
        closure = {}
        for parent in reversed(order):
            mask = 0
            for child in children[parent]:
                mask |= closure[child] | (1 << index[child])
            closure[parent] = mask
        for parent, child in indirect:
            require(closure[parent] & (1 << index[child]))

    refs = {key: item["ref"] for key, item in packages.items()}
    refs["0"] = _ROOT
    return [{"from": refs[parent], "to": refs[child]} for parent in sorted(nodes, key=refs.get)
            for child in sorted(children[parent], key=refs.get)]


def select(lock: dict, export: dict, public_recipes: list[str]) -> dict:
    """Return one verified package graph, without locations, credentials or raw configuration."""
    try:
        pins = _locked(lock, public_recipes)
        require(type(export) is dict and export.keys() == {"graph"})
        graph = export["graph"]
        require(type(graph) is dict and graph.keys() == _GRAPH_KEYS and graph["root"] == {"0": "None"}
                and graph["error"] is None and graph["overrides"] == graph["resolved_ranges"]
                == graph["replaced_requires"] == {})
        packages = _packages(graph["nodes"], pins)
        return {"packages": [packages[key] for key in sorted(packages)],
                "edges": _edges(graph["nodes"], packages)}
    except (ValueError, KeyError, TypeError, OverflowError):
        raise ValueError("Invalid Conan package selection") from None
