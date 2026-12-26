"""Join one externally selected Cargo graph to the unchanged lock inventory."""
from collections import Counter, defaultdict, deque
import re

from scripts import polyglot
from scripts.build_calls import require
from scripts.review_catalog import _text


_ROOT = polyglot._ROOT
_TARGET = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*|cfg\([A-Za-z0-9_ .="+(),-]+\)')
_KINDS = {None: "normal", "build": "build", "dev": "dev"}
_MAX_PACKAGES = 20_000
_MAX_EDGES = 100_000


def _rows(items, limit):
    require(isinstance(items, list) and len(items) <= limit and all(isinstance(row, dict) for row in items))
    return items


def _coordinate(row):
    require({"name", "version", "source"} <= row.keys())
    name, version, source = row["name"], row["version"], row["source"]
    require(_text(name, 128) and _text(version, 256) and (source is None or _text(source, 128)))
    return name, version, source


def _locked(lock, bom):
    # Reuse the lock reader's disambiguation rules for bare names, versions
    # and source-qualified edges. Never infer edges from the component list.
    packages = _rows(lock.get("package"), _MAX_PACKAGES)
    inventory = polyglot._Inventory("cargo", include_dev=True)
    polyglot._cargo(inventory, lock)
    require(inventory.reasons == {"cargo_features_and_target_unknown"})
    projected = inventory.export(b"")
    require(all(bom.get(field) == projected[field] for field in ("metadata", "components", "dependencies")))
    refs, purls = {}, {}
    components = iter(inventory.components)
    for package in packages:
        identity = _coordinate({"source": None, **package})
        if identity[2] is None:
            refs[identity] = _ROOT
        else:
            component = next(components)
            ref = component["bom-ref"]
            refs[identity] = ref
            purls[ref] = component["purl"]
        require(len(package.get("dependencies", [])) == len(inventory.edges[refs[identity]]))
    require(len(purls) == len(set(purls.values())) and sum(map(len, inventory.edges.values())) <= _MAX_EDGES)
    return refs, purls, inventory.edges


def _bindings(metadata, locked):
    require(type(metadata.get("version")) is int and metadata["version"] == 1)
    resolve = metadata.get("resolve")
    require(isinstance(resolve, dict))
    root = resolve.get("root")
    require(_text(root, 4096) and metadata.get("workspace_members") == [root])
    refs, seen, declared = {}, set(), {}
    for row in _rows(metadata.get("packages"), _MAX_PACKAGES):
        key, identity = row.get("id"), _coordinate(row)
        require(_text(key, 4096) and key not in refs and identity in locked and identity not in seen)
        refs[key] = locked[identity]
        if "features" in row:
            require(isinstance(row["features"], dict))
            declared[key] = row["features"]
        seen.add(identity)
    require(refs.get(root) == _ROOT)
    return refs, resolve, declared


def _features(items):
    require(isinstance(items, list) and len(items) <= 4096)
    for label in items:
        require(_text(label, 256) and label[0] not in ".+-"
                and ("_" + re.sub(r"[.+-]", "_", label)).isidentifier())
    require(len(set(items)) == len(items))
    return sorted(items)


def _outgoing(node, refs, allowed):
    dependencies = node.get("dependencies")
    require(isinstance(dependencies, list) and len(dependencies) <= _MAX_PACKAGES
            and all(_text(key, 4096) and key in refs for key in dependencies))
    require(len(dependencies) == len(set(dependencies)))
    edges, aliases = set(), {}
    for dep in _rows(node.get("deps"), _MAX_EDGES):
        key, alias = dep.get("pkg"), dep.get("name")
        require(_text(key, 4096) and key in refs and refs[key] in allowed and refs[key] != _ROOT)
        require(_text(alias, 128) and alias.isidentifier() and alias != "_")
        kinds = _rows(dep.get("dep_kinds"), 1024)
        require(kinds)
        for descriptor in kinds:
            require({"kind", "target"} <= descriptor.keys())
            kind, target = descriptor["kind"], descriptor["target"]
            require(kind is None or kind in ("dev", "build"))
            require(target is None or _text(target, 1024, _TARGET))
            kind = _KINDS[kind]
            require(aliases.setdefault((alias, kind), key) == key)
            edge = refs[key], alias, kind, target
            require(edge not in edges)
            edges.add(edge)
    require({refs[key] for key in dependencies} == {edge[0] for edge in edges})
    return sorted(edges, key=lambda e: (*e[:3], e[3] or ""))


def _selection(outgoing):
    # A test-only path stays test-only through build helpers. A crate can
    # independently occur on several kinds of path.
    scopes = defaultdict(set)
    scopes[_ROOT].add("normal")
    incoming = Counter(edge[0] for edges in outgoing.values() for edge in edges)
    pending = deque(ref for ref in outgoing if not incoming[ref])
    while pending:
        parent = pending.popleft()
        # Cargo can retain several declared kinds for a selected parent/child
        # pair, even a Windows-only normal edge beside a Linux dev route.
        # A filtered export establishes selection of the pair, but does not
        # tell us which of its conditional kinds applies.
        kinds = defaultdict(set)
        for child, _, kind, _ in outgoing[parent]:
            kinds[child].add(kind)
        for child, _, kind, target in outgoing[parent]:
            ambiguous = target is not None and len(kinds[child]) > 1
            for scope in scopes.get(parent, ()):
                if ambiguous or scope == "unknown":
                    scopes[child].add("unknown")
                elif "dev" in (scope, kind):
                    scopes[child].add("dev")
                elif "build" in (scope, kind):
                    scopes[child].add("build")
                else:
                    scopes[child].add("normal")
            incoming[child] -= 1
            if not incoming[child]:
                pending.append(child)
    require(not any(incoming.values()))
    del scopes[_ROOT]
    return scopes


def select(metadata, lock, bom):
    """Return only root-connected selections. Keep opaque package IDs private."""
    require(all(isinstance(doc, dict) for doc in (metadata, lock, bom)))
    locked, purls, allowed = _locked(lock, bom)
    refs, resolve, declared = _bindings(metadata, locked)
    features, outgoing = {}, {}
    remaining = _MAX_EDGES
    for node in _rows(resolve.get("nodes"), _MAX_PACKAGES):
        key = node.get("id")
        require(_text(key, 4096) and key in refs and refs[key] not in outgoing)
        ref = refs[key]
        features[ref] = _features(node.get("features"))
        if key in declared:
            require(all(label in declared[key] for label in features[ref]))
        outgoing[ref] = _outgoing(node, refs, allowed[ref])
        remaining -= len(outgoing[ref])
        require(remaining >= 0)
    require(set(outgoing) == set(refs.values()))
    scopes = _selection(outgoing)
    name, version, _ = next(identity for identity, ref in locked.items() if ref == _ROOT)
    return {
        "root": {"name": name, "version": version, "features": features[_ROOT]},
        "packages": [{"ref": ref, "purl": purls[ref], "features": features[ref], "scopes": sorted(scopes[ref])}
                     for ref in sorted(scopes)],
        "edges": [{"from": parent, "to": ref, "alias": alias, "kind": kind, "target": target}
                  for parent in [_ROOT, *sorted(scopes)] for ref, alias, kind, target in outgoing[parent]],
    }
