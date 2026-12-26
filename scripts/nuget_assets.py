"""Project NuGet v3 restore targets without consulting the build or the package cache."""
from collections import Counter, defaultdict, deque
import hashlib
import re

from packageurl import PackageURL


_MAX_TARGETS = 128
_MAX_NODES = 20_000
_MAX_EDGES = 100_000
_ID = re.compile(r"[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*")
_TFM = re.compile(r"(?=.*[0-9])[A-Za-z][A-Za-z0-9_]*(?:[.+-][A-Za-z0-9_]+)*"
                  r"|\.[A-Za-z]+,Version=v[0-9]+(?:\.[0-9]+){1,3}")
_RID = re.compile(r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*")
_NUMBER = r"(?:0|[1-9][0-9]{0,9})"
_BASE = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{0,3}}")
_PARTS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
_VERSION = re.compile(rf"({_NUMBER}(?:\.{_NUMBER}){{2,3}})(?:-{_PARTS})?(?:\+{_PARTS})?")


def valid_target(tfm, rid) -> bool:
    return bool(isinstance(tfm, str) and len(tfm) <= 128 and _TFM.fullmatch(tfm)
                and (rid is None or isinstance(rid, str) and len(rid) <= 128 and _RID.fullmatch(rid)))


def component_ref(target, name, version) -> str:
    """Keep distinct restore contexts while matching package identities case-insensitively."""
    identity = f"{target}/{name.lower()}/{version.lower()}".encode("ascii")
    return "depreach:nuget-assets:" + hashlib.sha256(identity).hexdigest()


def _require(condition):
    if not condition:
        raise ValueError("Invalid or oversized NuGet restore inventory")


def _object(value):
    _require(isinstance(value, dict))
    return value


def _text(value, limit):
    _require(isinstance(value, str) and 0 < len(value) <= limit and value.isprintable())
    return value


def _name(value):
    _require(_ID.fullmatch(_text(value, 100)))
    return value.lower()


def _numeric(value):
    if _BASE.fullmatch(value):
        parts = tuple(map(int, value.split(".")))
        if max(parts) <= 2147483647:
            return parts + (0,) * (4 - len(parts))
    return None


def _matches(version, spec):
    """NuGet bare versions are inclusive minima. Abstain on floating or complex ranges."""
    spec = spec.strip()
    if not spec:
        return None
    if spec.lower() in (version.lower(), f"[{version.lower()}]"):
        return True
    current = _numeric(version)
    if not current:
        return None
    if minimum := _numeric(spec):
        return current >= minimum
    if spec[0] not in "([" or spec[-1] not in ")]":
        return None
    low, comma, high = spec[1:-1].partition(",")
    low, high = low.strip(), high.strip()
    start, end = _numeric(low), _numeric(high)
    if not comma:
        if spec[0] == "[" and spec[-1] == "]" and start:
            return current == start
        return None
    if ((not low and not high) or (low and not start) or (high and not end)
            or (not low and spec[0] == "[") or (not high and spec[-1] == "]")):
        return None
    return ((not start or current > start or current == start and spec[0] == "[")
            and (not end or current < end or current == end and spec[-1] == "]"))


def _libraries(rows):
    """Index the exact restored coordinate. A dependency name alone cannot identify a library."""
    result = {}
    for label, item in rows.items():
        name, _, version = _text(label, 357).partition("/")
        match = _VERSION.fullmatch(_text(version, 256))
        _require(match and _numeric(match[1]) and not re.search(r"\.[xX](?:\.|-|$)", version))
        key = _name(name), version.lower()
        _require(key not in result)
        kind = _text(_object(item).get("type"), 64).lower()
        result[key] = (name, version, kind, item)
    return result


def _frameworks(data, reasons):
    project = _object(data.get("project"))
    # Project references may be recorded solely by local path. Never inspect
    # those names or infer registry coordinates from a project filename.
    restore = _object(_object(project.get("restore", {})).get("frameworks", {}))
    _require(len(restore) <= _MAX_TARGETS)
    if any(_object(_object(frame).get("projectReferences", {})) for frame in restore.values()):
        reasons.add("nuget_project_reference_unmodeled")
    frames = _object(project.get("frameworks"))
    _require(0 < len(frames) <= _MAX_TARGETS)
    result = {}
    for label, row in frames.items():
        _require(valid_target(label, None) and label.lower() not in result)
        result[label.lower()] = _object(_object(row).get("dependencies", {}))
    return result


def _restore_failed(data, reasons):
    logs = data.get("logs", [])
    _require(isinstance(logs, list) and len(logs) <= 10_000)
    for entry in logs:
        level = _text(_object(entry).get("level"), 32).lower()
        if level == "error":
            reasons.add("nuget_restore_error")
        elif level != "information":
            reasons.add("nuget_restore_warning")
    return "nuget_restore_error" in reasons


def _components(inv, target, packages, libraries):
    framework, _, rid = target.partition("/")
    props = {"framework": framework}
    if rid:
        props["rid"] = rid
    counts = Counter(name for name, _ in packages)
    refs = {}
    for key, (name, version, kind, _) in packages.items():
        library = libraries.get(key)
        if not library:
            inv.reasons.add("nuget_library_missing")
        elif library[2] != kind:
            inv.reasons.add("nuget_library_type_conflict")
            continue
        else:
            name, version = library[:2]
        if kind != "package":
            inv.reasons.add("nuget_non_package_target")
            continue
        ref = inv.add(PackageURL(type="nuget", name=name, version=version),
                      ref=component_ref(target, name, version), **props)
        if counts[key[0]] > 1:
            inv.reasons.add("nuget_ambiguous_package")
        elif library:
            refs[key[0]] = (ref, version)
    return refs


def _links(parent, dependencies, refs, edges, reasons, direct=False):
    names = Counter(_name(name) for name in dependencies)
    for name, spec in dependencies.items():
        key = name.lower()
        if direct:
            if _text(_object(spec).get("target"), 64).lower() != "package":
                reasons.add("nuget_non_package_dependency")
                continue
            spec = spec.get("version")
        _text(spec, 512)
        if names[key] != 1:
            reasons.add("nuget_ambiguous_dependency")
        elif key not in refs:
            reasons.add("nuget_missing_dependency")
        else:
            ref, version = refs[key]
            matched = _matches(version, spec)
            if matched is None:
                reasons.add("nuget_range_unsupported")
            elif not matched:
                reasons.add("nuget_range_mismatch")
            else:
                edges[parent].add(ref)


def _cyclic(edges):
    incoming = Counter(child for children in edges.values() for child in children)
    queue = deque(parent for parent in edges if not incoming[parent])
    while queue:
        for child in edges.get(queue.popleft(), ()):
            incoming[child] -= 1
            if not incoming[child]:
                queue.append(child)
    return any(incoming.values())


def _metrics(inv, root, targets):
    direct = inv.edges.get(root, ())
    depth = {ref: 1 for ref in direct}
    queue = deque(direct)
    while queue:
        parent = queue.popleft()
        for child in inv.edges.get(parent, ()):
            if child not in depth:
                depth[child] = 1 + depth[parent]
                queue.append(child)
    disconnected = len(inv.components) - len(depth)
    if disconnected:
        inv.reasons.add("nuget_disconnected_package")
    if max(depth.values(), default=0) > 64:
        inv.reasons.add("nuget_path_limit")
    return {"targets": targets, "nodes": len(inv.components), "direct": len(direct),
            "transitive": len(depth) - len(direct), "disconnected": disconnected}


def project(inv, data, root):
    """Follow PackageReference declarations and restored edges within each target only."""
    _require(type(_object(data).get("version")) is int and data["version"] == 3)
    targets, rows = _object(data.get("targets")), _object(data.get("libraries"))
    _require(0 < len(targets) <= _MAX_TARGETS and len(rows) <= _MAX_NODES)
    libraries, frameworks = _libraries(rows), _frameworks(data, inv.reasons)
    failed = _restore_failed(data, inv.reasons)
    seen, used, matched = set(), set(), set()
    nodes = requests = 0
    for target, entries in targets.items():
        tfm, slash, rid = _text(target, 257).partition("/")
        _require(target.lower() not in seen and valid_target(tfm, rid if slash else None))
        seen.add(target.lower())
        nodes += len(_object(entries))
        _require(nodes <= _MAX_NODES)
        packages = _libraries(entries)
        used.update(packages)
        refs = _components(inv, target, packages, libraries)
        edges = defaultdict(set)
        if tfm.lower() not in frameworks:
            inv.reasons.add("nuget_target_framework_unknown")
        else:
            matched.add(tfm.lower())
            roots = frameworks[tfm.lower()]
            requests += len(roots)
            _require(requests <= _MAX_EDGES)
            _links(root, roots, refs, edges, inv.reasons, direct=True)
        for (name, _), (_, _, _, row) in packages.items():
            children = _object(row.get("dependencies", {}))
            requests += len(children)
            _require(requests <= _MAX_EDGES)
            if name in refs:
                _links(refs[name][0], children, refs, edges, inv.reasons)
        if _cyclic(edges):
            inv.reasons.add("nuget_dependency_cycle")
        elif not failed:
            for parent, children in edges.items():
                inv.edges[parent].update(children)
    if frameworks.keys() - matched:
        inv.reasons.add("nuget_framework_target_missing")
    if libraries.keys() - used:
        inv.reasons.add("nuget_library_without_target")
    return _metrics(inv, root, len(targets))
