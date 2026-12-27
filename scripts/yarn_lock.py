"""Static Yarn Classic and Berry inventories. Never follow a locator or workspace.

One node represents one lock entry, including all its grouped descriptors.
These are resolutions, not evidence of physical installations or virtual peers.
"""
import hashlib
import json
import os
import re
import stat
from collections import deque
from pathlib import Path

import yaml
from packageurl import PackageURL

from scripts.npm_constraints import _alias, satisfies
from scripts.npm_inventory import VERSION
from scripts.pnpm_lock import _LockLoader, _NAME
from scripts.polyglot import _Inventory, _ROOT, _invalid_constant, _object, _unique


_MAX_BYTES = 16 * 1024 * 1024
_MAX_NODES = 250_000
_MAX_EDGES = 100_000
_MAX_DEPTH = 48
_MAX_GRAPH_DEPTH = 256
_DESCRIPTOR = re.compile(r"(" + _NAME.pattern + r")@(.+)")
_TOKEN = re.compile(r'[^\s,"\\]+')
_GROUPS = ("dependencies", "optionalDependencies", "devDependencies")
_LOCAL = ("file:", "link:", "workspace:", "portal:", "./", "../", "/", "patch:")


def _read(path):
    for location in (*reversed(path.absolute().parents), path.absolute()):
        info = location.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Refusing linked Yarn inventory")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _MAX_BYTES:
        raise ValueError("Expected an unlinked regular Yarn input within the size limit")
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Yarn input changed before read")
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("Yarn input size limit exceeded")
    return raw


def _bounded(data):
    count = 0
    pending = [(data, 0)]
    while pending:
        item, depth = pending.pop()
        count += 1
        children = len(item) if isinstance(item, (list, dict)) else 0
        if count + len(pending) + children > _MAX_NODES or depth > _MAX_DEPTH:
            raise ValueError("Yarn document node or depth limit exceeded")
        if isinstance(item, dict):
            pending.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            pending.extend((v, depth + 1) for v in item)
    return data


def _classic_tokens(line, separator):
    """Classic quotes individual descriptors, not the combined mapping key."""
    cursor, decoder = 0, json.JSONDecoder()
    while cursor < len(line):
        if line[cursor] == '"':
            token, cursor = decoder.raw_decode(line, cursor)
        else:
            match = _TOKEN.match(line, cursor)
            if not match or line[cursor] in "&*!":
                raise ValueError("Invalid Yarn Classic token")
            token, cursor = match[0], match.end()
        if not token or not token.isprintable():
            raise ValueError("Invalid Yarn Classic scalar")
        yield token
        if cursor == len(line):
            return
        if line[cursor] != separator:
            raise ValueError("Invalid Yarn Classic separator")
        cursor += 1
        while cursor < len(line) and line[cursor] == " ":
            cursor += 1
        if cursor == len(line):
            raise ValueError("Missing Yarn Classic token")


def _classic(text):
    entries, row, group = {}, None, None
    fields = 0
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields += 1
        if fields > _MAX_NODES:
            raise ValueError("Yarn Classic node limit exceeded")
        if len(line) > 8192 or "\t" in line:
            raise ValueError("Invalid Yarn Classic indentation or scalar limit")
        value = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if not indent and value.endswith(":"):
            key = tuple(_classic_tokens(value[:-1], ","))
            if not key or key in entries:
                raise ValueError("Invalid or duplicate Yarn Classic entry")
            row, group = {}, None
            entries[key] = row
            continue
        if row is None or indent not in (2, 4):
            raise ValueError("Invalid Yarn Classic nesting")
        if indent == 2:
            group = None
            if value.endswith(":"):
                name = value[:-1]
                if name in row or name not in (*_GROUPS, "peerDependencies"):
                    raise ValueError("Invalid or duplicate Yarn Classic group")
                row[name] = group = {}
                continue
        target = row if indent == 2 else group
        key, field = _classic_tokens(value, " ")
        if target is None or key in target:
            raise ValueError("Invalid or duplicate Yarn Classic key")
        target[key] = field
    return "1", _bounded(entries)


def _parse(raw):
    text = raw.decode("utf-8-sig")
    if re.search(r"^# yarn lockfile v1[ \t]*\r?$", text, re.MULTILINE):
        return _classic(text)
    try:
        # Shared BaseLoader rejects tags, anchors, aliases, merges, duplicate
        # and non-scalar keys, and enforces limits before constructing values.
        data = _object(yaml.load(text, Loader=_LockLoader))
    except (yaml.YAMLError, ValueError, RecursionError):
        raise ValueError("Invalid Yarn YAML or parser limit exceeded") from None
    version = _object(data.pop("__metadata", None)).get("version")
    if not isinstance(version, str) or version not in {"4", "5", "6", "7", "8", "9", "10"}:
        raise ValueError("Unsupported Yarn lockfile version")
    entries = {}
    for key, row in _bounded(data).items():
        descriptors = tuple(part.strip() for part in key.split(","))
        if descriptors in entries:
            raise ValueError("Duplicate Yarn descriptor group")
        entries[descriptors] = _object(row)
    return version, entries


def _specifier(name, spec):
    """Normalize Berry's default npm: prefix, retaining aliases and exact ranges."""
    if not isinstance(spec, str) or not spec or len(spec) > 4096 or not _NAME.fullmatch(name):
        raise ValueError("Invalid Yarn dependency declaration")
    if spec.startswith("npm:") and "@" in spec[5:]:
        actual, constraint = _alias(name, spec)
    else:
        actual, constraint = name, spec.removeprefix("npm:")
    if not actual or not _NAME.fullmatch(actual) or not constraint or re.search(r"[:/\\#%]", constraint):
        return None
    return name, actual, constraint


def _registry(inv, row, actual, classic):
    version = row.get("version")
    if not isinstance(version, str) or len(version) > 256 or not VERSION.fullmatch(version):
        inv.reasons.add("yarn_exact_version_missing")
        return None
    if (row.get("name", actual) != actual or row.get("linkType", "hard") != "hard"
            or ("resolution" if classic else "resolved") in row):
        inv.reasons.add("yarn_source_unmodeled")
        return None
    if classic:
        resolved = row.get("resolved")
        if resolved is None:
            inv.reasons.add("yarn_source_unspecified")
        else:
            short = actual.rsplit("/", 1)[-1]
            urls = {f"https://{host}/{name}/-/{short}-{version}.tgz"
                    for host in ("registry.yarnpkg.com", "registry.npmjs.org")
                    for name in (actual, actual.replace("/", "%2f"), actual.replace("/", "%2F"))}
            if not isinstance(resolved, str) or resolved.partition("#")[0] not in urls:
                inv.reasons.add("yarn_source_unmodeled")
                return None
    elif row.get("resolution") != f"{actual}@npm:{version}":
        inv.reasons.add("yarn_resolution_mismatch")
        return None
    return version


def reference(name, version, descriptors):
    identity = [name, version, sorted(descriptors)]
    return "depreach:yarn:" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def input_digest(lock_digest, project_digest):
    return hashlib.sha256((lock_digest + project_digest).encode()).hexdigest()


def _index(inv, entries, classic):
    nodes, index, workspaces, seen = {}, {}, {}, set()
    for descriptors, row in entries.items():
        keys = set()
        for descriptor in descriptors:
            if descriptor in seen:
                raise ValueError("Duplicate Yarn descriptor")
            seen.add(descriptor)
            if len(seen) > _MAX_NODES:
                raise ValueError("Yarn descriptor limit exceeded")
            match = _DESCRIPTOR.fullmatch(descriptor)
            if not match:
                raise ValueError("Invalid Yarn descriptor")
            keys.add(_specifier(*match.groups()))
        # Reserve even unmodeled entries. A different locator for the same
        # normalized descriptor prevents a safe edge to a registry package.
        unique = {key for key in keys if key and key not in index}
        for key in keys - {None}:
            if key in index:
                inv.reasons.add("ambiguous_dependency")
            index[key] = None
        resolution = row.get("resolution")
        if not classic and isinstance(resolution, str) and "@workspace:" in resolution:
            name, _, location = resolution.partition("@workspace:")
            if (not _NAME.fullmatch(name) or resolution not in descriptors or location in workspaces
                    or (location != "." and not all(re.fullmatch(r"[A-Za-z0-9_@.-]+", part)
                                                    and part not in (".", "..") for part in location.split("/")))):
                raise ValueError("Invalid or duplicate Yarn workspace")
            workspaces[location] = row
            continue
        if None in keys or len({key[1] for key in keys}) != 1:
            inv.reasons.add("yarn_non_registry_or_conflicting_descriptor")
            continue
        actual = next(iter(keys))[1]
        version = _registry(inv, row, actual, classic)
        if version is None:
            continue
        ref = reference(actual, version, descriptors)
        nodes[ref] = actual, version, row
        for key in unique:
            matches = satisfies(version, key[2])
            if matches is not True:
                inv.reasons.add("yarn_range_unsupported" if matches is None else "yarn_range_mismatch")
            else:
                index[key] = ref
    return nodes, index, workspaces


def _dependencies(inv, row, *, root=False):
    if row.get("peerDependencies"):
        inv.reasons.add("yarn_peers_unverified")
    if any(row.get(field) for field in ("conditions", "dependenciesMeta", "optionalDependencies",
                                       "bundledDependencies", "bundleDependencies", "os", "cpu", "libc")):
        inv.reasons.add("yarn_install_conditions_unverified")
    groups = _GROUPS if root and inv.include_dev else _GROUPS[:2]
    deps = {}
    for group in groups:
        for name, spec in _object(row.get(group, {})).items():
            key = _specifier(name, spec)
            if not key:
                inv.reasons.add("yarn_local_reference" if spec.startswith(_LOCAL) else "yarn_source_unmodeled")
            if name in deps and deps[name][1] != key:
                inv.reasons.add("ambiguous_dependency")
                deps[name] = group, None
            else:
                deps.setdefault(name, (group, key))
    return deps


def _roots(inv, manifest, workspaces, classic):
    roots = {}
    if manifest is not None:
        roots["."] = _dependencies(inv, manifest, root=True)
        if manifest.get("resolutions"):
            inv.reasons.add("yarn_overrides_unverified")
        if classic and manifest.get("workspaces"):
            inv.reasons.add("yarn_workspace_manifests_unavailable")
    elif classic:
        inv.reasons.add("yarn_manifest_missing")
    if not classic and "." not in workspaces:
        inv.reasons.add("yarn_workspace_root_missing")
    for path, row in sorted(workspaces.items()):
        locked = _dependencies(inv, row, root=True)
        if path != "." or manifest is None:
            roots[path] = locked
        else:
            declared = roots[path]
            if "name" in manifest and manifest["name"] != row["resolution"].partition("@workspace:")[0]:
                inv.reasons.add("yarn_manifest_mismatch")
                roots[path] = {}
                continue
            if inv.include_dev and set(locked) != set(declared):
                inv.reasons.add("yarn_manifest_mismatch")
            for name, (group, key) in declared.items():
                if name not in locked or locked[name][1] != key:
                    inv.reasons.add("yarn_manifest_mismatch")
                    declared[name] = group, None
    if manifest is not None and not (workspaces.keys() - {"."}) and not (classic and manifest.get("workspaces")):
        inv.reasons.discard("dev_scope_not_distinguishable")
    return roots


def read_yarn_lock(path: Path, *, include_dev=True):
    """Read the lock and only its adjacent package.json, when present."""
    path = Path(path)
    if path.name != "yarn.lock" or ".." in path.parts:
        raise ValueError("Expected yarn.lock inside the project")
    raw = _read(path)
    version, entries = _parse(raw)
    try:
        manifest_bytes = _read(path.with_name("package.json"))
    except FileNotFoundError:
        manifest_bytes = None
    manifest = None
    if manifest_bytes is not None:
        try:
            manifest = _bounded(_object(json.loads(manifest_bytes.decode("utf-8-sig"), object_pairs_hook=_unique,
                                                   parse_constant=_invalid_constant)))
        except RecursionError:
            raise ValueError("Yarn manifest nesting limit exceeded") from None
    edge_count = sum(len(_object(row.get(group, {}))) for row in [*entries.values(), manifest or {}]
                     for group in (*_GROUPS, "peerDependencies"))
    if edge_count > _MAX_EDGES:
        raise ValueError("Yarn edge limit exceeded")
    inv = _Inventory("yarn", include_dev)
    nodes, index, workspaces = _index(inv, entries, version == "1")
    roots = _roots(inv, manifest, workspaces, version == "1")
    pending, visited, origins = deque(), set(), []

    def connect(parent, key, depth):
        if not key:
            return None
        target = index.get(key)
        if not target:
            inv.reasons.add("missing_dependency" if key not in index else "unmodeled_dependency")
            return None
        inv.link(parent, [target])
        pending.append((target, depth))
        return target

    for location, deps in sorted(roots.items()):
        direct = []
        for name, (group, key) in sorted(deps.items()):
            target = connect(_ROOT, key, 1)
            if target:
                direct.append({"name": name, "kind": group, "ref": target})
        origins.append({"path": location, "dependencies": direct})

    def walk():
        while pending:
            ref, depth = pending.popleft()
            if ref in visited:
                continue
            if depth > _MAX_GRAPH_DEPTH:
                raise ValueError("Yarn dependency depth limit exceeded")
            visited.add(ref)
            name, version, row = nodes[ref]
            namespace, _, short = name.rpartition("/")
            inv.add(PackageURL(type="npm", namespace=namespace or None, name=short, version=version))
            inv.components[-1]["bom-ref"] = ref
            for _, key in _dependencies(inv, row).values():
                connect(ref, key, depth + 1)

    walk()
    if include_dev or "dev_scope_not_distinguishable" in inv.reasons:
        disconnected = nodes.keys() - visited
        if disconnected:
            inv.reasons.add("yarn_disconnected_entry")
            pending.extend((ref, 1) for ref in sorted(disconnected))
            walk()
    result = inv.export(raw)
    meta = result["depreach"]
    meta.update(importers=origins, lockfile_version=version, lockfile_sha256=meta["input_sha256"],
                manifest_sha256=None)
    if manifest_bytes is not None:
        meta["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        meta["input_sha256"] = input_digest(meta["lockfile_sha256"], meta["manifest_sha256"])
    return result
