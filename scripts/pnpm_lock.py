"""Read a pnpm v9 project document without consulting a registry.

Snapshot keys identify instances. Peer suffixes distinguish copies but do not
establish edges: only the importers and snapshot maps do that.
Only an explicit discovery allowlist enables a separate workspace proof.
"""
import hashlib
import re
import stat
from collections import deque
from pathlib import Path

import yaml
from packageurl import PackageURL

from scripts.npm_constraints import _alias, satisfies
from scripts.npm_inventory import VERSION
from scripts.polyglot import _Inventory, _ROOT


_MAX_BYTES = 16 * 1024 * 1024
_MAX_NODES = 250000
_MAX_DEPTH = 48
_NAME = re.compile(r"(?:@[A-Za-z0-9_~-][A-Za-z0-9_.~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9_.~-]*")
_GROUPS = ("dependencies", "optionalDependencies")


class _LockLoader(yaml.BaseLoader):
    """No implicit type coercion, construction hooks, complex keys, merges or aliases."""

    def __init__(self, stream):
        super().__init__(stream)
        self.node_count = self.depth = 0

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or event.anchor is not None or event.tag is not None:
            raise ValueError("pnpm YAML anchors, aliases and explicit tags are unsupported")
        self.node_count += 1
        self.depth += 1
        if self.node_count > _MAX_NODES or self.depth > _MAX_DEPTH:
            raise ValueError("pnpm YAML nesting or node limit exceeded")
        if isinstance(event, yaml.ScalarEvent) and len(event.value) > 8192:
            raise ValueError("pnpm YAML scalar limit exceeded")
        node = super().compose_node(parent, index)
        self.depth -= 1
        return node

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value in ("", "<<"):
                raise ValueError("Invalid pnpm mapping key")
            if key.value in keys:
                raise ValueError("Duplicate pnpm mapping key")
            keys.add(key.value)
        return super().construct_mapping(node, deep=deep)


def _mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Expected a mapping in pnpm lockfile")
    return value


def _read(path):
    if path.name != "pnpm-lock.yaml":
        raise ValueError("Expected pnpm-lock.yaml")
    for location in (*reversed(path.absolute().parents), path.absolute()):
        info = location.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Refusing linked pnpm inventory")
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
        raise ValueError("Expected a regular pnpm lockfile within the size limit")
    with path.open("rb") as stream:
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("pnpm lockfile exceeds size limit")
    try:
        loader = _LockLoader(raw.decode("utf-8-sig"))
        try:
            data = _mapping(loader.get_single_data())
        finally:
            loader.dispose()
    except (yaml.YAMLError, RecursionError, UnicodeError):
        raise ValueError("Invalid or unsupported pnpm YAML document") from None
    if data.get("lockfileVersion") != "9.0":
        raise ValueError("Expected a pnpm v9.0 lockfile")
    return raw, data, info


def _identity(key):
    """Parse only registry keys. Treat balanced peer suffixes as opaque identity."""
    base, _, suffix = key.partition("(")
    name, _, version = base.rpartition("@")
    if not _NAME.fullmatch(name) or not VERSION.fullmatch(version):
        return None
    if key != base:
        if not re.fullmatch(r"[a-zA-Z0-9_@./+()~-]+", suffix):
            return None
        depth = 1
        for character in suffix:
            if depth == 0 and character != "(":
                return None
            depth += (character == "(") - (character == ")")
            if depth > _MAX_DEPTH:
                return None
        if depth or "()" in key:
            return None
    return base, name, version


def _target(inv, name, value):
    if not _NAME.fullmatch(name) or not isinstance(value, str) or not value:
        raise ValueError("Invalid pnpm dependency reference")
    if value.startswith(("link:", "file:", "workspace:")):
        inv.reasons.add("pnpm_local_reference")
        return None
    # Aliases contain the actual package name before the version.
    key = value if "@" in value.partition("(")[0][1:] else f"{name}@{value}"
    if not _identity(key):
        inv.reasons.add("pnpm_non_registry_or_patched_reference")
        return None
    return key


def _check_range(inv, name, spec, key):
    if not isinstance(spec, str):
        inv.reasons.add("pnpm_specifier_unavailable")
        return
    declared, constraint = _alias(name, spec)
    _, actual, version = _identity(key)
    matches = satisfies(version, constraint)
    if matches is None:
        inv.reasons.add("pnpm_range_unsupported")
    elif not matches or declared != actual:
        inv.reasons.add("pnpm_declaration_mismatch")


def _importers(inv, importers):
    groups = _GROUPS + (("devDependencies",) if inv.include_dev else ())
    roots = {}
    if not importers:
        raise ValueError("Missing pnpm importers")
    for path, importer in sorted(importers.items()):
        if path != "." and not all(re.fullmatch(r"[A-Za-z0-9_@.-]+", part) and part not in (".", "..")
                                   for part in path.split("/")):
            raise ValueError("Invalid pnpm importer path")
        roots[path] = []
        if set(_mapping(importer)) - {*_GROUPS, "devDependencies"}:
            inv.reasons.add("pnpm_importer_metadata_unmodeled")
        for group in groups:
            for name, row in sorted(_mapping(importer.get(group, {})).items()):
                if group == "optionalDependencies":
                    inv.reasons.add("pnpm_optional_installation_unknown")
                spec = _mapping(row).get("specifier")
                key = _target(inv, name, row.get("version"))
                if key:
                    _check_range(inv, name, spec, key)
                    roots[path].append((name, group, key))
    return roots


def _component(inv, packages, key, declarations):
    parts = _identity(key)
    if not parts:
        inv.reasons.add("pnpm_non_registry_or_patched_snapshot")
        return None
    base, name, version = parts
    if base not in packages:
        inv.reasons.add("pnpm_package_metadata_missing")
    info = _mapping(packages.get(base, {}))
    resolution = _mapping(info.get("resolution", {}))
    if (info.get("name", name) != name or info.get("version", version) != version
            or set(resolution) - {"integrity", "revision", "tarball"}):
        inv.reasons.add("pnpm_source_unmodeled")
        return None
    namespace, _, short = name.rpartition("/")
    if "tarball" in resolution and resolution["tarball"] != (
            f"https://registry.npmjs.org/{name}/-/{short}-{version}.tgz"):
        inv.reasons.add("pnpm_source_unmodeled")
        return None
    if not isinstance(resolution.get("integrity"), str) or not resolution["integrity"]:
        inv.reasons.add("pnpm_integrity_missing")
    if any(field in info for field in ("os", "cpu", "libc", "engines", "bundledDependencies")):
        inv.reasons.add("pnpm_install_conditions_unverified")
    # Keep opaque peer contexts distinguishable without exporting untrusted URLs or local paths.
    digest = hashlib.sha256(key.encode()).hexdigest()
    inv.add(PackageURL(type="npm", namespace=namespace or None, name=short, version=version))
    ref = "depreach:pnpm:" + digest
    inv.components[-1]["bom-ref"] = ref
    if declarations is not None and base in packages:
        declarations.observe(name, version, inv.components[-1]["purl"], resolution)
    return ref


def _dependencies(inv, key, snapshot, packages):
    if set(snapshot) - {*_GROUPS, "transitivePeerDependencies", "optional"}:
        inv.reasons.add("pnpm_snapshot_fields_unmodeled")
    if snapshot.get("optional") == "true" or snapshot.get("optionalDependencies"):
        inv.reasons.add("pnpm_optional_installation_unknown")
    children = {}
    for group in _GROUPS:
        for name, value in _mapping(snapshot.get(group, {})).items():
            target = _target(inv, name, value)
            if name in children:
                raise ValueError("Ambiguous pnpm snapshot dependency")
            children[name] = target
    info = packages.get(key.partition("(")[0], {})
    peers = _mapping(info.get("peerDependencies", {}))
    meta = _mapping(info.get("peerDependenciesMeta", {}))
    for name, spec in peers.items():
        if children.get(name):
            _check_range(inv, name, spec, children[name])
        elif _mapping(meta.get(name, {})).get("optional") != "true":
            inv.reasons.add("pnpm_peer_unresolved")
    return [child for child in children.values() if child]


def _project(path, include_dev, declarations, workspace_paths=None):
    """Project all workspace importers onto a shared root with direct-edge provenance."""
    raw, data, lock_info = _read(Path(path))
    inv = _Inventory("pnpm", include_dev)
    # pnpm identifies dev roots. Only snapshots reachable from selected roots are
    # retained for a production profile, including dependencies shared with dev.
    inv.reasons.discard("dev_scope_not_distinguishable")
    roots = _importers(inv, _mapping(data.get("importers")))
    packages = _mapping(data.get("packages", {}))
    snapshots = _mapping(data.get("snapshots", {}))
    if data.get("patchedDependencies"):
        inv.reasons.add("pnpm_patches_unverified")
    if set(packages) - {key.partition("(")[0] for key in snapshots}:
        inv.reasons.add("pnpm_metadata_without_snapshot")
    pending = deque(target for entries in roots.values() for _, _, target in entries)
    refs, graph = {}, {}

    def visit():
        while pending:
            key = pending.popleft()
            if key in refs:
                continue
            if key not in snapshots:
                inv.reasons.add("missing_dependency")
                refs[key] = None
                continue
            refs[key] = _component(inv, packages, key, declarations)
            if refs[key]:
                graph[key] = _dependencies(inv, key, _mapping(snapshots[key]), packages)
                pending.extend(graph[key])

    visit()
    if include_dev and snapshots.keys() - refs.keys():
        inv.reasons.add("pnpm_disconnected_snapshot")
        pending.extend(sorted(snapshots.keys() - refs.keys()))
        visit()
    origins = []
    for importer, entries in roots.items():
        selected = []
        for name, kind, key in entries:
            if refs[key]:
                inv.link(_ROOT, [refs[key]])
                selected.append({"name": name, "kind": kind, "ref": refs[key]})
        origins.append({"path": importer, "dependencies": selected})
    for key, children in graph.items():
        for child in children:
            inv.link(refs[key], [refs[child]])
    result = inv.export(raw)
    result["depreach"].update(importers=origins, lockfile_version="9.0")
    if workspace_paths:
        from scripts.pnpm_workspace import confirm

        files = confirm(Path(path).absolute(), lock_info, data, workspace_paths)
        if files:
            result["depreach"]["workspace_files"] = files
    return result


def read_pnpm_lock(path, *, include_dev=True):
    """Keep the inventory independent of optional supply comparison metadata."""
    return _project(path, include_dev, None)


def read_pnpm_capture(path, *, include_dev=True, workspace_paths=None):
    """Collect private supply observations while projecting the very same selected snapshots."""
    from scripts.pnpm_supply import _Declarations

    declarations = _Declarations()
    bom = _project(path, include_dev, declarations, workspace_paths)
    return bom, declarations.finish(bom["depreach"])
