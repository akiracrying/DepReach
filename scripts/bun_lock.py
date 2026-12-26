"""Read the registry subset of Bun v1 text locks without running Bun or following locators."""
import base64
import hashlib
import json
import os
import stat
from collections import defaultdict, deque
from pathlib import Path

from packageurl import PackageURL

from scripts import bun_json
from scripts.discovery import check_path, declaration_bytes, redirected
from scripts.npm_constraints import _alias, satisfies
from scripts.npm_inventory import DEPENDENCY_FIELDS, VERSION
from scripts.pnpm_lock import _NAME
from scripts.polyglot import _Inventory, _ROOT


_PLATFORM = {"os", "cpu", "libc"}
_FIELDS = {"dependencies", "optionalDependencies", "peerDependencies", "optionalPeers", "bin", "binDir",
           "bundledDependencies", "hasInstallScript", *_PLATFORM}
_SELECTORS = {"workspaces", "resolutions", "overrides", "patchedDependencies", "catalog", "catalogs",
              "packageExtensions"}
_MAX_PACKAGES = 25_000
_MAX_EDGES = 100_000


def _check(condition):
    if not condition:
        raise ValueError("Invalid Bun dependency inventory")


def _read(path):
    check_path(path)
    before = path.lstat()
    _check(not redirected(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1)
    raw = declaration_bytes(path)
    after = path.lstat()
    _check(os.path.samestat(before, after) and before.st_size == after.st_size
           and before.st_mtime_ns == after.st_mtime_ns and after.st_nlink == 1)
    return raw


def _slot(key):
    """Split nested slots such as @scope/parent/@scope/child at package boundaries."""
    if len(key) > 1024:
        return None
    parts, path, i = key.split("/"), [], 0
    while i < len(parts):
        length = 2 if parts[i].startswith("@") else 1
        name = "/".join(parts[i:i + length])
        if not _NAME.fullmatch(name) or len(name) > 214 or len(path) >= 32:
            return None
        path.append(name)
        i += length
    return tuple(path)


def _integrity(value):
    if type(value) is not str or len(value) > 128:
        return False
    algorithm, _, encoded = value.partition("-")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        return False
    return (len(raw) == {"sha512": 64, "sha384": 48, "sha256": 32, "sha1": 20}.get(algorithm)
            and base64.b64encode(raw).decode() == encoded)


def _registry(row, inv):
    _check(type(row) is list and row and type(row[0]) is str)
    name, _, version = row[0].rpartition("@")
    if (len(row) != 4 or row[1] != "" or len(name) > 214 or not _NAME.fullmatch(name)
            or len(version) > 256 or not VERSION.fullmatch(version)):
        inv.reasons.add("bun_source_unsupported")
        return None
    _check(type(row[2]) is dict)
    if not _integrity(row[3]):
        inv.reasons.add("bun_integrity_unconfirmed")
    if row[2].keys() & _PLATFORM:
        inv.reasons.add("bun_platform_unmodeled")
    if row[2].keys() - _FIELDS or row[2].get("bundledDependencies"):
        inv.reasons.add("bun_package_metadata_unsupported")
    namespace, _, short = name.rpartition("/")
    package = PackageURL(type="npm", namespace=namespace or None, name=short, version=version)
    return name, package, row[2]


def _declarations(row):
    result = {}
    for kind in DEPENDENCY_FIELDS:
        declarations = row.get(kind, {})
        _check(type(declarations) is dict)
        for name, spec in declarations.items():
            _check(len(name) <= 214 and _NAME.fullmatch(name) and type(spec) is str and 0 < len(spec) <= 4096)
            result[(kind, name)] = spec
    return result


def _root(lock, manifest, inv):
    workspaces = lock.get("workspaces")
    _check(type(workspaces) is dict)
    if manifest is None:
        if "bun_manifest_invalid" not in inv.reasons:
            inv.reasons.add("bun_manifest_missing")
        return {}
    if set(workspaces) != {""} or "workspaces" in manifest:
        inv.reasons.add("bun_workspaces_unconfirmed")
        return {}
    workspace = workspaces[""]
    _check(type(workspace) is dict)
    if (lock.keys() - {"lockfileVersion", "configVersion", "workspaces", "packages", "trustedDependencies"}
            or manifest.keys() & _SELECTORS
            or workspace.keys() - {"name", "version", "optionalPeers", *DEPENDENCY_FIELDS}):
        inv.reasons.add("bun_resolution_unsupported")
        return {}
    try:
        declared = _declarations(manifest)
    except ValueError:
        inv.reasons.add("bun_manifest_invalid")
        return {}
    if (declared != _declarations(workspace)
            or any(k in workspace and workspace[k] != manifest.get(k) for k in ("name", "version"))):
        inv.reasons.add("bun_manifest_mismatch")
        return {}
    return declared


def _resolve(parent, name, spec, slots, inv):
    expected, constraint = _alias(name, spec)
    # An unmodeled nearer slot must never fall back to another copy.
    for index in range(len(parent), -1, -1):
        key = parent[:index] + (name,)
        if key in slots:
            break
    else:
        inv.reasons.add("missing_dependency")
        return None
    record = slots[key]
    if record is None:
        inv.reasons.add("unmodeled_dependency")
        return None
    actual, package, _ = record
    if actual != expected:
        inv.reasons.add("bun_alias_mismatch")
        return None
    compatible = satisfies(package.version, constraint)
    if compatible is not True:
        inv.reasons.add("dependency_range_mismatch" if compatible is False else "dependency_range_unsupported")
        return None
    return key


def _closure(initial, edges):
    seen = set(initial)
    queue = deque(seen)
    while queue:
        for child in edges[queue.popleft()]:
            if child not in seen:
                seen.add(child)
                queue.append(child)
    return seen


def _project(inv, lock, manifest):
    packages = lock.get("packages")
    _check(type(packages) is dict and len(packages) <= _MAX_PACKAGES)
    slots, keys = {}, {}
    for key, row in packages.items():
        slot = _slot(key)
        if not slot:
            inv.reasons.add("bun_slot_unsupported")
            continue
        slots[slot] = _registry(row, inv)
        keys[slot] = key
    direct = _root(lock, manifest, inv)
    edges = defaultdict(set)
    runtime, development = set(), set()
    declarations = {(): direct}
    for path, entry in slots.items():
        if entry:
            declarations[path] = _declarations(entry[2])
    _check(sum(map(len, declarations.values())) <= _MAX_EDGES)

    for path, requirements in declarations.items():
        for (kind, name), spec in requirements.items():
            if kind == "peerDependencies":
                inv.reasons.add("bun_peer_resolution_unknown")
                continue
            if kind == "devDependencies" and path:
                continue
            if kind == "dependencies" and ("optionalDependencies", name) in requirements:
                continue
            child = _resolve(path, name, spec, slots, inv)
            if child is None:
                continue
            if child == path:
                inv.reasons.add("self_dependency")
            elif path:
                edges[path].add(child)
            elif kind == "devDependencies":
                development.add(child)
            else:
                runtime.add(child)
    known = {key for key, record in slots.items() if record}
    production = _closure(runtime, edges)
    reached = production | _closure(development, edges)
    if known - reached:
        inv.reasons.add("bun_disconnected_entry")
    selected = known
    if not inv.include_dev and not (inv.reasons - {"dev_scope_not_distinguishable"}):
        inv.reasons.discard("dev_scope_not_distinguishable")
        selected = production

    refs = {}
    for path in sorted(selected):
        ref = "depreach:bun:" + hashlib.sha256(keys[path].encode("ascii")).hexdigest()
        refs[path] = inv.add(slots[path][1], ref=ref)
    for path in selected:
        for child in edges[path] & selected:
            inv.edges[refs[path]].add(refs[child])
    for key in (runtime | (development if inv.include_dev else set())) & selected:
        inv.edges[_ROOT].add(refs[key])
    inv.reasons.add("bun_installation_not_verified")


def graph_digest(bom, meta):
    """Bind the saved projection to its declarations and scope across offline reruns."""
    data = {key: meta[key] for key in
            ("input_sha256", "manifest_sha256", "include_dev", "inventory_reasons", "installed_tree_verified")}
    data.update(provider="bun", components=bom["components"], dependencies=bom["dependencies"])
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_bun_lock(path: Path, *, include_dev=True):
    path = Path(path)
    _check(path.name == "bun.lock" and ".." not in path.parts)
    raw = _read(path)
    document = bun_json.load(raw)
    _check(type(document.get("lockfileVersion")) is int and document["lockfileVersion"] == 1
           and type(document.get("configVersion", 0)) is int and document.get("configVersion", 0) in (0, 1))
    try:
        companion = _read(path.with_name("package.json"))
    except FileNotFoundError:
        companion = None
    inventory = _Inventory("bun", include_dev)
    try:
        manifest = None if companion is None else bun_json.load(companion, jsonc=False)
    except ValueError:
        manifest = None
        inventory.reasons.add("bun_manifest_invalid")
    _project(inventory, document, manifest)
    result = inventory.export(raw)
    result["depreach"].update(lockfile_version=1, manifest_sha256=(
        hashlib.sha256(companion).hexdigest() if companion is not None else None))
    return result
