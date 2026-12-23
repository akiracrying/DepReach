"""Bind simple pnpm importers to manifests already found by CI discovery.

Patterns select existing allowlist entries in memory. Neither patterns nor
importer names are ever used to open files or enumerate a directory.
"""
import hashlib
import os
import stat

import yaml

from scripts import npm_fix, pnpm_fix, pnpm_lock
from scripts.ci_components import valid_path
from scripts.discovery import check_path, declaration_bytes
from scripts.pnpm_changes import _AMBIGUOUS
from scripts.polyglot import _Inventory


_MAX_IMPORTERS = 100
_MAX_FILE = 1024 * 1024
_MAX_TOTAL = 4 * _MAX_FILE
_WORKSPACE = "pnpm-workspace.yaml"
_MANIFEST = "package.json"


def _check(condition):
    if not condition:
        raise ValueError("Unconfirmed pnpm workspace")


class _Files:
    def __init__(self, path, lock_info):
        self.root = path.parent
        self.remaining = _MAX_TOTAL
        self.states = {path: lock_info}
        self.hashes = {}

    def read(self, relative, *, optional=False):
        path = self.root / relative
        try:
            check_path(path)
            info = path.lstat()
        except FileNotFoundError:
            if optional:
                self.states[path] = None
                return None
            raise
        limit = 64 * 1024 if relative == _WORKSPACE else _MAX_FILE
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= min(limit, self.remaining))
        raw = declaration_bytes(path, info.st_size)
        _check(len(raw) == info.st_size)
        self.remaining -= len(raw)
        self.states[path] = info
        self.hashes[relative] = hashlib.sha256(raw).hexdigest()
        return raw

    def finish(self):
        for path, before in self.states.items():
            try:
                check_path(path)
                after = path.lstat()
            except FileNotFoundError:
                _check(before is None)
                continue
            _check(before is not None and os.path.samestat(before, after)
                   and after.st_nlink == 1 and after.st_size == before.st_size
                   and after.st_mtime_ns == before.st_mtime_ns)
        return dict(sorted(self.hashes.items()))


def _candidates(paths):
    _check(type(paths) is set and 0 < len(paths) <= 1000)
    candidates, prefixes = {}, {}
    for relative in paths:
        _check(type(relative) is str and relative.endswith("/" + _MANIFEST))
        directory = relative.rsplit("/", 1)[0]
        _check(valid_path(directory))
        parts = directory.split("/")
        for size in range(1, len(parts) + 1):
            prefix = "/".join(parts[:size])
            _check(prefixes.setdefault(prefix.casefold(), prefix) == prefix)
        candidates[directory] = relative
    return candidates


class _ConfigLoader(pnpm_lock._LockLoader):
    def compose_node(self, parent, index):
        node = super().compose_node(parent, index)
        if isinstance(node, yaml.ScalarNode):
            _check(node.style in ("'", '"') or node.style is None and not _AMBIGUOUS.fullmatch(node.value))
        return node


def _selected(raw, candidates):
    loader = _ConfigLoader(raw.decode("utf-8-sig"))
    try:
        config = loader.get_single_data()
    finally:
        loader.dispose()
    _check(type(config) is dict and config.keys() == {"packages"})
    patterns = config["packages"]
    _check(type(patterns) is list and 0 < len(patterns) <= _MAX_IMPORTERS)
    selected = {}
    for pattern in patterns:
        _check(type(pattern) is str)
        if pattern == "*" or pattern.endswith("/*"):
            parent = pattern.rpartition("/")[0]
            _check(pattern == "*" or valid_path(parent))
            matches = {path for path in candidates if path.rpartition("/")[0] == parent}
        else:
            _check(pattern in candidates)
            matches = {pattern}
        _check(matches and not selected.keys() & matches)
        selected.update((name, candidates[name]) for name in matches)
    return selected


def _match(raw, importer, lock, *, nested):
    # Reuse the closed manifest schema, including duplicate-key and hook
    # rejection. Validate even the dev group omitted from a production scan.
    manifest = pnpm_fix._manifest(raw, None) if raw is not None else {}
    _check(importer.keys() <= set(pnpm_fix._GROUPS))
    inv = _Inventory("pnpm", True)
    count = 0
    for group in pnpm_fix._GROUPS:
        declared, locked = manifest.get(group, {}), importer.get(group, {})
        _check(type(locked) is dict and locked.keys() == declared.keys())
        for name, row in locked.items():
            pnpm_fix._name(name)
            _check(type(row) is dict and row.keys() == {"specifier", "version"})
            spec = row["specifier"]
            _check(type(spec) is str and 0 < len(spec) <= 512 and spec == spec.strip()
                   and spec.isascii() and spec.isprintable() and spec == declared[name])
            key = pnpm_lock._target(inv, name, row["version"])
            _check(key and isinstance(lock["snapshots"].get(key), dict)
                   and isinstance(lock["packages"].get(key.partition("(")[0]), dict))
            pnpm_lock._check_range(inv, name, spec, key)
            count += 1
    _check(not inv.reasons and (not nested or count > 0))
    return manifest.get("name")


def confirm(path, lock_info, lock, workspace_paths) -> dict[str, str] | None:
    """Return one complete proof or leave all unconfirmed discovery gaps intact."""
    try:
        _check(path.is_absolute() and ".." not in path.parts and not str(path).startswith(("//", "\\\\")))
        _check(lock_info.st_nlink == 1)
        _check(lock.keys() <= {"lockfileVersion", "settings", "importers", "packages", "snapshots"})
        settings = lock.get("settings", {})
        _check(type(settings) is dict and settings.keys() <= pnpm_fix._SETTINGS
               and all(value in ("true", "false") for value in settings.values()))
        importers = lock["importers"]
        _check(0 < len(importers) <= _MAX_IMPORTERS)
        candidates = _candidates(workspace_paths)
        files = _Files(path, lock_info)
        selected = _selected(files.read(_WORKSPACE), candidates)
        _check(selected.keys() == importers.keys() - {"."})
        raw = files.read(_MANIFEST, optional=True)
        names = {_match(raw, importers.get(".", {}), lock, nested=False)}
        for directory, relative in sorted(selected.items()):
            name = _match(files.read(relative), importers[directory], lock, nested=True)
            _check(name is None or name not in names)
            names.add(name)
        return files.finish()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError, OverflowError,
            yaml.YAMLError, npm_fix._Blocked):
        return None
