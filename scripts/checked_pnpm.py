"""Prepare two bounded, offline registries for an isolated pnpm verification.

No host extraction, installation or code execution. The pinned CLI remains an
opaque archive. Every application tarball is validated before its bytes leave
the private staging directory.
"""
import base64
import hashlib
import json
import re
import shutil
import stat
import tarfile
import time
import zlib
from contextlib import ExitStack
from pathlib import Path

from packageurl import PackageURL

from scripts import checked_modules as modules, pnpm_fix
from scripts.discovery import check_path
from scripts.npm_fix import _Blocked, _check, _lookup
from scripts.npm_parent import _candidates
from scripts.pnpm_changes import Lock


CLI = modules._Release(
    "pnpm", "11.25.0", "https://registry.npmjs.org/pnpm/-/pnpm-11.25.0.tgz",
    "sha512-XN6SW08HX3Jetx+64YpC/+eEUkeJ8ZthxzHLhyHsKKruFg4BqNWvT+2ypCzb8wDv4j2zVrDUoXtNY+EfirfJVg==")
_MAX_EXPANDED = 96 * modules._MIB
_MAX_PATHS = 20_000
_MAX_REGISTRY = modules._MIB


def _transition(before, after, manifest):
    root = pnpm_fix._manifest(manifest, modules._NODE)
    _check(root.get("packageManager", f"pnpm@{CLI.version}") == f"pnpm@{CLI.version}",
           "unsupported_package_manager")
    original, proposed = Lock(before), Lock(after)
    prior = pnpm_fix._graph(original.data, root)
    current = pnpm_fix._graph(proposed.data, root)
    removed, added = prior.keys() - current.keys(), current.keys() - prior.keys()
    _check(len(removed) == len(added) == 1, "module_set_mismatch")
    old, new = removed.pop(), added.pop()
    name, _, version = old.rpartition("@")
    scope, _, short = name.rpartition("/")
    package = PackageURL(type="npm", namespace=scope or None, name=short, version=version)
    target, _, candidate = new.rpartition("@")
    _check(target == name and _candidates(package, [candidate]) == [candidate], "invalid_candidate_version")
    sri = proposed.data["packages"][new]["resolution"]["integrity"]
    _check(sri != original.data["packages"][old]["resolution"]["integrity"], "unchanged_archive_integrity")
    expected, _ = original.replace(old, new, sri, prior[old])
    _check(expected == after, "unexpected_module_changes")
    return {"before": original.data, "after": proposed.data}, old, new


def _releases(trees, old, new, lookup, deadline):
    records, packages = {}, {}
    for key in sorted(trees["before"]["packages"].keys() | {new}):
        modules._time_left(deadline)
        name, _, version = key.rpartition("@")
        row = _lookup(lookup, name, version)
        # Validate the same record used to bind the physical archive and its filename.
        integrity, deps = pnpm_fix._release(lambda *_: row, key)
        modules._shape(row)
        records[key] = integrity, deps
        release = modules._Release(name, version, row["dist"]["tarball"], integrity)
        packages[key] = release, {"dependencies": deps, "devDependencies": row.get("devDependencies", {}).copy(),
                                  "scripts": row.get("scripts", {}).copy()}
    for data in trees.values():
        pnpm_fix._verify(data, records)
    _check(records[old][1] == records[new][1], "dependency_shape_changed")
    return packages


def _registry(raw, manifest, tree, packages):
    importer = tree["importers"]["."]
    roots = {name: row["version"] for field in pnpm_fix._GROUPS for name, row in importer.get(field, {}).items()}
    rows = []
    for key in sorted(tree["packages"]):
        release, declared = packages[key]
        rows.append({"name": release.name, "version": release.version, "integrity": release.integrity,
                     "dependencies": declared["dependencies"], "file": release.filename(),
                     "children": tree["snapshots"][key].get("dependencies", {})})
    data = {"lock_sha256": hashlib.sha256(raw).hexdigest(), "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "packages": rows, "roots": roots}
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    _check(len(encoded) <= _MAX_REGISTRY, "module_registry_limit")
    return encoded


def _registries(before, after, manifest, trees, packages):
    registries, proofs = {}, {}
    for side, raw in (("before", before), ("after", after)):
        registry = _registry(raw, manifest, trees[side], packages)
        registries[side] = registry
        proofs[side] = {"packages": len(trees[side]["packages"]),
                        "manifest_sha256": hashlib.sha256(registry).hexdigest()}
    return registries, proofs


def _ustar(data, budget):
    # pnpm will parse these same bytes independently. Restrict encodings and
    # permissions beyond the checks used for a Python-only npm extraction.
    cursor = 0
    while cursor < len(data):
        modules._time_left(budget.deadline)
        header = data[cursor:cursor + 512]
        if not header.strip(b"\0"):
            return  # _members has already checked the entire zero trailer.
        _check(header[257:265] == b"ustar\x0000" and not header[157:257].strip(b"\0")
               and re.fullmatch(rb"[0-7]+", header[100:108].rstrip(b" \0"))
               and int(header[100:108].rstrip(b" \0"), 8) <= 0o777
               and re.fullmatch(rb"[0-7]+", header[124:136].rstrip(b" \0")), "unsupported_tar_member")
        size = int(header[124:136].rstrip(b" \0"), 8)
        end = cursor + 512 + size
        cursor = end + (-size % 512)
        _check(not data[end:cursor].strip(b"\0"), "invalid_module_tarball")
    raise _Blocked("invalid_module_tarball")


def _validate(raw, release, declarations, copies, budget):
    data = budget.inflate(raw, copies)
    files = modules._members(data, copies, budget)
    _ustar(data, budget)
    directories = set()
    for path in files:
        _check(not re.fullmatch(r"\.pnpmrc|pnpm-workspace\..+|\.?pnpmfile\..+", path[-1], re.I),
               "unsupported_package_shape")
        for size in range(1, len(path)):
            directories.add(path[:size])
        _check(budget.entries + copies * len(directories) <= _MAX_PATHS, "module_entry_limit")
    budget.entry(copies * len(directories))
    content = files.get(("package.json",))
    _check(content and len(content) <= modules._MIB, "missing_module_manifest")
    actual = modules._json(bytes(content), modules._MIB)
    _check(actual.get("name") == release.name and actual.get("version") == release.version,
           "module_identity_mismatch")
    modules._match(actual, declarations)
    pnpm_fix._scripts(actual)
    _check(not actual.keys() & {"pnpm", "dependenciesMeta", "packageExtensions", "patchedDependencies",
                                "requiresBuild", "hasBin", "optional", "peer", "devOptional", *modules._CONDITIONS},
           "unsupported_package_shape")
    _check(all(actual.get(key, {}) == declarations[key] for key in ("devDependencies", "scripts")),
           "module_declarations_mismatch")


def _archive(cache, release, copies, budget):
    modules._time_left(budget.deadline)
    limit = min(modules._MAX_ARCHIVE, (modules._MAX_COMPRESSED - budget.compressed) // copies)
    _check(limit > 0, "module_archive_limit")
    raw = (modules._local(cache, release, limit) if cache is not None
           else modules._download(release, limit, budget.deadline))
    _check(0 < len(raw) <= limit, "module_archive_limit")
    _check(hashlib.sha512(raw).digest() == base64.b64decode(release.integrity[7:], validate=True),
           "module_hash_mismatch")
    return raw


def _write(path, payload, budget):
    modules._time_left(budget.deadline)
    with path.open("xb") as stream:
        _check(stream.write(payload) == len(payload), "module_write_failed")
    path.chmod(0o644)
    budget.files += 1
    budget.staged += len(payload)


def _stage(destination, cache, trees, packages, registries, budget):
    cli = _archive(cache, CLI, len(trees), budget)
    budget.compressed += len(cli) * len(trees)
    for side, registry in registries.items():
        root = destination / side
        root.mkdir()
        root.chmod(0o755)
        _write(root / "pnpm.tgz", cli, budget)
        _write(root / "registry.json", registry, budget)
    for key, (release, declarations) in packages.items():
        sides = [side for side, tree in trees.items() if key in tree["packages"]]
        raw = _archive(cache, release, len(sides), budget)
        _validate(raw, release, declarations, len(sides), budget)
        for side in sides:
            _write(destination / side / release.filename(), raw, budget)
    modules._time_left(budget.deadline)


def _path(value):
    path = Path(value).absolute()
    _check(".." not in path.parts and not str(path).startswith(("\\\\", "//"))
           and not any(":" in part for part in path.parts[1:]), "unsafe_module_path")
    return path


def prepare_modules(before: bytes, after: bytes, manifest: bytes, destination: Path, *,
                    archive_cache: Path | None, download: bool, lookup_release) -> dict:
    """Prepare checked tarballs and exact graph evidence in a new private directory."""
    result = {"status": "blocked", "reasons": [], "before": {"packages": 0, "manifest_sha256": None},
              "after": {"packages": 0, "manifest_sha256": None}}
    try:
        # Reserve the unused part of the npm helper's larger expansion allowance
        # before decompression, including duplicate packages across the two sides.
        reserve = max(0, modules._MAX_EXPANDED - _MAX_EXPANDED)
        budget = modules._Budget(time.monotonic() + modules._MAX_SECONDS, expanded=reserve)
        _check(type(download) is bool and download == (archive_cache is None), "invalid_module_source")
        _check(all(isinstance(raw, bytes) for raw in (before, after, manifest)), "invalid_module_input")
        destination = _path(destination)
        check_path(destination.parent)
        if archive_cache is not None:
            archive_cache = _path(archive_cache)
            check_path(archive_cache)
            _check(stat.S_ISDIR(archive_cache.lstat().st_mode) and not destination.is_relative_to(archive_cache),
                   "unsafe_archive_cache")
        trees, old, new = _transition(before, after, manifest)
        with ExitStack() as cleanup:
            try:
                destination.mkdir(mode=0o700)
            except FileExistsError:
                raise _Blocked("module_destination_exists") from None
            cleanup.callback(shutil.rmtree, destination)
            packages = _releases(trees, old, new, lookup_release, budget.deadline)
            registries, sides = _registries(before, after, manifest, trees, packages)
            _stage(destination, archive_cache, trees, packages, registries, budget)
            destination.chmod(0o755)
            cleanup.pop_all()
        result.update(sides)
        result.update(status="prepared", source="npm" if download else "archive_cache",
                      manager=f"pnpm@{CLI.version}", cli_sha512=CLI.integrity, unique_releases=len(packages),
                      compressed_bytes=budget.compressed, expanded_bytes=budget.expanded - reserve,
                      staged_bytes=budget.staged, files=budget.files)
    except _Blocked as exc:
        result["reasons"] = [str(exc)]
    except (tarfile.TarError, zlib.error):
        result["reasons"] = ["invalid_module_tarball"]
    except (OSError, ValueError, TypeError, RecursionError, AttributeError, IndexError, KeyError, OverflowError):
        result["reasons"] = ["module_preparation_failed"]
    return result


def confirm_preparation(before: bytes, after: bytes, manifest: bytes, prepared: dict, *, lookup_release) -> bool:
    """Rebind the saved registry digests to current inputs using only cached release metadata."""
    try:
        if (not all(isinstance(raw, bytes) for raw in (before, after, manifest))
                or not isinstance(prepared, dict) or prepared.get("status") != "prepared"
                or prepared.get("reasons") != [] or prepared.get("manager") != f"pnpm@{CLI.version}"
                or prepared.get("cli_sha512") != CLI.integrity
                or prepared.get("source") not in ("archive_cache", "npm")):
            return False
        counters = ("files", "unique_releases", "staged_bytes", "compressed_bytes", "expanded_bytes")
        if (not all(type(prepared[key]) is int and prepared[key] > 0 for key in counters)
                or prepared["compressed_bytes"] > modules._MAX_COMPRESSED
                or prepared["expanded_bytes"] > _MAX_EXPANDED or prepared["expanded_bytes"] % 512):
            return False
        deadline = time.monotonic() + modules._MAX_SECONDS
        trees, old, new = _transition(before, after, manifest)
        packages = _releases(trees, old, new, lookup_release, deadline)
        registries, expected = _registries(before, after, manifest, trees, packages)
        modules._time_left(deadline)
        return (prepared["unique_releases"] == len(packages)
                and prepared["files"] == sum(proof["packages"] + 2 for proof in expected.values())
                and prepared["staged_bytes"] == prepared["compressed_bytes"] + sum(map(len, registries.values()))
                and all(type(prepared[side]["packages"]) is int and prepared[side] == proof
                        for side, proof in expected.items()))
    except (_Blocked, OSError, ValueError, TypeError, RecursionError, AttributeError,
            IndexError, KeyError, OverflowError):
        return False
