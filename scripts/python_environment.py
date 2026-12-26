"""Import installed Python distribution metadata without loading the target.

A pip-inspect report can be scoped to a subset of installations. A directory
can represent just one entry on sys.path. Neither proves which package Python
would import, the origin of an index distribution, or the user's chosen extras.
"""
import hashlib
import json
import os
import re
import stat
from collections import defaultdict, deque
from email.parser import Parser
from pathlib import Path

from packaging.markers import UndefinedComparison, UndefinedEnvironmentName
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

from scripts.inventory import target_environment
from scripts.python_locks import _Inventory, _array, _mapping, _name, _unique_object

_MAX_BYTES = 32 * 1024 * 1024
_MAX_METADATA = 1024 * 1024
_MAX_ENTRIES = 50000
_MAX_DISTRIBUTIONS = 10000
_MAX_DECLARATIONS = 100000
_MAX_CHECKS = 200000
_ROOT = "python:root"


def _stat(path, *, optional=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Linked Python metadata")
    return info


def _file(path, limit, *, optional=False):
    info = _stat(path, optional=optional)
    if info is not None and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit):
        raise ValueError("Unsafe or oversized Python metadata")
    return info


def _read(path, limit, *, optional=False):
    info = _file(path, limit, optional=optional)
    if info is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Python metadata changed before reading")
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("Python metadata changed while reading")
    return data


def _metadata(data):
    # Ignore the description body and unneeded headers, including all links.
    headers = Parser().parsestr(data.decode("utf-8"), headersonly=True)
    if headers.defects:
        raise ValueError("Malformed METADATA")
    fields = {}
    for key in ("Name", "Version", "Metadata-Version", "Requires-Python", "Requires-Dist", "Provides-Extra"):
        values = [re.sub(r"\r?\n[ \t]+", " ", v).strip() for v in headers.get_all(key, [])]
        if values:
            if key in {"Requires-Dist", "Provides-Extra"}:
                fields[key] = values
            elif len(values) == 1:
                fields[key] = values[0]
            else:
                raise ValueError("Duplicate METADATA field")
    return {key.lower().replace("-", "_"): value for key, value in fields.items()}


def _directory(path, inv):
    entries = []
    with os.scandir(path) as iterator:
        for index, entry in enumerate(iterator):
            if index >= _MAX_ENTRIES:
                raise ValueError("Too many directory entries")
            if entry.name.lower().endswith(".dist-info"):
                entries.append(entry.name)
            elif entry.name.lower().endswith((".egg-info", ".egg-link", ".egg")):
                inv.issue("legacy_distribution_unsupported")
    if len(entries) > _MAX_DISTRIBUTIONS:
        raise ValueError("Too many distributions")
    records, digest, remaining = [], hashlib.sha256(), _MAX_BYTES
    for index, name in enumerate(sorted(entries)):
        directory = path / name
        if not stat.S_ISDIR(_stat(directory).st_mode):
            raise ValueError("Expected a dist-info directory")
        data = _read(directory / "METADATA", min(remaining, _MAX_METADATA), optional=True)
        requested = _file(directory / "REQUESTED", 1024, optional=True) is not None
        # The presence of PEP 610 metadata is enough to withhold an index
        # identity. Never open direct_url.json, RECORD, entry points or .pth.
        direct = _file(directory / "direct_url.json", _MAX_METADATA, optional=True) is not None
        encoded = os.fsencode(name)
        digest.update(len(encoded).to_bytes(4, "big") + encoded + bytes([requested, direct, data is not None]))
        if data is None:
            inv.issue("missing_distribution_metadata", slot=index)
            continue
        remaining -= len(data)
        digest.update(len(data).to_bytes(4, "big"))
        digest.update(data)
        try:
            row = {"metadata": _metadata(data), "requested": requested}
        except ValueError:
            inv.issue("invalid_distribution_metadata", slot=index)
            continue
        if direct:
            row["direct_url"] = {}
        records.append(row)
    return records, digest.hexdigest()


def _invalid_constant(_):
    raise ValueError("Invalid JSON numeric constant")


def _inspect(path, inv):
    data = _read(path, _MAX_BYTES)
    report = _mapping(json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_object,
                                 parse_constant=_invalid_constant))
    if report.get("version") != "1":
        raise ValueError("Unsupported pip inspect format")
    rows = _array(report.get("installed"))
    if len(rows) > _MAX_DISTRIBUTIONS:
        raise ValueError("Too many distributions")
    # Keep only PEP 508 marker fields for evaluation. In particular,
    # metadata_location is neither an input path nor part of the output.
    reported = _mapping(report.get("environment", {}))
    known = {k: v for k, v in reported.items() if k in inv.environment and
             isinstance(v, str) and len(v) <= 512 and v.isprintable()}
    if known.keys() != inv.environment.keys():
        inv.issue("incomplete_marker_environment")
    target = Version(inv.environment["python_full_version"])
    full = known.get("python_full_version", known.get("python_version", str(target)))
    if not re.fullmatch(r"[0-9]\.[0-9]{1,2}(?:\.[0-9]{1,4})?(?:(?:a|b|rc)[0-9]+)?", full):
        raise ValueError("Invalid reported Python version")
    known["python_full_version"] = full
    if target.release != Version(full).release[:len(target.release)]:
        inv.issue("target_python_mismatch")
    inv.environment = {k: v for k, v in target_environment(known).items()
                       if k in known or k == "python_version"}
    return rows, hashlib.sha256(data).hexdigest()


def _identifier(value):
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError("Invalid package name")
    return _name(value)


def _distribution(inv, name, row, index):
    meta = row["metadata"]
    raw = meta.get("version")
    if not isinstance(raw, str) or not raw or len(raw) > 256:
        inv.issue("missing_package_version", package=name, slot=index)
        return None
    try:
        version = str(Version(raw))
    except ValueError:
        inv.issue("invalid_package_version", package=name, slot=index)
        return None
    source = "installed"
    if "direct_url" in row:
        source = "direct"
        url = row["direct_url"]
        directory = url.get("dir_info") if isinstance(url, dict) else None
        if isinstance(directory, dict) and directory.get("editable") is True:
            source = "editable"
        inv.issue("editable_install" if source == "editable" else "unsupported_package_source", package=name)
    else:
        inv.issue("distribution_origin_unverified")
    ref = inv.add(name, version, "installed", slot=f"#{index}", source=source)
    if source != "installed":
        inv.components[ref].pop("purl")
    if row.get("requested") is True:
        inv.root = {"type": "application", "name": "python-environment", "bom-ref": _ROOT}
        inv.edges[_ROOT].add(ref)
    elif row.get("requested") is not False:
        inv.issue("unknown_requested_status", parent=ref)
    inv.edges[ref] = set()
    if "requires_python" in meta:
        spec = meta["requires_python"]
        try:
            if not isinstance(spec, str) or len(spec) > 4096:
                raise ValueError
            if not SpecifierSet(spec).contains(inv.environment["python_full_version"], prereleases=True):
                inv.issue("incompatible_target_python", parent=ref)
        except ValueError:
            inv.issue("invalid_requires_python", parent=ref)
    return ref


def _requirements(inv, row, ref):
    meta = row["metadata"]
    try:
        extras = {_identifier(x) for x in _array(meta.get("provides_extra", []))}
    except ValueError:
        inv.issue("invalid_extra", parent=ref)
        extras = set()
    requirements = []
    optional = bool(extras)
    raw = meta.get("requires_dist", [])
    if not isinstance(raw, list):
        inv.issue("invalid_requirement", parent=ref)
        raw = []
    for value in raw:
        try:
            if not isinstance(value, str) or len(value) > 4096:
                raise ValueError
            req = Requirement(value)
            name = _identifier(req.name)
            selected = {_identifier(x) for x in req.extras}
            if req.marker:
                # Missing report fields must not silently fall back to the
                # scanner host via packaging's default_environment().
                expression = re.sub(r"""("[^"]*"|'[^']*')""", "", str(req.marker))
                fields = set(re.findall(r"\b[a-zA-Z_]+\b", expression)) - {"and", "or", "not", "in"}
                if fields - {"extra"} - inv.environment.keys():
                    inv.issue("unresolved_environment_marker", parent=ref, package=name)
                    continue
                optional |= "extra" in fields
            requirements.append((name, req, selected))
        except (ValueError, RecursionError):
            inv.issue("invalid_requirement", parent=ref)
    if optional and row.get("requested") is not False:
        inv.issue("unknown_requested_extras", parent=ref)
    return requirements, extras


def _connect(inv, rows):
    by_name, dependencies, provided = defaultdict(list), {}, {}
    declarations = 0
    for index, row in enumerate(rows):
        try:
            meta = _mapping(_mapping(row).get("metadata"))
            name = _identifier(meta.get("name"))
        except ValueError:
            inv.issue("invalid_distribution_metadata", slot=index)
            continue
        ref = _distribution(inv, name, row, index)
        # A second installation with a missing version is still ambiguous.
        by_name[name].append(ref)
        if ref:
            declarations += sum(len(meta[k]) for k in ("requires_dist", "provides_extra")
                                if isinstance(meta.get(k), list))
            if declarations > _MAX_DECLARATIONS:
                raise ValueError("Too many Python dependency declarations")
            dependencies[ref], provided[ref] = _requirements(inv, row, ref)
    if not inv.root:
        inv.issue("missing_project_root")
    pending = deque((ref, "") for ref in dependencies)
    checks = 0
    blocked = defaultdict(set)
    rebuild = False
    while pending:
        parent, extra = pending.popleft()
        for name, req, selected in dependencies[parent]:
            checks += 1
            if checks > _MAX_CHECKS:
                raise ValueError("Dependency check limit exceeded")
            if name in blocked[parent]:
                continue
            try:
                if req.marker and not req.marker.evaluate({**inv.environment, "extra": extra}):
                    continue
            except (ValueError, KeyError, UndefinedComparison, UndefinedEnvironmentName):
                inv.issue("unresolved_environment_marker", parent=parent, package=name)
                continue
            choices = by_name[name]
            if req.url:
                inv.issue("unsupported_dependency_source", parent=parent, package=name)
            elif len(choices) != 1 or choices[0] is None:
                # With two installed copies, a specifier alone does not tell
                # us which one is earlier on the actual interpreter's path.
                inv.issue("ambiguous_dependency" if len(choices) > 1 else "missing_dependency",
                          parent=parent, package=name)
            elif not req.specifier.contains(inv.components[choices[0]]["version"], prereleases=True):
                inv.issue("dependency_version_conflict", parent=parent, package=name)
            else:
                child = choices[0]
                inv.edges[parent].add(child)
                for requested in sorted(selected - inv.extras[child]):
                    if requested not in provided[child]:
                        inv.issue("unverified_extra", parent=child, extra=requested)
                        continue
                    inv.extras[child].add(requested)
                    pending.append((child, requested))
                continue
            blocked[parent].add(name)
            if len(choices) == 1 and choices[0] in inv.edges[parent]:
                rebuild = True
        if not pending and rebuild:
            # A later constraint can invalidate an edge which already enabled
            # extras. Recompute the closure without all rejected edges. The
            # blocked set only grows, and the same check budget spans passes.
            rebuild = False
            inv.extras.clear()
            for ref in dependencies:
                inv.edges[ref].clear()
                pending.append((ref, ""))


def read_environment(path: Path, *, python_version: str, explicit_inspect=False):
    """Return a CycloneDX 1.5 document and separate DepReach coverage record."""
    try:
        path = Path(path).absolute()
        if ".." in path.parts or not re.fullmatch(r"[1-9]\.[0-9]{1,2}(?:\.[0-9]{1,3})?", python_version):
            raise ValueError("Invalid target")
        for parent in reversed(path.parents):
            _stat(parent)
        directory = stat.S_ISDIR(_stat(path).st_mode)
        if explicit_inspect:
            if directory or path.suffix.lower() != ".json":
                raise ValueError("Expected a JSON report")
        elif not directory and path.name != "pip-inspect.json":
            raise ValueError("Expected pip-inspect.json")
        provider = "dist-info" if directory else "pip-inspect"
        inv = _Inventory(provider, target_environment({"python_full_version": python_version}), None)
        inv.issue("environment_scope_unverified")
        if directory:
            inv.issue("assumed_marker_environment")
            rows, digest = _directory(path, inv)
        else:
            rows, digest = _inspect(path, inv)
        _connect(inv, rows)
        result = inv.export()
        coverage = result["depreach"]
        coverage.update(input_sha256=digest, evidence="installed_metadata",
                        selection={"scope": "all_installed", "python_version": python_version,
                                   "marker_environment": "host_with_target_python" if directory else "pip-inspect"},
                        environment={k: inv.environment[k] for k in ("python_version", "python_full_version")})
        if not inv.components:
            coverage["completeness"] = "unknown"
        return result
    except (OSError, ValueError, TypeError, RecursionError, KeyError, UndefinedComparison, UndefinedEnvironmentName):
        # Never put raw JSON, requirement text, paths or credentials in logs.
        raise ValueError("Invalid or unsafe Python environment metadata") from None
