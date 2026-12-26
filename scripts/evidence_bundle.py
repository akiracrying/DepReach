"""Expand one trusted, external review descriptor into the existing CI options."""
import os
from pathlib import Path
import re
import stat
import unicodedata

from scripts.discovery import check_path, redirected
from scripts.review_catalog import read_catalog


_LIMIT = 64 * 1024
_MARKER = "typescript.json"
_PROFILE = "node24-strip"
_MAX_DIRECTORY_ENTRIES = 50_000
_FIELDS = {"schema_version", "ecosystem", "targets", "archives", "entrypoints"}
_SEGMENT = re.compile(r"[A-Za-z0-9._-]{1,120}")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.I)
_ERROR = "Invalid reviewed evidence bundle"


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _segment(name):
    return (_SEGMENT.fullmatch(name) and not name.endswith(".")
            and not _DEVICE.fullmatch(name.split(".", 1)[0]))


def _absolute(path):
    path = Path(path).absolute()
    _require(str(path).isprintable() and not str(path).startswith(("\\\\", "//"))
             and all(part != ".." and ":" not in part and "\\" not in part
                     and not part.endswith((".", " ")) and not _DEVICE.fullmatch(part.split(".", 1)[0])
                     for part in path.parts[1:]))
    return path


def _external(path, excluded):
    _require(all(not path.is_relative_to(scope) and not scope.is_relative_to(path) for scope in excluded))


def _checked(path, excluded, *, directory=False):
    """Reject links and overlaps before opening anything under a supplied name."""
    _external(path, excluded)
    check_path(path)
    info = path.lstat()
    _require(not redirected(info))
    if directory:
        _require(stat.S_ISDIR(info.st_mode))
    else:
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    real = path.resolve(strict=True)
    _external(real, excluded)
    return real


def _excluded(root, output):
    root, output = _absolute(root), _absolute(output)
    check_path(root)
    check_path(output, allow_missing=True)
    _require(root.is_dir())
    return root.resolve(strict=True), output.resolve(strict=False)


def _stable_json(config, limit):
    before = config.lstat()
    data, raw = read_catalog(config, max_bytes=limit)
    after = config.lstat()
    _require(os.path.samestat(before, after) and len(raw) == before.st_size == after.st_size
             and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns
             and after.st_nlink == 1)
    return data, raw


def _reserved_names(directory, budget=None):
    # Detect aliases even on case-sensitive runners before a capture is
    # transported to a filesystem with different filename semantics.
    check_path(directory)
    before = directory.lstat()
    _require(stat.S_ISDIR(before.st_mode) and not redirected(before))
    names = set()
    receipt_alias = False
    if budget is None:
        budget = iter(range(_MAX_DIRECTORY_ENTRIES))
    with os.scandir(directory) as entries:
        for entry in entries:
            _require(next(budget, None) is not None)
            name = unicodedata.normalize("NFKC", entry.name).casefold().rstrip(" .")
            if name == _MARKER:
                _require(entry.name == _MARKER)
            if name == "provenance.json" and entry.name != name:
                receipt_alias = True
            if name in {_MARKER, "provenance.json", "coverage.json", "installed"}:
                names.add(name)
    after = directory.lstat()
    _require(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns)
    _require(_MARKER not in names or not receipt_alias)
    return names


def read_typescript_marker(directory: Path, excluded=()) -> tuple[str, bytes] | None:
    """Validate an explicit opt-in and retain the original bytes for approval."""
    names = _reserved_names(directory)
    if _MARKER not in names:
        return None
    _require(not names.intersection({"coverage.json", "installed"}))
    marker = _checked(directory / _MARKER, excluded)
    data, raw = _stable_json(marker, 4096)
    _require(type(data) is dict and data.keys() == {"schema_version", "typescript_profile"}
             and type(data["schema_version"]) is int and data["schema_version"] == 1
             and data["typescript_profile"] == _PROFILE)
    return _PROFILE, raw


def _unsealed(base, resources):
    # A descriptor can name inputs in a nested upload. Do not let moving
    # the descriptor above the capture bypass an existing approval.
    checked = set()
    budget = iter(range(_MAX_DIRECTORY_ENTRIES))
    for path in resources:
        directory = path.parent
        while directory not in checked:
            _require("provenance.json" not in _reserved_names(directory, budget))
            checked.add(directory)
            if directory == base:
                break
            directory = directory.parent


def _load(path, root, output):
    _require(path.is_absolute() and path.suffix == ".json" and _segment(path.name))
    excluded = _excluded(root, output)
    config = _checked(_absolute(path), excluded)
    data, _ = _stable_json(config, _LIMIT)
    _require(type(data) is dict and _FIELDS <= data.keys() and type(data["schema_version"]) is int
             and data["ecosystem"] in ("npm", "pypi")
             and type(data["entrypoints"]) is list and data["entrypoints"])
    if data["schema_version"] == 1:
        _require(data.keys() in (_FIELDS, _FIELDS | {"coverage"}))
    else:
        _require(data["schema_version"] == 2 and data.keys() == _FIELDS | {"typescript_profile"})

    result = _expand(data, config.parent, excluded, {config.name.lower()})
    if data["schema_version"] == 2:
        _unsealed(config.parent, [result["npm_reviewed_targets"], result["npm_archive_cache"]])
    return result


def _expand(data, base, excluded, seen):
    # A common parent may also hold the checkout or a future output directory.
    # Constrain every resource separately, including the directory itself for
    # caches and installations. Their contents belong to the existing readers.
    def resource(name, *, directory=False):
        _require(type(name) is str and 0 < len(name) <= 512 and name.lower() not in seen)
        parts = name.split("/")
        _require(len(parts) <= 16 and all(_segment(part) for part in parts))
        target = _checked(base.joinpath(*parts), excluded, directory=directory)
        _require(target.relative_to(base).parts == tuple(parts))
        seen.add(name.lower())
        return target

    if data["ecosystem"] == "pypi":
        from scripts.python_reviewed import validate_entries
        prefix, archives, entries = "python", "python_wheel_cache", "python_entrypoint"
    else:
        from scripts.node_entrypoints import validate_entry_files as validate_entries
        prefix, archives, entries = "npm", "npm_archive_cache", "npm_entry_file"
    normalized = validate_entries(data["entrypoints"])
    _require(len(normalized) == len(data["entrypoints"]))
    result = {
        prefix + "_reviewed_targets": resource(data["targets"]),
        archives: resource(data["archives"], directory=True),
        entries: normalized,
    }
    if "typescript_profile" in data:
        from scripts.node_reviewed import typescript_entry
        _require(prefix == "npm" and data["typescript_profile"] == _PROFILE and "coverage" not in data
                 and all(typescript_entry(name) for name in normalized))
        result["npm_typescript"] = _PROFILE
    if "coverage" in data:
        coverage = data["coverage"]
        _require(type(coverage) is dict and coverage.keys() == {"report", "root"})
        result[prefix + "_coverage"] = resource(coverage["report"])
        result[prefix + "_coverage_root"] = resource(coverage["root"], directory=True)
    return result


def _present(path):
    # Broken links must reach the validation step, never silently disable coverage.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def load_directory(path: Path, root: Path, output: Path) -> dict:
    """Derive a single review request without trusting paths from the checkout."""
    from scripts.discovery import NPM
    from scripts.reach_entrypoints import discover

    try:
        _require(path.is_absolute())
        excluded = _excluded(root, output)
        base = _checked(_absolute(path), excluded, directory=True)
        python = _present(root / "requirements.txt")
        node = any(_present(root / lock) for lock in NPM)
        if python == node:
            raise ValueError("ambiguous_root_project")
        ecosystem = "pypi" if python else "npm"
        marker = read_typescript_marker(base, excluded)
        profile = marker[0] if marker else None
        data = {"ecosystem": ecosystem, "targets": "reviewed.json", "archives": "archives",
                "entrypoints": discover(root, ecosystem, typescript=profile)}
        if profile:
            data["typescript_profile"] = profile
        if _present(base / "coverage.json") or _present(base / "installed"):
            data["coverage"] = {"report": "coverage.json", "root": "installed"}
        return _expand(data, base, excluded, set())
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError, ImportError) as exc:
        # Show only fixed diagnostic codes. Never echo file contents, paths or package names.
        if isinstance(exc, ValueError) and str(exc) in {
            "ambiguous_root_project", "entrypoint_missing", "entrypoint_ambiguous", "entrypoint_invalid",
            "entrypoint_unsafe", "entrypoint_limit", "entrypoint_unsupported",
        }:
            raise ValueError(str(exc)) from None
        raise ValueError("invalid_external_review_directory") from None


def load(path: Path, root: Path, output: Path) -> dict:
    """Resolve paths without reading archives, coverage labels or project entrypoints."""
    try:
        return _load(Path(path), root, output)
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError, ImportError):
        raise ValueError(_ERROR) from None
