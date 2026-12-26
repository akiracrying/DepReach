"""Transport for the closed, already validated uv.lock + pyproject.toml subset.

The caller enforces the project, registry, artifact and graph contract before
resolution and verifies the returned lock delta. In particular --no-build
alone does not rule out first-party builds. Never pass an arbitrary checkout.
The executable, interpreter and pre-populated cache are trusted inputs.
"""
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from scripts.discovery import check_path, redirected


_LIMIT = 8 * 1024 * 1024
_TIMEOUT = 120
_MAX_ENTRIES = 250_000
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,15})(?:\.(?:0|[1-9][0-9]{0,15})){0,7}")
_ANCESTOR_FILES = ("pyproject.toml", "uv.toml", "uv.lock", ".python-version", ".python-versions", ".venv", ".git")


class ResolverError(Exception):
    """Public diagnostics are fixed codes. No arguments, paths or child output."""

    def __init__(self, code):
        super().__init__(code)
        self.reason = code


def _require(condition, code):
    if not condition:
        raise ResolverError(code)


def _path(path, code):
    _require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
             and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
             and not any(":" in part for part in path.parts[1:]), code)
    try:
        check_path(path)
        info = path.lstat()
        _require(not redirected(info), code)
        return info
    except (OSError, ValueError):
        raise ResolverError(code) from None


def _same(before, after):
    return (os.path.samestat(before, after) and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)


def _binary(path):
    code = "uv_invalid_binary"
    info = _path(path, code)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not redirected(info)
             and path.suffix.lower() not in (".cmd", ".bat", ".ps1")
             and (os.name != "nt" or path.suffix.lower() == ".exe") and os.access(path, os.X_OK), code)
    return info


def _wheel_link(cache, link):
    """Recognize uv's POSIX PyPI wheel index without walking through its link."""
    relative = link.relative_to(cache).parts
    if (len(relative) != 4 or relative[0:2] != ("wheels-v8", "pypi")
            or not _NAME.fullmatch(relative[2]) or not re.fullmatch(r"[a-zA-Z0-9._+-]{1,255}", relative[3])):
        return False
    # Accept only uv's direct relative path up to this exact cache, then
    # down to one ordinary archive directory. No chains or absolute links.
    raw = os.readlink(link)
    if not re.fullmatch(r"\.\./\.\./\.\./archive-v0/[a-zA-Z0-9_-]{1,128}", raw):
        return False
    target = cache / "archive-v0" / raw.rsplit("/", 1)[1]
    return stat.S_ISDIR(_path(target, "uv_invalid_cache").st_mode)


def _cache(path, deadline):
    code = "uv_invalid_cache"
    original = _path(path, code)
    _require(stat.S_ISDIR(original.st_mode) and path != path.parent, code)
    # A trusted cache can have hard-linked regular files shared with other
    # environments. Only uv's internal POSIX wheel pointers are allowed.
    pending = [(path, 0)]
    count = 0
    try:
        while pending:
            folder, depth = pending.pop()
            _require(depth <= 64, code)
            _require(time.monotonic() < deadline, "uv_timeout")
            with os.scandir(folder) as listing:
                for entry in listing:
                    count += 1
                    _require(count <= _MAX_ENTRIES, code)
                    if count % 256 == 0:
                        _require(time.monotonic() < deadline, "uv_timeout")
                    info = entry.stat(follow_symlinks=False)
                    if os.name == "posix" and stat.S_ISLNK(info.st_mode):
                        _require(_wheel_link(path, Path(entry.path)), code)
                        continue
                    _require(not redirected(info), code)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append((entry.path, depth + 1))
                    else:
                        _require(stat.S_ISREG(info.st_mode), code)
    except OSError:
        raise ResolverError(code) from None
    return original


def _outside_project(base):
    code = "uv_unsafe_temp"
    _require(stat.S_ISDIR(_path(base, code).st_mode) and not base.is_relative_to(Path.cwd()), code)
    # --no-config does not constitute a workspace boundary. Do not start
    # below a project, interpreter selection file or virtual environment.
    for folder in (base, *base.parents):
        for marker in _ANCESTOR_FILES:
            try:
                (folder / marker).lstat()
            except FileNotFoundError:
                continue
            except OSError:
                raise ResolverError(code) from None
            raise ResolverError(code)


def _environment(private):
    home, temp, empty = (private / name for name in ("home", "tmp", "bin"))
    for path in (home, temp, empty):
        path.mkdir(mode=0o700)
    env = {key: str(home) for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
                                      "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")}
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), PATH=str(empty),
               PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", PYTHONSAFEPATH="1",
               UV_PROJECT_ENVIRONMENT=str(private / "unused-env"))
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return env


def _read(path, code):
    before = _path(path, code)
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and not redirected(before)
             and 0 < before.st_size <= _LIMIT, code)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            _require(_same(before, os.fstat(stream.fileno())), code)
            raw = stream.read(before.st_size + 1)
            _require(len(raw) == before.st_size and _same(before, os.fstat(stream.fileno())), code)
        _require(_same(before, _path(path, code)), code)
        return raw, before
    except OSError:
        raise ResolverError(code) from None


def _state(project, manifest, original):
    data, info = _read(project / "pyproject.toml", "uv_manifest_changed")
    _require(data == manifest and _same(original, info), "uv_manifest_changed")
    with os.scandir(project) as listing:
        _require(all(entry.name in ("pyproject.toml", "uv.lock") for entry in listing), "uv_invalid_output")
    return _read(project / "uv.lock", "uv_invalid_output")


def _run(command, project, env, deadline, code):
    remaining = deadline - time.monotonic()
    _require(remaining > 0, "uv_timeout")
    try:
        result = subprocess.run(command, cwd=project, env=env, shell=False, check=False,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=remaining)
    except subprocess.TimeoutExpired:
        raise ResolverError("uv_timeout") from None
    except (OSError, subprocess.SubprocessError):
        raise ResolverError(code) from None
    _require(time.monotonic() < deadline, "uv_timeout")
    _require(result.returncode == 0, code)


def resolve(raw: bytes, manifest: bytes, name: str, version: str, *, binary: Path, cache: Path) -> bytes:
    """Check, update an exact package in isolation, then check the resulting bytes."""
    _require(isinstance(raw, bytes) and 0 < len(raw) <= _LIMIT
             and isinstance(manifest, bytes) and 0 < len(manifest) <= _LIMIT
             and isinstance(name, str) and len(name) <= 200 and _NAME.fullmatch(name)
             and isinstance(version, str) and len(version) <= 80 and _VERSION.fullmatch(version)
             and sys.executable and Path(sys.executable).is_absolute(), "uv_invalid_input")
    deadline = time.monotonic() + _TIMEOUT
    executable = _binary(binary)
    original_cache = _cache(cache, deadline)
    options = ["--offline", "--no-build", "--no-python-downloads", "--no-config", "--no-sources",
               "--python", sys.executable, "--cache-dir", str(cache)]
    phases = [
        (["--check"], "uv_check_before_failed"),
        (["--upgrade-package", f"{name}=={version}"], "uv_upgrade_failed"),
        (["--check"], "uv_check_after_failed"),
    ]
    try:
        base = Path(tempfile.gettempdir())
        _outside_project(base)
        with tempfile.TemporaryDirectory(prefix="depreach-uv-", dir=base) as directory:
            private = Path(directory)
            project = private / "project"
            project.mkdir(mode=0o700)
            env = _environment(private)
            lock, declaration = project / "uv.lock", project / "pyproject.toml"
            lock.write_bytes(raw)
            declaration.write_bytes(manifest)
            original = declaration.lstat()
            current, info = _state(project, manifest, original)
            _require(current == raw, "uv_invalid_output")
            for args, code in phases:
                _outside_project(private)
                _require(_same(executable, _binary(binary)), "uv_invalid_binary")
                _require(os.path.samestat(original_cache, _path(cache, "uv_invalid_cache")), "uv_invalid_cache")
                _run([str(binary), "lock", *args, *options], project, env, deadline, code)
                updated, latest = _state(project, manifest, original)
                if args == ["--check"]:
                    _require(updated == current and _same(info, latest), "uv_lock_changed")
                current, info = updated, latest
            return current
    except (OSError, ValueError, KeyError):
        raise ResolverError("uv_io_error") from None
