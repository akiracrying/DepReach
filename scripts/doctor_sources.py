"""Probe local advisory sources without opening a writable database or refreshing it."""
import hashlib
import json
import math
import os
import stat
from contextlib import closing
from importlib.machinery import PathFinder
from importlib.util import find_spec
from pathlib import Path


_DATABASES = {"cve_data": "data.vdb6", "cve_index": "data.index.vdb6"}
_MAX_SNAPSHOT = 128 * 1024 * 1024


def _vdb_home():
    # Importing vdb.lib.config creates DATA_DIR and CACHE_DIR. Mirror the
    # installed 6.x layout here and check the assignments in a compatibility test.
    from appdirs import user_data_dir

    spec = find_spec("vdb")
    if spec is None or spec.submodule_search_locations is None:
        raise ImportError
    # find_spec("vdb.lib.config") would itself import the parent packages.
    # Resolve each component from its parent's search path instead.
    library = PathFinder.find_spec("vdb.lib", spec.submodule_search_locations)
    if (library is None or library.submodule_search_locations is None or find_spec("apsw") is None
            or any(PathFinder.find_spec("vdb.lib." + part, library.submodule_search_locations) is None
                   for part in ("config", "db6", "search"))):
        raise ImportError
    home = os.environ.get("VDB_HOME")
    if home is None:
        home = user_data_dir("vdb")
    if not home:
        raise ValueError
    return Path(home)


def _local(path):
    path = Path(path).absolute()
    if (".." in path.parts or str(path).startswith(("\\\\", "//"))
            or any(":" in part for part in path.parts[1:])):
        raise OSError
    return path


def _regular(info, expected=None):
    from scripts.discovery import redirected
    if not stat.S_ISREG(info.st_mode) or redirected(info) or info.st_nlink != 1:
        raise OSError
    if expected is not None and (
            not os.path.samestat(info, expected) or info.st_size != expected.st_size
            or info.st_mtime_ns != expected.st_mtime_ns or info.st_ctime_ns != expected.st_ctime_ns):
        raise OSError


def _checked(path, expected=None):
    from scripts.discovery import check_path
    try:
        check_path(path)
    except ValueError:
        raise OSError from None
    info = path.lstat()
    _regular(info, expected)
    return info


def _stable_database(path, expected=None):
    info = _checked(path, expected)
    # An immutable SQLite handle does not recover an active journal. Decline
    # to report readiness from the main file alone while a journal is pending.
    for suffix in ("-wal", "-journal"):
        try:
            journal = path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        _regular(journal)
        if journal.st_size:
            raise OSError
    return info


def _table(sqlite3, home, name):
    try:
        path = _local(home / _DATABASES[name])
        before = _stable_database(path)
        if before.st_size < 100:
            return "unreadable"
        # mode=ro alone can still create -wal and -shm beside a WAL database.
        uri = path.as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            db.set_progress_handler(lambda: 1, 200_000)
            # Only fixed, ordinary tables. Do not query views or virtual tables.
            actual = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND rootpage>0 "
                                "AND name=? LIMIT 1", (name,)).fetchone()
            if not actual:
                return "invalid"
            populated = db.execute(f"SELECT 1 FROM {name} LIMIT 1").fetchone()
        _stable_database(path, before)
        return "ready" if populated else "empty"
    except FileNotFoundError:
        return "missing"
    except (OSError, sqlite3.Error, ValueError, OverflowError):
        return "unreadable"


def _vdb():
    import sqlite3
    home = _vdb_home()
    if sqlite3.sqlite_version_info < (3, 22, 0):
        raise ImportError
    checks = {name: _table(sqlite3, home, name) for name in _DATABASES}
    status = next(s for s in ("unreadable", "invalid", "missing", "empty", "ready") if s in checks.values())
    return {"source": "vdb", "status": status, "checks": checks}


def _snapshot(path):
    path = _local(path)
    before = _checked(path)
    if not 0 < before.st_size <= _MAX_SNAPSHOT:
        raise ValueError
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _regular(os.fstat(stream.fileno()), before)
        raw = stream.read(before.st_size + 1)
        if len(raw) != before.st_size:
            raise OSError
        _regular(os.fstat(stream.fileno()), before)
    _checked(path, before)
    return raw


def _finite(value):
    if len(value) > 128:
        raise ValueError
    number = float(value)
    if not math.isfinite(number):
        raise ValueError
    return number


def _integer(value):
    if len(value) > 128:
        raise ValueError
    return int(value)


def _osv(path):
    from scripts.ci_data import _unique
    from scripts.osv import OsvIndex
    raw = _snapshot(path)
    # Bound amplification from dense collections of tiny objects before
    # constructing the same advisory index used by ci_data.Advisories.
    if raw.count(b"{") + raw.count(b"[") > 1_000_000 or raw.count(b",") > 4_000_000:
        raise ValueError
    records = json.loads(raw, object_pairs_hook=_unique, parse_constant=_finite,
                         parse_float=_finite, parse_int=_integer)
    if isinstance(records, dict):
        if records.get("next_page_token", "") != "" or "error" in records:
            raise ValueError
        records = records["vulns"] if "vulns" in records else [records]
    index = OsvIndex(records)
    return {"source": "osv", "status": "ready" if index.by_package else "empty",
            "sha256": hashlib.sha256(raw).hexdigest(), "records": len(records), "withdrawn": index.withdrawn}


def inspect_source(*, advisories: Path | None = None) -> dict:
    """Return bounded diagnostics only. A supplied snapshot never falls back to VDB."""
    source = "osv" if advisories is not None else "vdb"
    try:
        return _osv(advisories) if advisories is not None else _vdb()
    except FileNotFoundError:
        status = "missing"
    except ImportError:
        status = "unavailable"
    except OSError:
        status = "unreadable"
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, RuntimeError, OverflowError):
        status = "invalid" if advisories is not None else "unavailable"
    return {"source": source, "status": status}
