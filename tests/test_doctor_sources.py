"""Synthetic, offline data-source checks. No VDB config import or real database."""
import ast
import builtins
import hashlib
import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import appdirs
import pytest

from scripts import doctor_sources as doctor
from scripts.ci_data import Advisories


_PRIVATE = "private-doctor-detail"
_ACTIVE = {"id": "TEST-1", "details": _PRIVATE,
           "affected": [{"package": {"ecosystem": "PyPI", "name": "sample"}, "versions": ["1.0"]}]}
_WITHDRAWN = {"id": "TEST-2", "withdrawn": "2026-02-01T00:00:00Z"}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or VDB refresh")

    original = builtins.__import__

    def safe_import(name, *args, **kwargs):
        if name == "vdb" or name.startswith("vdb."):
            pytest.fail("VDB imports can create directories")
        return original(name, *args, **kwargs)

    home = tmp_path / (_PRIVATE + " # %")
    cache = tmp_path / "unused-cache"
    monkeypatch.setenv("VDB_HOME", str(home))
    monkeypatch.setenv("VDB_CACHE", str(cache))
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("scripts.update_db.update_vdb", forbidden)
    monkeypatch.setattr(builtins, "__import__", safe_import)
    yield home
    assert not cache.exists()


def _inspect(path=None):
    result = doctor.inspect_source(advisories=path)
    assert result["source"] == ("vdb" if path is None else "osv")
    assert result.keys() <= {"source", "status", "checks", "sha256", "records", "withdrawn"}
    assert _PRIVATE not in json.dumps(result) and "data.vdb6" not in repr(result)
    return result


def _snapshot(tmp_path, value):
    path = tmp_path / (_PRIVATE + ".json")
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value, indent=2).encode())
    return path


@pytest.mark.parametrize("data,records,withdrawn", [
    (_ACTIVE, 1, 0), ([_ACTIVE], 1, 0), ({"vulns": [_ACTIVE, _WITHDRAWN]}, 2, 1),
    ([], 0, 0), ({"vulns": []}, 0, 0), (_WITHDRAWN, 1, 1), ([_WITHDRAWN], 1, 1),
])
def test_snapshot_identity_and_empty_state_match_ci(tmp_path, isolated, monkeypatch, data, records, withdrawn):
    path = _snapshot(tmp_path, data)
    raw = path.read_bytes()
    expected = Advisories(snapshot=path, offline=True).info
    monkeypatch.setattr(doctor, "_vdb_home", lambda: pytest.fail("OSV should be independent of VDB"))
    assert _inspect(path) == {
        "source": "osv", "status": "ready" if records > withdrawn else "empty",
        "sha256": hashlib.sha256(raw).hexdigest(), "records": records, "withdrawn": withdrawn,
    }
    assert expected["records"] == records and expected["withdrawn"] == withdrawn
    assert expected["sha256"] == hashlib.sha256(raw).hexdigest()
    assert not isolated.exists() and path.read_bytes() == raw


@pytest.mark.parametrize("data", [
    b"", b"[", b"\xff", b"[] []", b'[{"id":"private-doctor-detail","id":"TEST-2","withdrawn":"2026-01-01Z"}]',
    b'{"vulns":[],"vulns":[]}', b'{"vulns":[],"other":NaN}', b'{"vulns":[],"other":1e9999}',
    b'{"vulns":[],"other":' + b"1" * 129 + b"}",
    b"[" * 1500 + b"]" * 1500, {}, [_ACTIVE, None], [{"id": "bad"}], [{"id": "bad", "affected": []}],
    {"error": _PRIVATE, "vulns": [_ACTIVE]}, {"next_page_token": _PRIVATE, "vulns": [_ACTIVE]},
    {"vulns": None}, {**_ACTIVE, "aliases": [{}]}, {**_ACTIVE, "details": []},
    {**_WITHDRAWN, "withdrawn": "2026-01-01T00:00:00"},
])
def test_malformed_incomplete_or_ambiguous_snapshot_is_not_empty(tmp_path, data):
    path = _snapshot(tmp_path, data)
    assert _inspect(path) == {"source": "osv", "status": "invalid"}


def test_snapshot_size_boundary_and_inaccessible_files(tmp_path, monkeypatch):
    assert _inspect(tmp_path / _PRIVATE)["status"] == "missing"
    assert _inspect(tmp_path)["status"] == "unreadable"
    path = _snapshot(tmp_path, [_ACTIVE])
    size = path.stat().st_size
    monkeypatch.setattr(doctor, "_MAX_SNAPSHOT", size)
    assert _inspect(path)["status"] == "ready"
    monkeypatch.setattr(doctor, "_MAX_SNAPSHOT", size - 1)
    assert _inspect(path)["status"] == "invalid"
    monkeypatch.setattr(doctor, "_MAX_SNAPSHOT", size)
    original = os.open

    def deny(item, *args, **kwargs):
        if item == path:
            raise PermissionError(_PRIVATE)
        return original(item, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny)
    assert _inspect(path) == {"source": "osv", "status": "unreadable"}


@pytest.mark.parametrize("kind", ["file", "ancestor", "hardlink", "identity", "fifo"])
def test_refuse_redirected_special_or_replaced_snapshot(tmp_path, monkeypatch, kind):
    path = _snapshot(tmp_path, [_ACTIVE])
    original = Path.lstat

    def altered(item):
        info = original(item)
        if item != (tmp_path if kind == "ancestor" else path):
            return info
        attrs = {key: getattr(info, key) for key in ("st_mode", "st_nlink", "st_size", "st_mtime_ns",
                                                     "st_ctime_ns", "st_dev", "st_ino")}
        if kind in {"file", "ancestor"}:
            attrs["st_file_attributes"] = stat.FILE_ATTRIBUTE_REPARSE_POINT
        elif kind == "hardlink":
            attrs["st_nlink"] = 2
        elif kind == "fifo":
            attrs["st_mode"] = stat.S_IFIFO
        else:
            attrs["st_ino"] += 1
        return SimpleNamespace(**attrs)

    monkeypatch.setattr(Path, "lstat", altered)
    assert _inspect(path)["status"] == "unreadable"


def test_never_follow_links_or_traversal(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    path = _snapshot(source, [_ACTIVE])
    assert _inspect(source / ".." / "source" / path.name)["status"] == "unreadable"
    if os.name == "posix":
        link, directory = tmp_path / "ref", tmp_path / "linked"
        link.symlink_to(path)
        directory.symlink_to(source, target_is_directory=True)
        assert _inspect(link)["status"] == "unreadable"
        assert _inspect(directory / path.name)["status"] == "unreadable"
        os.link(path, tmp_path / "alias")
        assert _inspect(path)["status"] == "unreadable"


def test_installed_config_still_matches_read_only_layout():
    # Parse the installed library as data. Importing config could create both
    # the user's VDB_HOME and VDB_CACHE even in a diagnostic-only run.
    spec = doctor.find_spec("vdb")
    config = Path(next(iter(spec.submodule_search_locations))) / "lib" / "config.py"
    tree = ast.parse(config.read_text(encoding="utf-8"))
    assignments = {stmt.targets[0].id: ast.dump(stmt.value) for stmt in tree.body
                   if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name)}
    for key, expression in (
        ("DATA_DIR", 'os.getenv("VDB_HOME", user_data_dir("vdb"))'),
        ("VDB_BIN_FILE", f'os.path.join(DATA_DIR, "{doctor._DATABASES["cve_data"]}")'),
        ("VDB_BIN_INDEX", f'os.path.join(DATA_DIR, "{doctor._DATABASES["cve_index"]}")'),
    ):
        assert assignments[key] == ast.dump(ast.parse(expression, mode="eval").body)


def _database(home, table, *, state="ready", wal=False):
    home.mkdir(exist_ok=True)
    path = home / doctor._DATABASES[table]
    if state == "missing":
        return path
    if state == "unreadable":
        path.write_bytes(_PRIVATE.encode() * 64)
        return path
    with closing(sqlite3.connect(path)) as db:
        if wal:
            assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        if state == "invalid":
            db.execute(f"CREATE VIEW {table} AS SELECT 1")
        else:
            db.execute(f"CREATE TABLE {table} (value TEXT)")
            if state == "ready":
                db.execute(f"INSERT INTO {table} VALUES (?)", (_PRIVATE,))
        db.commit()
    return path


def _fingerprints(home):
    return {entry.name: (entry.stat().st_mtime_ns, hashlib.sha256(entry.read_bytes()).digest())
            for entry in home.iterdir()}


def test_never_create_missing_home_or_use_ambient_cache(isolated, monkeypatch):
    assert not isolated.exists()
    assert _inspect() == {"source": "vdb", "status": "missing",
                          "checks": {"cve_data": "missing", "cve_index": "missing"}}
    assert not isolated.exists()
    for name in doctor._DATABASES:
        _database(isolated, name)
    calls = []

    def default(app):
        calls.append(app)
        return str(isolated)

    monkeypatch.delenv("VDB_HOME")
    monkeypatch.setattr(appdirs, "user_data_dir", default)
    assert _inspect()["status"] == "ready" and calls == ["vdb"]


@pytest.mark.parametrize("name", ["cve_data", "cve_index"])
@pytest.mark.parametrize("state", ["ready", "missing", "empty", "unreadable", "invalid"])
def test_distinguish_states_of_both_tables_without_scanning_payloads(isolated, name, state):
    expected = {"cve_data": "ready", "cve_index": "ready", name: state}
    for table, status in expected.items():
        _database(isolated, table, state=status)
    original = _fingerprints(isolated)
    assert _inspect() == {"source": "vdb", "status": state, "checks": expected}
    assert _fingerprints(isolated) == original


@pytest.mark.parametrize("scenario", ["missing", "import_error", "native_error"])
def test_unavailable_runtime_is_not_reported_as_missing_database(isolated, monkeypatch, scenario):
    def unavailable(name):
        assert name == "vdb"
        if scenario == "missing":
            return None
        if scenario == "native_error":
            raise ImportError(_PRIVATE)
        raise ModuleNotFoundError(_PRIVATE)

    monkeypatch.setattr(doctor, "find_spec", unavailable)
    assert _inspect() == {"source": "vdb", "status": "unavailable"}
    assert not isolated.exists()


def test_missing_library_module_rejected_without_importing_parent(isolated, monkeypatch):
    lookup = doctor.PathFinder.find_spec
    calls = []

    def incomplete(name, paths):
        calls.append(name)
        return None if name == "vdb.lib.search" else lookup(name, paths)

    monkeypatch.setattr(doctor, "PathFinder", SimpleNamespace(find_spec=incomplete))
    assert _inspect() == {"source": "vdb", "status": "unavailable"}
    assert "vdb.lib.search" in calls and not isolated.exists()


def test_clean_wal_databases_are_queried_without_creating_sidecars(isolated, monkeypatch):
    for name in doctor._DATABASES:
        _database(isolated, name, wal=True)
    original = _fingerprints(isolated)
    assert set(original) == set(doctor._DATABASES.values())
    connect = sqlite3.connect
    calls, entries = [], []

    def probe(location, **kwargs):
        assert kwargs["uri"] is True and location.endswith("?mode=ro&immutable=1")
        assert location.startswith("file:") and "#" not in location and " " not in location
        db = connect(location, **kwargs)

        def capture(statement):
            calls.append(statement)
            entries.append({entry.name for entry in isolated.iterdir()})

        db.set_trace_callback(capture)
        return db

    monkeypatch.setattr(sqlite3, "connect", probe)
    assert _inspect()["status"] == "ready"
    assert _fingerprints(isolated) == original
    assert entries and all(names == set(original) for names in entries)
    assert sum(" LIMIT 1" in sql and "FROM cve_" in sql for sql in calls) == 2
    assert not any("COUNT(" in sql.upper() for sql in calls)


def test_pending_wal_cannot_make_stale_main_file_appear_ready(isolated):
    path = _database(isolated, "cve_data", wal=True)
    _database(isolated, "cve_index")
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("DELETE FROM cve_data")
        writer.commit()
        assert path.with_name(path.name + "-wal").stat().st_size > 0
        before = _fingerprints(isolated)
        result = _inspect()
        assert result["status"] == result["checks"]["cve_data"] == "unreadable"
        assert result["checks"]["cve_index"] == "ready"
        assert _fingerprints(isolated) == before
    assert _inspect()["status"] == "empty"


def test_rollback_journal_is_never_recovered_by_the_probe(isolated):
    path = _database(isolated, "cve_data")
    _database(isolated, "cve_index", state="empty")
    path.with_name(path.name + "-journal").write_bytes(_PRIVATE.encode())
    before = _fingerprints(isolated)
    assert _inspect() == {"source": "vdb", "status": "unreadable",
                          "checks": {"cve_data": "unreadable", "cve_index": "empty"}}
    assert _fingerprints(isolated) == before
