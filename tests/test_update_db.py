import json
import sys
from types import SimpleNamespace

import pytest

from scripts.update_db import snapshot_time, update_vdb


@pytest.mark.parametrize("needs_update, download, expected", [
    (False, None, "current"),
    (True, True, "updated"),
    (True, False, "failed"),
    (True, RuntimeError("offline"), "failed"),
    (ValueError("broken metadata"), None, "failed"),
])
def test_update_status(monkeypatch, needs_update, download, expected, capsys):
    calls = []

    def check(**options):
        assert options == {"hours": 8, "days": 0, "default_status": True}
        if isinstance(needs_update, Exception):
            raise needs_update
        return needs_update

    def fetch(url, destination):
        calls.append((url, destination))
        if isinstance(download, Exception):
            raise download
        return download

    config = SimpleNamespace(VDB_DATABASE_URL="test-url", DATA_DIR="test-data")
    db = SimpleNamespace(config=config, db6=SimpleNamespace(needs_update=check))
    monkeypatch.setitem(sys.modules, "vdb.lib", db)
    monkeypatch.setitem(sys.modules, "vdb.lib.orasclient", SimpleNamespace(download_image=fetch))
    assert update_vdb(silent=True) == expected
    assert calls == ([("test-url", "test-data")] if download is not None else [])
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("metadata, expected", [
    (None, None),
    ("invalid json", None),
    (json.dumps({"created_utc": "n/a"}), None),
    (json.dumps({"created_utc": "2026-03-19T13:00:00+02:00"}), "2026-03-19T11:00:00+00:00"),
    (json.dumps({"created_utc": "2026-03-19T11:00:00Z"}), "2026-03-19T11:00:00+00:00"),
])
def test_snapshot_time_comes_from_vdb_metadata(tmp_path, monkeypatch, metadata, expected):
    path = tmp_path / "vdb.meta"
    if metadata is not None:
        path.write_text(metadata, encoding="utf-8")
    config = SimpleNamespace(VDB_METADATA_FILE=path)
    monkeypatch.setitem(sys.modules, "vdb.lib", SimpleNamespace(config=config))
    assert snapshot_time() == expected
