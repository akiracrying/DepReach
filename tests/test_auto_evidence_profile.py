"""Check the trusted application-call profile with authored offline inputs."""
import importlib
import sys

import pytest

import scripts.auto_evidence
from scripts import gitlab_sca, sca_brief
from tests.test_ci import advisory, npm, read, run, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _profile(monkeypatch, value):
    # Simulate the first import in a new CLI process without executing a subprocess.
    monkeypatch.delitem(sys.modules, "scripts.auto_evidence", raising=False)
    monkeypatch.delattr(scripts, "auto_evidence", raising=False)
    for key in ("DEPREACH_CALLS_PROFILE", "DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(key, raising=False)
    if value is not None:
        monkeypatch.setenv("DEPREACH_CALLS_PROFILE", value)


@pytest.mark.parametrize("profile", [None, "expanded", "invalid"])
def test_npm_profile(tmp_path, monkeypatch, profile):
    pytest.importorskip("tree_sitter_javascript")
    pytest.importorskip("tree_sitter_typescript")
    root = tmp_path / "source"
    npm(root)
    write(tmp_path / "db.json", [advisory("npm", "leaf")])
    for i in range(128):
        (root / f"file{i}.js").write_bytes(b"// fixture")
    (root / "main.js").write_bytes(b"import {send} from 'parent'; send()")
    code, out, summary = run(root, "--fail-on", "high")
    assert code == 1
    before = (out / "findings.json").read_bytes()
    _profile(monkeypatch, profile)
    result = sca_brief.main([str(out), "--calls-root", str(root), "--calls-revision", "a" * 40])
    assert before == (out / "findings.json").read_bytes()
    path = out / "sca-brief.json"
    if profile == "invalid":
        assert result == 4 and not path.exists()
        return
    assert result == 0
    data = read(path)
    assert data["scan_exit_code"] == code
    record, = data["application_calls"]["projects"]
    if profile is None:
        assert record["gaps"] == ["source_limit"] and not data["counts"]["parent_call"]
        return
    assert record["files"] == 129 and data["counts"]["parent_call"] == 1
    sca_brief._validate_call_sites(data, summary)
    gitlab_sca._PinnedCalls(data).start(1, summary["projects"][0], None, summary)
    _profile(monkeypatch, None)
    with pytest.raises(ValueError):
        sca_brief._validate_call_sites(data, summary)


@pytest.mark.parametrize("profile,limit", [(None, 128), ("expanded", 512)])
def test_file_and_byte_limits(tmp_path, monkeypatch, profile, limit):
    _profile(monkeypatch, profile)
    calls = importlib.import_module("scripts.auto_evidence")
    for i in range(limit):
        (tmp_path / f"{i}.js").write_bytes(b"")
    assert len(calls._capture(tmp_path, calls._JS)[0]) == limit
    config = tmp_path / "tsconfig.json"
    config.write_bytes(b"{}")
    with pytest.raises(calls._Gap, match="source_limit"):
        calls._capture(tmp_path, calls._JS)
    config.unlink()
    for i in range(8):
        (tmp_path / f"{i}.js").write_bytes(b" " * (256 * 1024))
    assert len(calls._capture(tmp_path, calls._JS)[0]) == limit
    (tmp_path / "8.js").write_bytes(b" ")
    with pytest.raises(calls._Gap, match="source_limit"):
        calls._capture(tmp_path, calls._JS)
