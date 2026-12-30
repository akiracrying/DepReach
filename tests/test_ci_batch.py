"""End-to-end OSV transport contract on synthetic responses only."""
import pytest

from scripts import ci, ci_data, watch
from tests.test_ci import read, advisory, write

MODIFIED = "2026-01-03T19:00:00Z"
BATCH_TIME = "2026-01-03T19:00:00.085813Z"
DETAIL_TIME = "2026-01-03T19:00:00.085813876Z"


@pytest.mark.parametrize("failure", ["", "http", "changed"])
def test_querybatch_preserves_findings_and_never_uses_missing_details(tmp_path, monkeypatch, failure):
    root, base = tmp_path / "source", tmp_path / "base"
    for folder in (root, base):
        folder.mkdir()
        (folder / "requirements.txt").write_text("demo==1.0.0\nother==1.0.0\n")
    batch, details = [], []

    def fetch(url, payload=None):
        if payload is not None:
            assert url == "https://api.osv.dev/v1/querybatch"
            batch.append(payload)
            return {"results": [{"vulns": [{"id": "TEST-1", "modified": BATCH_TIME}]},
                                {"vulns": [{"id": "TEST-2", "modified": MODIFIED}]}]}
        details.append(url)
        assert url.startswith("https://api.osv.dev/v1/vulns/")
        if url.endswith("/TEST-1"):
            return {**advisory(), "modified": DETAIL_TIME}
        if failure == "http":
            raise RuntimeError("private token")
        return {**advisory(name="other"), "id": "TEST-2", "aliases": [],
                "modified": "2026-01-01T00:00:00Z" if failure else MODIFIED}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    output = tmp_path / "scan"
    code = ci.main([str(root), "--source", "osv", "-o", str(output), "--base-root", str(base)])
    report = read(output / "summary.json")
    assert len(details) == 2 and batch == [{"queries": [
        {"package": {"ecosystem": "PyPI", "name": name}, "version": "1.0.0"} for name in ("demo", "other")]}]
    assert code == (4 if failure else 0)
    assert report["findings"] == (1 if failure else 2) and "private token" not in str(report)
    first = read(output / "findings.json")[0]
    assert first["cve"] == "CVE-2000-0001"
    assert first["source_records"][0]["modified"] == DETAIL_TIME
    if failure:
        assert report["errors"] == [
            {"stage": "advisories", "manifest": "requirements.txt", "kind": "incomplete_osv_response"},
            {"stage": "comparison", "kind": "base_scan_failed"},
        ]
        assert report["projects"][0]["lookup_issues"] == [
            "osv_modified_mismatch" if failure == "changed" else "osv_detail_fetch_failed"]
    else:
        assert not report["errors"] and not report["projects"][0]["lookup_issues"]
        assert watch.main([str(output), "--source", "osv", "-o", str(tmp_path / "watch")]) == 0
        assert len(batch) == 2 and len(details) == 4


def test_batch_failure_blocks_apply_across_projects(tmp_path, monkeypatch):
    from tests.test_ci import release
    root = tmp_path / "source"
    root.mkdir()
    original = root / "requirements.txt"
    original.write_text("demo==1.0.0\n")
    (root / "requirements-more.txt").write_text("other==2\nanother==3\n")

    def fetch(url, payload=None):
        if url.endswith("/querybatch"):
            return {}
        return {"vulns": [advisory()]} if payload["version"] == "1.0.0" else {}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    snapshot = write(tmp_path / "releases.json", [release()])
    output = tmp_path / "scan"
    assert ci.main([str(root), "--source", "osv", "-o", str(output), "--apply", "--releases", str(snapshot)]) == 4
    report = read(output / "summary.json")
    assert report["findings"] == 1 and not report["applied"] and original.read_text() == "demo==1.0.0\n"


def test_invalid_single_query_never_leaves_machine(monkeypatch):
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *a: pytest.fail("unexpected fetch"))
    assert ci_data.Advisories("osv").lookup("pkg:npm/demo@file%3Aprivate") == ([], ["osv_unsupported_package"])
