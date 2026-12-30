"""End-to-end OSV transport contract on synthetic responses only."""
import pytest

from scripts import ci, ci_data, watch
from tests.test_ci import read, advisory, write
from tests.test_ci_npm import advisory as npm_advisory, repo as npm_repo
from tests.test_ci_data import fake_transport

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


@pytest.mark.parametrize("changed", [(), ("TEST-002",), ("TEST-001", "TEST-002")],
                         ids=["complete", "partial", "zero-findings-incomplete"])
def test_querybatch_checks_each_alias_for_both_npm_installations(npm_repo, tmp_path, monkeypatch, changed):
    from tests.test_osv_batch import API, GET, page, stub

    times = {"TEST-001": DETAIL_TIME, "TEST-002": "2026-01-03T19:00:00.085813002Z"}
    changed_time = "2026-01-03T19:00:00.085814000Z"
    cve = "CVE-2000-0001"
    details = {
        key: dict(npm_advisory(), id=key, aliases=[cve], modified=changed_time if key in changed else value)
        for key, value in times.items()
    }
    api = API(page({"vulns": [stub(key, BATCH_TIME) for key in times]}, {}), details=details)
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    output = tmp_path / "scan"
    code = ci.main([str(npm_repo), "--source", "osv", "-o", str(output)])
    summary = read(output / "summary.json")
    rows = read(output / "findings.json")
    assert api.posts == [[
        {"package": {"ecosystem": "npm", "name": "@example/lib"}, "version": "1.0.0"},
        {"package": {"ecosystem": "npm", "name": "parent"}, "version": "2.0.0"},
    ]]
    assert api.gets == [GET + key for key in times]
    assert code == summary["exit_code"] == (4 if changed else 0)
    assert summary["projects"][0]["lookup_issues"] == (["osv_modified_mismatch"] if changed else [])
    error = {"stage": "advisories", "manifest": "package-lock.json", "kind": "incomplete_osv_response"}
    assert summary["errors"] == ([error] if changed else [])
    valid = {key: value for key, value in times.items() if key not in changed}
    assert summary["findings"] == len(rows) == (1 if valid else 0)
    sbom = read(output / "project-0001/sbom.json")
    copies = {c["bom-ref"] for c in sbom["components"] if c["purl"] == "pkg:npm/%40example/lib@1.0.0"}
    assert len(copies) == 2
    if valid:
        finding, = rows
        assert finding["cve"] == cve and set(finding["aliases"]) == set(valid)
        assert {r["id"]: r["modified"] for r in finding["source_records"]} == valid
        assert set(finding["component_refs"]) == copies
        assert sorted(len(p["steps"]) for p in finding["installation_paths"]) == [1, 2]


def test_querybatch_preserves_verified_findings_when_detail_deadline_expires(tmp_path, monkeypatch, fake_transport):
    from types import SimpleNamespace
    from scripts import osv_batch

    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_text("demo==1.0.0\nother==1.0.0\n", encoding="utf-8")
    fake_transport.replies.extend([
        {"results": [{"vulns": [{"id": name, "modified": BATCH_TIME}]} for name in ("TEST-1", "TEST-2")]},
        dict(advisory(), modified=DETAIL_TIME),
    ])

    def clock():
        return osv_batch.MAX_SECONDS if len(fake_transport.calls) >= 2 else 0

    monkeypatch.setattr(osv_batch, "time", SimpleNamespace(monotonic=clock))
    output = tmp_path / "scan"
    assert ci.main([str(root), "--source", "osv", "-o", str(output)]) == 4
    report = read(output / "summary.json")
    assert report["projects"][0]["lookup_issues"] == ["osv_detail_resource_limit"]
    assert report["errors"] == [{"stage": "advisories", "manifest": "requirements.txt",
                                 "kind": "incomplete_osv_response"}]
    finding, = read(output / "findings.json")
    assert finding["cve"] == "CVE-2000-0001" and finding["source_records"][0]["modified"] == DETAIL_TIME
    assert fake_transport.calls == [("POST", osv_batch.QUERY_URL), ("GET", osv_batch.DETAIL_URL + "TEST-1")]
    session, = fake_transport.sessions
    assert session.closed


def test_querybatch_closes_partial_detail_and_isolates_the_next_request(tmp_path, monkeypatch):
    from email.message import Message
    from io import BytesIO
    import json
    from types import SimpleNamespace

    import requests
    from urllib3.exceptions import ProtocolError

    from scripts import osv_batch

    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_text("demo==1.0.0\nother==1.0.0\n", encoding="utf-8")
    first, second = (osv_batch.DETAIL_URL + key for key in ("TEST-1", "TEST-2"))
    sessions, closed, calls = [], [], []
    sent_headers, before_peer = [], []

    class Session(requests.Session):
        def __init__(self):
            super().__init__()
            sessions.append(self)

        def close(self):
            super().close()
            closed.append(self)

    class InterruptedBody(BytesIO):
        interrupted = False

        def stream(self, size, decode_content):
            # Real Session.send must already have extracted the cookie before reading.
            assert sessions[0].cookies.get("fixture") == "private"
            yield b'{"id":"TEST-1",'
            self.interrupted = True
            raise ProtocolError("incomplete body")

    broken = InterruptedBody()

    def send(adapter, request, **options):
        session, = sessions
        assert session.get_adapter(request.url) is adapter and not closed
        assert options["stream"] and not session.trust_env
        sent_headers.append(frozenset(h.lower() for h in request.headers))
        calls.append((request.method, request.url))
        response = requests.Response()
        response.request, response.url, response.status_code = request, request.url, 200
        if request.url == osv_batch.QUERY_URL:
            page = {"results": [{"vulns": [{"id": key, "modified": BATCH_TIME}]} for key in ("TEST-1", "TEST-2")]}
            response.raw = BytesIO(json.dumps(page).encode())
        elif request.url == first:
            # Supply the same cookie metadata that Requests reads from an HTTP response.
            headers = Message()
            headers["Set-Cookie"] = "fixture=private; Path=/; Secure"
            response.headers.update(headers.items())
            broken._original_response = SimpleNamespace(msg=headers)
            response.raw = broken
        else:
            assert request.url == second
            before_peer.append((broken.interrupted, broken.closed))
            peer = dict(advisory(name="other"), id="TEST-2", aliases=[], modified=DETAIL_TIME)
            response.raw = BytesIO(json.dumps(peer).encode())
        return response

    monkeypatch.setattr(requests.sessions, "get_netrc_auth", lambda *_: pytest.fail("Ambient credentials"))
    monkeypatch.setattr(requests, "Session", Session)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    output = tmp_path / "scan"
    assert ci.main([str(root), "--source", "osv", "-o", str(output)]) == 4
    assert calls == [("POST", osv_batch.QUERY_URL), ("GET", first), ("GET", second)]
    assert before_peer == [(True, True)]
    for names in sent_headers:
        assert names.isdisjoint({"cookie", "authorization", "proxy-authorization"})
    session, = sessions
    assert closed == [session] and not session.cookies
    report = read(output / "summary.json")
    assert report["exit_code"] == 4 and report["findings"] == 1
    assert report["projects"][0]["lookup_issues"] == ["osv_detail_fetch_failed"]
    assert report["errors"] == [{"stage": "advisories", "manifest": "requirements.txt",
                                 "kind": "incomplete_osv_response"}]
    finding, = read(output / "findings.json")
    assert finding["cve"] == "TEST-2" and finding["source_records"][0]["modified"] == DETAIL_TIME
