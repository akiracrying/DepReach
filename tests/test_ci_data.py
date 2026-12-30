"""Offline checks for the lifetime and isolation of CI provider connections."""
import json
from types import SimpleNamespace

import pytest
import requests

from scripts import ci_data
from tests.test_osv_batch import A, B, C, GET, POST, hit, page, record

SIMPLE = "https://pypi.org/simple/demo/"
ACCEPT = "application/vnd.pypi.simple.v1+json"


@pytest.fixture
def fake_transport(monkeypatch):
    state = SimpleNamespace(sessions=[], replies=[], calls=[])

    class Session(requests.Session):
        def __init__(self):
            super().__init__()
            state.sessions.append(self)
            self.closed = False
            self.cookies.set("seed", "private")

        def request(self, method, url, **kwargs):
            assert not self.closed and not self.trust_env
            assert kwargs["stream"] is True and kwargs["allow_redirects"] is False
            assert kwargs["timeout"] == (5, 15)
            assert not self.cookies and not self.auth and not self.proxies
            assert "Cookie" not in self.headers and "Authorization" not in self.headers
            assert self.headers["Accept"] == (ACCEPT if url == SIMPLE else "*/*")
            state.calls.append((method, url))
            self.cookies.set("provider", "never-forward")
            reply = state.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            response = requests.Response()
            response.status_code = reply if type(reply) is int else 200
            response.headers["Location"] = "https://other.invalid/private"
            response._content = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            response._content_consumed = True
            return response

        def close(self):
            self.closed = True
            super().close()

    monkeypatch.setattr(requests, "Session", Session)
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid")
    return state


def test_one_session_per_prefetch_including_pagination(fake_transport):
    transport = fake_transport
    provider = ci_data.Advisories("osv")
    for scan in (provider, ci_data.Advisories("osv")):
        transport.replies.extend([page({}, hit("TEST-1", next_page_token="next")),
                                  page(hit("TEST-2")), record(), record("TEST-2")])
        scan.prefetch([A, B])
        scan.prefetch([A, B])
        assert scan.lookup(B) == ([], [])
        assert [row["cve"] for row in scan.checked(A)] == ["TEST-1", "TEST-2"]
        assert transport.sessions[-1].closed
    assert transport.calls == [("POST", POST), ("POST", POST), ("GET", GET + "TEST-1"),
                               ("GET", GET + "TEST-2")] * 2
    assert len(transport.sessions) == 2

    transport.replies.extend([{}, page({}, {}), {}])
    assert ci_data._fetch_json(SIMPLE) == {}
    provider.prefetch([C, "pkg:pypi/other@1"])
    assert provider.lookup("pkg:pypi/single@1") == ([], [])
    assert transport.calls[-3:] == [("GET", SIMPLE), ("POST", POST), ("POST", "https://api.osv.dev/v1/query")]
    assert len(transport.sessions) == 5 and all(s.closed for s in transport.sessions)


@pytest.mark.parametrize("reply,issue", [
    (302, "osv_detail_fetch_failed"), (404, "osv_detail_missing"),
    (OSError("interrupted"), "osv_detail_fetch_failed"),
    (b'{"id":1,"id":2}', "osv_detail_fetch_failed"), (b"{}" + b" " * 1023, "osv_detail_fetch_failed"),
])
def test_failure_does_not_retry_or_contaminate_the_next_detail(fake_transport, monkeypatch, reply, issue):
    monkeypatch.setattr(ci_data, "MAX_BYTES", 1024)
    fake_transport.replies.extend([page({}, hit("TEST-1", "TEST-2")), reply, record("TEST-2")])
    provider = ci_data.Advisories("osv")
    provider.prefetch([A, B])
    rows, issues = provider.lookup(A)
    assert issues == [issue] and [row["cve"] for row in rows] == ["TEST-2"]
    assert fake_transport.calls == [("POST", POST), ("GET", GET + "TEST-1"), ("GET", GET + "TEST-2")]
    session, = fake_transport.sessions
    assert session.closed and not session.cookies


def test_unexpected_error_closes_session_and_leaves_no_cached_success(fake_transport):
    fake_transport.replies.extend([page({}, hit("TEST-1")), LookupError("interrupted"), page({}, {})])
    provider = ci_data.Advisories("osv")
    with pytest.raises(LookupError, match="interrupted"):
        provider.prefetch([A, B])
    session, = fake_transport.sessions
    assert session.closed and not session.cookies
    provider.prefetch([A, B])
    assert len(fake_transport.sessions) == 2 and fake_transport.sessions[-1].closed
    assert fake_transport.calls[-1] == ("POST", POST)


def test_offline_snapshot_and_injected_fetch_need_no_session(tmp_path, monkeypatch, fake_transport):
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text("[]", encoding="utf-8")
    local = ci_data.Advisories("osv", snapshot=snapshot, offline=True)
    local.prefetch([A, B])
    assert local.lookup(A) == ([], [])
    with pytest.raises(ValueError):
        ci_data.Advisories("osv", offline=True)
    calls = []

    def fetch(url, payload=None):
        calls.append(url)
        return page({}, hit("TEST-1")) if payload else record()

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    online = ci_data.Advisories("osv")
    online.prefetch([A, B])
    assert online.checked(A)[0]["cve"] == "TEST-1"
    assert calls == [POST, GET + "TEST-1"] and not fake_transport.sessions


def test_no_session_until_a_request_is_permitted(fake_transport, monkeypatch):
    from scripts import osv_batch

    provider = ci_data.Advisories("osv")
    provider.prefetch(["invalid", "pkg:npm/demo@file%3Aprivate"])
    assert provider.lookup("invalid") == ([], ["osv_unsupported_package"])
    monkeypatch.setattr(osv_batch, "MAX_SECONDS", 0)
    provider.prefetch([A, B])
    assert provider.lookup(A) == provider.lookup(B) == ([], ["osv_batch_request_limit"])
    assert not fake_transport.sessions


def test_batch_redirect_never_follows_or_retries(fake_transport):
    fake_transport.replies.append(302)
    provider = ci_data.Advisories("osv")
    provider.prefetch([A, B])
    assert provider.lookup(A) == provider.lookup(B) == ([], ["osv_batch_fetch_failed"])
    assert fake_transport.calls == [("POST", POST)]
    session, = fake_transport.sessions
    assert session.closed and not session.cookies


def test_batch_transport_is_scoped_to_fixed_osv_endpoints(fake_transport, monkeypatch):
    from scripts import osv_batch

    def unexpected_urls(purls, *, fetch):
        for url, payload in ((SIMPLE, None), (POST, None), (GET + "TEST-1", {}), (POST + ".invalid", {})):
            with pytest.raises(ValueError, match="Invalid OSV batch endpoint"):
                fetch(url, payload)
        return {}

    monkeypatch.setattr(osv_batch, "batch_lookup", unexpected_urls)
    ci_data.Advisories("osv").prefetch([A, B])
    assert not fake_transport.sessions
