"""Offline HTTP adapter for the two opt-in, full-feed downloads."""
import gzip
import hashlib
import json
import os
from datetime import datetime
from types import SimpleNamespace

import pytest
import requests

from scripts import risk, risk_data, risk_fetch


_KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
_EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
_DAILY = "epss_scores-2099-02-01.csv.gz"
_KEY = "CVE-2099-1111"
_SECRET = "private-example"
_KEV = json.dumps({
    "catalogVersion": "2099.02.01", "dateReleased": "2099-02-01T12:00:00Z", "count": 1,
    "vulnerabilities": [{
        "cveID": _KEY, "dateAdded": "2099-01-30", "dueDate": "2099-02-28",
        "vendorProject": _SECRET, "product": "Demo", "vulnerabilityName": "Authored example",
        "shortDescription": "Synthetic", "requiredAction": "Update",
    }],
}).encode()
_CSV = (f"#model_version:v2099.01.01,score_date:2099-02-01\ncve,epss,percentile\n{_KEY},0,0.1\n").encode()
_EPSS = gzip.compress(_CSV, mtime=0)


class _Body:
    def __init__(self):
        self.blocks = [_KEV]
        self.read = self.closed = False

    def stream(self, size, decode_content):
        assert 0 < size <= 65536
        self.read = True
        for block in self.blocks:
            if isinstance(block, Exception):
                raise block
            yield block

    def close(self):
        self.closed = True

    release_conn = close


@pytest.fixture(autouse=True)
def transport(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network access or ambient credentials")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.sessions.get_netrc_auth", forbidden)
    monkeypatch.setattr(risk_fetch.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", _SECRET)
    response = requests.Response()
    response.status_code = 200
    response.raw = _Body()
    response.calls = []
    response.follow_up = None

    original = requests.Session.__init__

    def seed_cookie(session):
        original(session)
        session.cookies.set("session", _SECRET)

    def send(adapter, request, **kwargs):
        response.calls.append((request, kwargs))
        if len(response.calls) > 2:
            pytest.fail("Repeated redirect")
        result = response if len(response.calls) == 1 else response.follow_up
        result.request = request
        result.url = request.url
        return result

    monkeypatch.setattr(requests.Session, "__init__", seed_cookie)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    yield response
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("source,url,raw,expected,suffix", [
    ("kev", _KEV_URL, _KEV, {_KEY: "2099-01-30"}, ".json"),
    ("epss", _EPSS_URL, _EPSS, {_KEY: (0.0, 0.1)}, ".csv.gz"),
])
def test_one_exact_request_and_private_validated_snapshot(
        tmp_path, transport, monkeypatch, source, url, raw, expected, suffix):
    reader = getattr(risk_data, "read_" + source)
    paths = []

    def inspect(path):
        assert path.parent.parent == tmp_path and path.name.endswith(suffix)
        assert path.read_bytes() == raw
        if os.name == "posix":
            assert not (path.stat().st_mode & 0o077 or path.parent.stat().st_mode & 0o077)
        paths.append(path)
        return reader(path)

    monkeypatch.setattr(risk_data, "read_" + source, inspect)
    transport.raw.blocks = [raw[:1], raw[1:12], raw[12:]]
    transport.headers["Set-Cookie"] = "unused=" + _SECRET
    if source == "kev":
        transport.headers["Content-Length"] = str(len(raw))
    else:
        transport.headers["Transfer-Encoding"] = "chunked"
    index, metadata = risk_fetch.fetch_snapshot(source)
    assert index == expected and metadata == {
        "source": source, "transport": "https", "source_url": url, "date": "2099-02-01",
        "sha256": hashlib.sha256(raw).hexdigest(), "records": 1,
        "version": "2099.02.01" if source == "kev" else "v2099.01.01",
    }
    assert len(paths) == 1 and not paths[0].parent.exists()
    assert transport.raw.closed and transport.raw.read
    (request, options), = transport.calls
    assert request.method == "GET" and request.url == url and request.body is None
    assert "Cookie" not in request.headers and "Authorization" not in request.headers
    assert request.headers["Accept-Encoding"] == "identity"
    assert _KEY not in str(request.headers) and _SECRET not in str(request.headers)
    assert options["stream"] is True and options["timeout"] == (5, 15)
    assert not options["proxies"] and options["verify"] is True


def _reject(source="kev"):
    with pytest.raises(ValueError) as error:
        risk_fetch.fetch_snapshot(source)
    assert str(error.value) == f"Unable to fetch {source.upper()} snapshot"
    assert error.value.__suppress_context__


@pytest.mark.parametrize("source", ["https://example.invalid", "epss?key=private", "KEV", "", None])
def test_only_known_sources_can_request_a_snapshot(transport, source):
    with pytest.raises(ValueError, match="^Unknown risk source$"):
        risk_fetch.fetch_snapshot(source)
    assert not transport.calls


@pytest.mark.parametrize("status", [206, 301, 302, 307, 308, 404, 503])
def test_unexpected_status_never_consumes_or_follows(transport, status):
    transport.status_code = status
    transport.headers["Location"] = "https://redirect.invalid/" + _SECRET
    _reject()
    assert len(transport.calls) == 1 and transport.raw.closed and not transport.raw.read


def _redirect(transport, location=_DAILY):
    transport.status_code = 302
    transport.headers.update({"Location": location, "Set-Cookie": "session=" + _SECRET})
    second = transport.follow_up = requests.Response()
    second.status_code = 200
    second.raw = _Body()
    second.raw.blocks = [_EPSS]
    return second


@pytest.mark.parametrize("prefix", ["", "/", "https://epss.empiricalsecurity.com/"])
def test_first_can_select_one_dated_file_without_cookies_or_redirect_body(transport, prefix):
    second = _redirect(transport, prefix + _DAILY)
    index, metadata = risk_fetch.fetch_snapshot("epss")
    assert index == {_KEY: (0.0, 0.1)} and metadata["date"] == "2099-02-01"
    assert metadata["source_url"] == _EPSS_URL and metadata["transport"] == "https"
    assert metadata["sha256"] == hashlib.sha256(_EPSS).hexdigest()
    assert transport.raw.closed and not transport.raw.read
    assert second.raw.closed and second.raw.read
    assert [r.url for r, _ in transport.calls] == [_EPSS_URL, "https://epss.empiricalsecurity.com/" + _DAILY]
    for request, options in transport.calls:
        assert request.method == "GET" and request.body is None
        assert "Cookie" not in request.headers and "Authorization" not in request.headers
        assert request.headers["Accept-Encoding"] == "identity"
        assert not options["proxies"] and options["verify"] is True


def test_fetched_scores_use_local_enrichment_and_age_rules(transport, monkeypatch):
    _redirect(transport)
    monkeypatch.setattr(risk, "datetime", SimpleNamespace(now=lambda tz: datetime(2099, 2, 4, tzinfo=tz)))
    args = SimpleNamespace(kev=None, epss=None, fetch_kev=False, fetch_epss=True, risk_max_age_days=2)
    signals = risk.load(args)
    rows = [{"cve": "TEST-Demo", "aliases": [_KEY.lower()]}]
    signals.enrich(rows)
    summary = signals.summarize(rows, rows)
    source = summary["sources"]["epss"]
    assert source["source_url"] == _EPSS_URL and source["transport"] == "https"
    assert source["age_days"] == 3 and source["stale"] and summary["coverage"] == "partial"
    assert rows[0]["risk"]["epss"]["max_probability"] == 0 and summary["epss_findings"] == 1
    assert len(transport.calls) == 2


@pytest.mark.parametrize("location", [
    "", _EPSS_URL, _KEV_URL, "https://example.invalid/" + _DAILY, "http://epss.empiricalsecurity.com/" + _DAILY,
    "https://epss.empiricalsecurity.com:443/" + _DAILY, "https://epss.empiricalsecurity.com@invalid/" + _DAILY,
    "//epss.empiricalsecurity.com/" + _DAILY, "/" + _DAILY + "?a=1", _DAILY + "#fragment", _DAILY + "\n",
    "../" + _DAILY, "./" + _DAILY, "/" + _DAILY + "/", "%2F" + _DAILY, "epss_scores-2099-02-29.csv.gz",
    "epss_scores-2099-2-1.csv.gz", "epss_scores-0000-01-01.csv.gz", "epss_scores-2099-01-01.csv",
])
def test_only_exact_daily_location_allowed(transport, location):
    _redirect(transport, location)
    _reject("epss")
    assert len(transport.calls) == 1 and transport.raw.closed and not transport.raw.read


@pytest.mark.parametrize("source,status", [("kev", 302), ("epss", 301), ("epss", 303), ("epss", 307), ("epss", 308)])
def test_exact_daily_location_still_requires_first_302(transport, source, status):
    _redirect(transport)
    transport.status_code = status
    _reject(source)
    assert len(transport.calls) == 1 and transport.raw.closed and not transport.raw.read


def test_second_redirect_never_followed(transport):
    second = _redirect(transport)
    second.status_code = 302
    second.headers["Location"] = _DAILY
    _reject("epss")
    assert len(transport.calls) == 2 and second.raw.closed and not second.raw.read


def test_dated_file_must_agree_with_score_date(transport):
    second = _redirect(transport, "epss_scores-2099-02-02.csv.gz")
    _reject("epss")
    assert len(transport.calls) == 2 and second.raw.closed and second.raw.read


def test_redirect_does_not_restart_the_budget(transport, monkeypatch):
    _redirect(transport)
    times = iter((0, 0, 65))
    monkeypatch.setattr(risk_fetch, "time", SimpleNamespace(monotonic=lambda: next(times)))
    _reject("epss")
    assert len(transport.calls) == 1


@pytest.mark.parametrize("headers", [
    {"Content-Length": value} for value in ("0", " ", "+1", "1.5", "-1", "12, 12", "9" * 100,
                                           str(risk_data._MAX_KEV_BYTES + 1))
] + [
    {"Content-Encoding": "gzip"}, {"Content-Range": "bytes 0-19/100"}, {"Transfer-Encoding": "gzip"},
    {"Transfer-Encoding": "chunked", "Content-Length": "10"},
])
def test_invalid_headers_stop_before_body(transport, headers):
    transport.headers.update(headers)
    _reject()
    assert transport.raw.closed and not transport.raw.read


@pytest.mark.parametrize("change", ["too_short", "too_long", "interrupted", "timeout", "empty", "large", "slow"])
def test_failed_transfer_cannot_be_parsed_as_a_complete_snapshot(transport, monkeypatch, change):
    def forbidden(path):
        pytest.fail("Partial data must never reach the parser")

    monkeypatch.setattr(risk_data, "read_kev", forbidden)
    if change == "too_short":
        transport.headers["Content-Length"] = str(len(_KEV) + 1)
    elif change == "too_long":
        transport.headers["Content-Length"] = str(len(_KEV) - 1)
    elif change == "interrupted":
        transport.raw.blocks = [_KEV, requests.exceptions.ChunkedEncodingError(_SECRET)]
    elif change == "timeout":
        transport.raw.blocks = [requests.ReadTimeout(_SECRET)]
    elif change == "empty":
        transport.raw.blocks = []
    elif change == "large":
        monkeypatch.setattr(risk_data, "_MAX_KEV_BYTES", len(_KEV) - 1)
        transport.raw.blocks = [_KEV[:-1], _KEV[-1:]]
    else:
        times = iter((0, 0, 1, 120))
        monkeypatch.setattr(risk_fetch, "time", SimpleNamespace(monotonic=lambda: next(times)))
        transport.raw.blocks = [_KEV[:-1], _KEV[-1:]]
    _reject()
    assert transport.raw.closed


@pytest.mark.parametrize("source,raw", [
    ("kev", _KEV[:-1]), ("kev", _KEV.replace(b'"count": 1', b'"count": 2')),
    ("epss", _CSV), ("epss", _EPSS[:-1]), ("epss", _EPSS + _EPSS),
    ("epss", gzip.compress(_CSV.split(_KEY.encode())[0], mtime=0)),
])
def test_full_length_transport_still_requires_valid_catalog_or_gzip(transport, source, raw):
    transport.headers["Content-Length"] = str(len(raw))
    transport.raw.blocks = [raw]
    _reject(source)
    assert transport.raw.closed and transport.raw.read


def test_replaced_temporary_data_is_rejected(monkeypatch):
    reader = risk_data.read_kev

    def changed(path):
        path.write_bytes(_KEV + b" ")
        return reader(path)

    monkeypatch.setattr(risk_data, "read_kev", changed)
    _reject()


def test_short_write_is_cleaned_up_before_parsing(monkeypatch, transport):
    original = risk_fetch.tempfile.NamedTemporaryFile

    def short_write(**kwargs):
        stream = original(**kwargs)
        write = stream.write
        stream.write = lambda data: write(data[:-1])
        return stream

    monkeypatch.setattr(risk_fetch.tempfile, "NamedTemporaryFile", short_write)
    monkeypatch.setattr(risk_data, "read_kev", lambda path: pytest.fail("Incomplete write reached the parser"))
    _reject()
    assert transport.raw.closed
