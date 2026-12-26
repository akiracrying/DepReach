"""Offline risk feeds made from invented CVEs. No live catalog or score file."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import risk_data


_CVE = "CVE-2025-999999"
_OTHER = "CVE-2024-0001"
_PRIVATE = "private-do-not-report"
_HEADER = b"#model_version:v2025.03.14,score_date:2025-10-01T00:00:00+0000\ncve,epss,percentile\n"
_ROW = b"CVE-2025-999999,0.61000,0.95000\n"


@pytest.fixture(autouse=True)
def forbid_external_io(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or external tools for risk snapshots")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def _row(key=_CVE, **fields):
    return {"cveID": key, "dateAdded": "2025-09-30", "dueDate": "2025-10-20",
            "vendorProject": _PRIVATE, "product": "Demo", "vulnerabilityName": "Authored example",
            "shortDescription": "Synthetic", "requiredAction": "Update", **fields}


def _kev(*rows, **fields):
    return json.dumps({"catalogVersion": "2025.10.01", "dateReleased": "2025-10-01T12:00:00.004Z",
                       "count": len(rows), "vulnerabilities": rows, **fields}).encode()


def _file(tmp_path, raw, suffix):
    path = tmp_path / (_PRIVATE + suffix)
    path.write_bytes(raw)
    return path


def _reject(reader, path):
    with pytest.raises(ValueError) as error:
        reader(path)
    assert str(error.value) in {"Invalid EPSS snapshot", "Invalid KEV snapshot"}
    assert _PRIVATE not in str(error.value)


def test_kev_only_return_dates_and_provenance(tmp_path):
    raw = b"\xef\xbb\xbf" + _kev(
        _row(notes="https://" + _PRIVATE, forensicTriage="No", knownRansomwareCampaignUse="Unknown"),
        _row(_OTHER, dateAdded="2024-02-29", cwes=["CWE-1", "CWE-1024"], forensicTriage="Yes",
             knownRansomwareCampaignUse="Known", extra=_PRIVATE))
    path = _file(tmp_path, raw, ".json")
    index, metadata = risk_data.read_kev(path)
    assert index == {_CVE: "2025-09-30", _OTHER: "2024-02-29"}
    assert metadata == {"source": "kev", "date": "2025-10-01", "version": "2025.10.01",
                        "records": 2, "sha256": hashlib.sha256(raw).hexdigest()}
    assert _PRIVATE not in json.dumps((index, metadata))
    assert path.read_bytes() == raw


@pytest.mark.parametrize("data", [
    b"", b"[]", b"null", b"{", b"\xff", _kev(), _kev(None), _kev({}), _kev([]),
    _kev(_row(), _row()), _kev(_row(), _row(dateAdded="2025-10-01")),
    _kev(_row(), count=True), _kev(_row(), count=1.0), _kev(_row(), count="1"),
    _kev(_row(), count=0), _kev(_row(), count=2), _kev(_row(), count=None),
    _kev(_row(), dateReleased="2025-10-01"), _kev(_row(), dateReleased="2025-10-01T23:60:45Z"),
    _kev(_row(), dateReleased="2025-10-01T12:00:00"), _kev(_row(), dateReleased="2025-02-30T00:00:00Z"),
    _kev(_row(), catalogVersion=_PRIVATE), _kev(_row(), catalogVersion="2025.01.01\n"),
    _kev(_row(), catalogVersion="2025.02.29"), _kev(_row(), catalogVersion=2025),
    _kev(_row(), catalogVersion="2025.10.02"), _kev(_row(), count=1000000),
    _kev(_row(dateAdded="2025-10-02")), _kev(_row(dateAdded="2025-02-29")),
    _kev(_row(dateAdded="2025-9-01")), _kev(_row(dueDate="2025-09-29")),
    _kev(_row(dueDate=None)), _kev(_row(cwes=["CWE-X"])), _kev(_row(cwes=None)),
    _kev(_row(knownRansomwareCampaignUse="Sometimes")), _kev(_row(forensicTriage=True)),
    _kev(_row(extra=float("nan"))), _kev(_row(extra=float("inf"))), _kev(_row(notes={})),
    _kev(_row()).replace(b'"count":', b'"count":1,"count":'),
    _kev(_row()).replace(b'"cveID":', b'"cveID":"private-do-not-report","cveID":'),
])
def test_kev_invalid_or_partial_feed_is_not_an_empty_index(tmp_path, data):
    _reject(risk_data.read_kev, _file(tmp_path, data, ".json"))


@pytest.mark.parametrize("key", list(_row()))
def test_kev_requires_nonempty_cisa_fields(tmp_path, key):
    row = _row()
    row.pop(key)
    _reject(risk_data.read_kev, _file(tmp_path, _kev(row), ".json"))
    row[key] = "   "
    _reject(risk_data.read_kev, _file(tmp_path, _kev(row), ".json"))


@pytest.mark.parametrize("cve", [
    "", "cve-2025-1234", "CVE-202X-0012", "CVE-2025-123", "CVE-025-1234", "GHSA-1234-1234-1234",
    "CVE-2025-" + "0" * 20, "CVE-2025-１２３４", "CVE-2025-1234 ", _PRIVATE, "CVE-2025-1234\n",
])
def test_both_readers_require_exact_cve_identity(tmp_path, cve):
    _reject(risk_data.read_kev, _file(tmp_path, _kev(_row(cve)), ".json"))
    _reject(risk_data.read_epss, _file(tmp_path, _HEADER + cve.encode() + b",0.5,0.5\n", ".csv"))


@pytest.mark.parametrize("compressed", [True, False])
@pytest.mark.parametrize("timestamp", ["2025-10-01", "2025-10-01T00:00:00+0000",
                                       "2025-10-01T00:00:00.000Z", "2025-10-01T00:00:00+00:00"])
@pytest.mark.parametrize("spacing", ["", " "])
def test_daily_scores_with_header_and_exact_file_digest(tmp_path, compressed, timestamp, spacing):
    head = f"#model_version:v2025.03.14,{spacing}score_date:{timestamp}\n".encode()
    data = head + b"cve,epss,percentile\n" + _ROW + b"CVE-2024-0001,0,1.00000\n"
    raw = gzip.compress(data, mtime=0) if compressed else data
    path = _file(tmp_path, raw, ".csv.gz" if compressed else ".csv")
    index, metadata = risk_data.read_epss(path)
    assert index == {_CVE: (0.61, 0.95), _OTHER: (0.0, 1.0)}
    assert metadata == {"source": "epss", "date": "2025-10-01", "version": "v2025.03.14",
                        "records": 2, "sha256": hashlib.sha256(raw).hexdigest()}
    assert path.read_bytes() == raw


@pytest.mark.parametrize("chunk", [1, 7, 32, 63, 512, 65536])
def test_split_lines_and_gzip_boundary_conditions(tmp_path, monkeypatch, chunk):
    monkeypatch.setattr(risk_data, "_CHUNK", chunk)
    lines = [f"CVE-2025-{n:04d},0.00001,0.00000" for n in range(1, 130)]
    data = b"\xef\xbb\xbf" + (_HEADER + "\n".join(lines).encode()).replace(b"\n", b"\r\n")
    raw = gzip.compress(data, mtime=0)
    monkeypatch.setattr(risk_data, "_MAX_EPSS_BYTES", len(data))
    index, meta = risk_data.read_epss(_file(tmp_path, raw, ".csv.gz"))
    assert meta["records"] == len(index) == len(lines)
    assert index["CVE-2025-0129"] == (0.00001, 0.0)
    assert meta["sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("data", [
    b"", _HEADER, _ROW, _HEADER + _ROW + _ROW, _HEADER + _ROW + _ROW.replace(b"0.61", b"0.10"),
    _HEADER + b"\n" + _ROW, _HEADER + _ROW + b"\n", _HEADER + _ROW + b"\r\n", _HEADER + b"cve,epss,percentile\n",
    _HEADER + b"CVE-2025-0001,0.3", _HEADER + _ROW.rstrip() + b",additional",
    _HEADER + b"X" * 300, _HEADER + b"\xff", _HEADER.replace(b"epss,percentile", b"percentile,epss") + _ROW,
    _HEADER.replace(b"score_date", b"unknown") + _ROW, _HEADER.replace(b"v2025.03.14", b"private-do-not-report") + _ROW,
    _HEADER.replace(b"v2025.03.14", b"v2025.02.29") + _ROW, _HEADER.replace(b"10-01", b"09-31") + _ROW,
    _HEADER.replace(b"2025-10", b"2024-10") + _ROW, _HEADER.replace(b"+0000", b"+0500") + _ROW,
    _HEADER.replace(b"+0000", b"+0000,private-do-not-report") + _ROW, _HEADER + b"#comment\n" + _ROW,
])
def test_no_fallback_to_undated_or_ambiguous_scores(tmp_path, data):
    _reject(risk_data.read_epss, _file(tmp_path, data, ".csv"))


@pytest.mark.parametrize("value", [
    b"", b"NaN", b"-Infinity", b"inf", b"0.1e-2", b"1e50000", b"+0", b"-0", b"-0.2", b" 0.1",
    b"0.2 ", b"00.1", b"2", b"1.00001", b"1.0000000000000000001", b"0.99999999999999999999",
    b"0.", b".5", b"0,5", b"0.1_0", b"0.0\x00", b"=A1",
])
def test_scores_and_percentiles_are_finite_unambiguous_decimals(tmp_path, value):
    for token in (b"0.61000", b"0.95000"):
        _reject(risk_data.read_epss, _file(tmp_path, _HEADER + _ROW.replace(token, value), ".csv"))


def test_corrupt_or_concatenated_gzip_rejected(tmp_path):
    data = _HEADER + _ROW
    raw = gzip.compress(data, mtime=0)
    for candidate in (data, raw[:-1], raw[:-8] + bytes(8), raw + b"trailing", raw + gzip.compress(b""),
                      gzip.compress(_HEADER) + gzip.compress(_ROW)):
        _reject(risk_data.read_epss, _file(tmp_path, candidate, ".csv.gz"))


def test_size_and_row_limits_apply_before_returning_any_index(tmp_path, monkeypatch):
    data = _HEADER + _ROW + b"CVE-2024-0001,0.0,1.0\n"
    raw = gzip.compress(data, mtime=0)
    compressed = _file(tmp_path, raw, ".csv.gz")
    plain = _file(tmp_path, data, ".csv")
    kev = _file(tmp_path, _kev(_row(), _row(_OTHER)), ".json")
    with monkeypatch.context() as limited:
        limited.setattr(risk_data, "_MAX_EPSS_BYTES", len(data) - 1)
        limited.setattr(risk_data, "_MAX_KEV_BYTES", kev.stat().st_size - 1)
        _reject(risk_data.read_epss, plain)
        _reject(risk_data.read_epss, compressed)
        _reject(risk_data.read_kev, kev)
    with monkeypatch.context() as limited:
        limited.setattr(risk_data, "_MAX_EPSS_GZIP", len(raw) - 1)
        _reject(risk_data.read_epss, compressed)
    monkeypatch.setattr(risk_data, "_MAX_EPSS_RECORDS", 1)
    monkeypatch.setattr(risk_data, "_MAX_KEV_RECORDS", 1)
    _reject(risk_data.read_kev, kev)
    _reject(risk_data.read_epss, plain)
    _reject(risk_data.read_epss, compressed)


@pytest.mark.parametrize("reader,raw", [
    (risk_data.read_kev, _kev(_row())), (risk_data.read_epss, _HEADER + _ROW),
])
def test_no_links_special_files_or_late_replacements(tmp_path, monkeypatch, reader, raw):
    path = _file(tmp_path, raw, ".snapshot")
    _reject(reader, tmp_path / _PRIVATE)
    _reject(reader, tmp_path)
    if os.name == "posix":
        link = tmp_path / "linked"
        link.symlink_to(path)
        _reject(reader, link)
        os.link(path, tmp_path / "other")
        _reject(reader, path)
        (tmp_path / "other").unlink()
    # Simulate the metadata returned by platforms without link creation
    # privileges and a change of identity between stat and open.
    original = Path.lstat
    for change in ({"st_nlink": 2}, {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT},
                   {"st_mode": stat.S_IFIFO}, {"st_ino": 0}):
        def altered(item):
            info = original(item)
            if item != path:
                return info
            attrs = {key: getattr(info, key) for key in ("st_mode", "st_nlink", "st_dev", "st_ino",
                                                         "st_size", "st_ctime_ns", "st_mtime_ns")}
            return SimpleNamespace(**{**attrs, **change})

        with monkeypatch.context() as modified:
            modified.setattr(Path, "lstat", altered)
            _reject(reader, path)
