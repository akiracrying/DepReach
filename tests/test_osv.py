"""Synthetic OSV records and offline provider contracts for CI and AutoFix."""
import hashlib
import json

import pytest

from scripts import ci_data
from scripts.ci_data import Advisories, Releases
from scripts.osv import OsvIndex


PURL = "pkg:pypi/demo-client@1.2.0"


@pytest.fixture(autouse=True)
def no_provider_traffic(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected network request")
    monkeypatch.setattr(ci_data.requests.Session, "request", forbidden)


def record(identifier="TEST-1", *, name="demo_client", ecosystem="PyPI", versions=(), ranges=(), **attrs):
    return {"id": identifier, "affected": [{"package": {"name": name, "ecosystem": ecosystem},
                                            "versions": list(versions), "ranges": list(ranges)}], **attrs}


def interval(*events, kind="ECOSYSTEM"):
    return {"type": kind, "events": [{key: value} for key, value in events]}


def document(tmp_path, data):
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_only_explicit_fix_types_enter_the_local_projection():
    url = "https://example.invalid/commit/a"
    original = None
    for kind in ("WEB", "FIX", "fix", None):
        item = record(aliases=["CVE-2099-0001"], versions=["1.2.0"], references=[{"url": url, "type": kind}])
        index = OsvIndex([item])
        rows, gaps, bindings = index.lookup_with_fixes(PURL)
        assert (rows, gaps) == index.lookup(PURL)
        if original is None:
            original = rows
        assert original == rows and rows[0]["references"] == [url]
        expected = {(PURL, "CVE-2099-0001", "TEST-1"): ({"TEST-1", "CVE-2099-0001"}, (url,))}
        assert bindings == (expected if kind == "FIX" else {})
        bindings.clear()
        assert index.lookup_with_fixes("pkg:pypi/demo-client@1.2.1") == ([], [], {})
        assert index.lookup_with_fixes(PURL)[2] == (expected if kind == "FIX" else {})


def test_fix_projection_keeps_the_matching_record_and_its_direct_aliases():
    def source(name, version):
        return record(name, aliases=["CVE-2099-0001"], versions=[version],
                      references=[{"type": "FIX", "url": "https://example.invalid/" + name}] * 2)

    match, sibling = source("TEST-1", "1.2.0"), source("TEST-2", "2.0.0")
    index = OsvIndex([sibling, match])
    rows, gaps, bindings = index.lookup_with_fixes(PURL)
    assert (rows, gaps) == index.lookup(PURL) and gaps == ["osv_alias_disagreement"]
    key = PURL, "CVE-2099-0001", "TEST-1"
    assert bindings == {key: ({"TEST-1", "CVE-2099-0001"}, ("https://example.invalid/TEST-1",))}
    conflict = source("TEST-2", "1.2.0")
    both = OsvIndex([match, conflict]).lookup_with_fixes(PURL)[2]
    assert both[key] == bindings[key]
    assert both[PURL, key[1], "TEST-2"][1] == ("https://example.invalid/TEST-2",)
    assert not OsvIndex([match, match]).lookup_with_fixes(PURL)[2]


@pytest.mark.parametrize("bad", [None, 42, "file:///local", "https://user@example.invalid/path",
                                 "https://example.invalid/ ", "https://example.invalid/" + "a" * 1024])
def test_bad_fix_provenance_never_partially_selects_a_record(bad):
    refs = [{"type": "FIX", "url": url} for url in ("https://example.invalid/fix", bad)]
    index = OsvIndex([record(versions=["1.2.0"], references=refs)])
    assert index.lookup_with_fixes(PURL) == (*index.lookup(PURL), {})


def test_over_budget_fix_projection_does_not_truncate_to_an_apparent_match():
    refs = [{"type": "FIX", "url": f"https://example.invalid/{n}"} for n in range(9)]
    for records in ([record(versions=["1.2.0"], references=refs)],
                    [record(f"TEST-{i}", versions=["1.2.0"], references=refs[:1]) for i in range(129)]):
        index = OsvIndex(records)
        assert index.lookup_with_fixes(PURL) == (*index.lookup(PURL), {})


def test_bridge_alias_merges_existing_groups_and_excludes_other_packages_and_withdrawals():
    records = [
        record("GHSA-a", aliases=["TEST-1"], versions=["1.2.0"], references=[
            {"url": "https://example.invalid/a"}, {"url": "file:///private"},
        ]),
        record("CVE-2099-0001", aliases=["TEST-2"], versions=["1.2"]),
        record("TEST-bridge", aliases=["TEST-1", "TEST-2"], versions=["1.2.0"]),
        record("TEST-withdrawn", aliases=["TEST-1"], versions=["1.2.0"], withdrawn="2025-01-01T00:00:00Z"),
        record("TEST-other", name="other", aliases=["TEST-1"], versions=["1.2.0"]),
    ]
    index = OsvIndex(records)
    assert index.withdrawn == 1
    findings, issues = index.lookup(PURL)
    assert issues == [] and len(findings) == 1
    finding = findings[0]
    assert finding["cve"] == "CVE-2099-0001"
    assert finding["aliases"] == ["GHSA-a", "TEST-1", "TEST-2", "TEST-bridge"]
    assert {r["id"] for r in finding["source_records"]} == {"GHSA-a", "CVE-2099-0001", "TEST-bridge"}
    assert finding["references"] == ["https://example.invalid/a"]
    assert index.lookup("pkg:pypi/demo-client@1.2.1") == ([], [])


def test_disagreement_preserves_both_sources_and_blocks_candidate(tmp_path):
    records = [
        record("TEST-1", aliases=["TEST-2"], versions=["1.2.0"]),
        record("TEST-2", versions=["1.5.0"], database_specific={"severity": "CRITICAL"}),
    ]
    provider = Advisories(snapshot=document(tmp_path, records), offline=True)
    findings, issues = provider.lookup(PURL)
    assert issues == ["osv_alias_disagreement"]
    assert findings[0]["severity"] == "UNKNOWN"
    assert [r["matched"] for r in findings[0]["source_records"]] == [True, False]
    with pytest.raises(ValueError):
        provider.checked(PURL)


@pytest.mark.parametrize("version, fix", [
    ("1.0rc1", None), ("1.0", "1.5"), ("1.5rc1", "1.5"), ("1.5", None),
    ("1.9", None), ("2.0rc1", None), ("2.0", "2.5"), ("2.4", "2.5"), ("2.5", None),
])
def test_unordered_events_use_only_the_fix_of_the_affected_branch(version, fix):
    ranges = [interval(("introduced", "2"), ("fixed", "2.5"), ("introduced", "1"), ("fixed", "1.5"))]
    findings, issues = OsvIndex([record(ranges=ranges)]).lookup(f"pkg:pypi/Demo.Client@{version}")
    assert not issues
    assert [f["osv_fix_versions"] for f in findings] == ([[fix]] if fix else [])


@pytest.mark.parametrize("op, expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_endpoints_and_non_fixes(op, expected):
    index = OsvIndex([record(ranges=[interval(("introduced", "0"), (op, "1.2"))])])
    findings, issues = index.lookup(PURL)
    assert bool(findings) is expected and not issues
    earlier, issues = index.lookup("pkg:pypi/demo-client@0.9")
    assert not issues and earlier[0]["osv_fix_versions"] == (["1.2"] if op == "fixed" else [])
    assert index.lookup("pkg:pypi/demo-client@1.3") == ([], [])


def test_limits_filter_whole_range_without_manufacturing_an_endpoint():
    ranges = [interval(("introduced", "0"), ("limit", "1"), ("limit", "3"), ("fixed", "2"))]
    index = OsvIndex([record(ranges=ranges)])
    findings, issues = index.lookup(PURL)
    assert not issues and findings[0]["osv_fix_versions"] == ["2"]
    assert index.lookup("pkg:pypi/demo-client@3") == ([], [])


@pytest.mark.parametrize("purl, ecosystem, name, version", [
    ("pkg:npm/%40scope/client@1.2.3", "npm", "@scope/client", "1.2.3"),
    ("pkg:maven/example.group/client@1.2.3", "Maven", "example.group:client", "1.2.3"),
    ("pkg:golang/example.org/Client@v1.2.3", "Go", "example.org/Client", "1.2.3"),
    ("pkg:nuget/Client@1.2.3", "NuGet", "CLIENT", "1.2.3"),
    ("pkg:composer/vendor/client@1.2.3", "Packagist", "VENDOR/CLIENT", "1.2.3"),
])
def test_exact_versions_are_namespace_and_ecosystem_specific(purl, ecosystem, name, version):
    records = [record(name=name, ecosystem=ecosystem, versions=[version]),
               record("TEST-wrong", name="other", ecosystem=ecosystem, versions=[version])]
    findings, issues = OsvIndex(records).lookup(purl)
    assert not issues and [f["cve"] for f in findings] == ["TEST-1"]


def test_semver_numeric_prerelease_identifiers_build_metadata_and_go_v_prefix():
    interval_ = interval(("introduced", "1.0.0-beta.2"), ("fixed", "1.0.0"), kind="SEMVER")
    index = OsvIndex([record(name="@scope/client", ecosystem="npm", ranges=[interval_]),
                      record(name="example.org/app", ecosystem="Go", ranges=[interval_])])
    for prefix in ("pkg:npm/%40scope/client@", "pkg:golang/example.org/app@v"):
        findings, issues = index.lookup(prefix + "1.0.0-beta.10")
        assert not issues and findings[0]["osv_fix_versions"] == ["1.0.0"]
        assert index.lookup(prefix + "1.0.0%2Bbuild") == ([], [])


def test_unresolved_ranges_cannot_clear_a_candidate():
    assert OsvIndex([record()]).lookup(PURL) == ([], ["osv_affected_versions_missing"])
    assert OsvIndex([]).lookup("pkg:generic/demo@1") == ([], ["osv_unsupported_package"])
    commit_range = interval(("introduced", "0"), ("fixed", "deadbeef"), kind="GIT")
    assert OsvIndex([record(ranges=[commit_range])]).lookup(PURL) == ([], ["osv_range_unresolved"])
    explicit = record(versions=["1.2.0"], ranges=[commit_range])
    findings, issues = OsvIndex([explicit]).lookup(PURL)
    assert not issues and findings[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("kind, vector, score, level", [
    ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5, "HIGH"),
    ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
    ("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "CRITICAL"),
    ("CVSS_V3", "invalid", None, "MEDIUM"),
])
def test_cvss_record_and_package_severity(kind, vector, score, level):
    row = record(versions=["1.2.0"], database_specific={"severity": "MODERATE"})
    row["affected"][0]["severity"] = [{"type": kind, "score": vector}]
    findings, issues = OsvIndex([row]).lookup(PURL)
    assert not issues and (findings[0]["score"], findings[0]["severity"]) == (score, level)


def test_osv_pagination_cache_and_query_minimization(monkeypatch):
    calls = []

    def fetch(url, payload):
        calls.append((url, payload))
        if "page_token" not in payload:
            return {"vulns": [record(versions=["1.2.0"])], "next_page_token": "second-page"}
        return {"vulns": [record("TEST-2", versions=["1.2.0"])]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    provider = Advisories("osv")
    purl = PURL + "?location=private#src/project"
    findings, issues = provider.lookup(purl)
    assert not issues and [f["cve"] for f in findings] == ["TEST-1", "TEST-2"]
    assert provider.checked(purl) == findings
    query = {"package": {"ecosystem": "PyPI", "name": "demo-client"}, "version": "1.2.0"}
    endpoint = "https://api.osv.dev/v1/query"
    assert calls == [(endpoint, query), (endpoint, {**query, "page_token": "second-page"})]


def test_unsupported_queries_never_contact_osv():
    provider = Advisories("osv")
    for purl in ("pkg:pypi/client", "pkg:generic/client@1"):
        assert provider.lookup(purl) == ([], ["osv_unsupported_package"])


@pytest.mark.parametrize("data", [
    {"error": "failed"}, {"message": "failed"}, {"vulns": {}}, {"vulns": [{"id": "test", "affected": [None]}]},
    {"vulns": [], "next_page_token": 0}, {"vulns": [None]}, {"next_page_token": "again"},
])
def test_bad_osv_response_or_unfinished_pagination_is_not_clean(monkeypatch, data):
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *args: data)
    with pytest.raises((ValueError, RuntimeError)):
        Advisories("osv").lookup(PURL)


def test_unrelated_server_results_are_not_clean(monkeypatch):
    data = {"vulns": [record(name="unrelated", versions=["1.2.0"])]}
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *args: data)
    assert Advisories("osv").lookup(PURL) == ([], ["osv_package_mismatch"])


def test_server_disagreement_keeps_finding_but_blocks_autofix(monkeypatch):
    data = {"vulns": [record(versions=["2.0"])]}
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *args: data)
    provider = Advisories("osv")
    findings, issues = provider.lookup(PURL)
    assert issues == ["osv_server_disagreement"]
    assert [row["cve"] for row in findings] == ["TEST-1"]
    with pytest.raises(ValueError):
        provider.checked(PURL)


def test_empty_success_and_withdrawn_response_is_inconsistent(monkeypatch):
    for data in ({}, {"vulns": []}):
        monkeypatch.setattr(ci_data, "_fetch_json", lambda *args: data)
        assert Advisories("osv").lookup(PURL) == ([], [])
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *args: {"vulns": [record(withdrawn="2025-01-01T00:00:00Z")]})
    assert Advisories("osv").lookup(PURL) == ([], ["osv_detail_withdrawn"])


@pytest.mark.parametrize("invalid", [
    {"severity": [None]}, {"references": [None]}, {"database_specific": None},
    {"details": None}, {"affected": 42}, {"withdrawn": "false"},
])
def test_invalid_record_fields_fail_closed(invalid):
    row = record(versions=["1.2.0"])
    row.update(invalid)
    with pytest.raises(ValueError):
        OsvIndex([row]).lookup(PURL)


def test_offline_snapshot_fingerprint_withdrawal_and_pagination(tmp_path):
    path = document(tmp_path, {"vulns": [record(withdrawn="2025-01-01T00:00:00Z")]})
    provider = Advisories(snapshot=path, offline=True)
    assert provider.lookup(PURL) == ([], [])
    assert provider.info == {"mode": "snapshot", "source": "osv", "records": 1, "withdrawn": 1,
                             "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    with pytest.raises(ValueError):
        Advisories(source="osv", offline=True)
    with pytest.raises(ValueError):
        Advisories(snapshot=document(tmp_path, {"vulns": [], "next_page_token": "more"}))
    path.write_text('{"vulns": [], "vulns": []}', encoding="utf-8")
    with pytest.raises(ValueError):
        Advisories(snapshot=path)


def test_release_snapshot_exact_identity_and_no_fallback(tmp_path):
    row = {"info": {"name": "Demo_Client", "version": "2.0"}}
    provider = Releases(snapshot=document(tmp_path, row), network=True)
    assert provider.info["mode"] == "snapshot"
    assert provider.lookup("demo.client", "2.0") == row
    assert provider.lookup("demo-client", "2.1") is None
    assert Releases().lookup("demo-client", "2.0") is None
    duplicate = {"info": {"name": "demo.client", "version": "2.0"}}
    with pytest.raises(ValueError):
        Releases(snapshot=document(tmp_path, [row, duplicate]))


@pytest.mark.parametrize("data", [{}, [None], {"info": None}, {"info": {"name": "demo", "version": 1}}])
def test_malformed_release_document(tmp_path, data):
    with pytest.raises(ValueError):
        Releases(snapshot=document(tmp_path, data))


def test_release_network_and_fixed_http_policy(monkeypatch):
    calls = []

    class Response:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def iter_content(self, chunk_size):
            yield b'{"info":'
            yield b' {"name":"demo-client", "version": "2.0"}}'

    def request(session, method, url, **kwargs):
        assert not session.trust_env and not kwargs["allow_redirects"] and kwargs["stream"]
        assert kwargs["timeout"] and kwargs["json"] is None
        calls.append((method, url))
        return Response()

    monkeypatch.setattr(ci_data.requests.Session, "request", request)
    releases = Releases(network=True)
    assert releases.lookup("Demo_Client", "2.0")["info"]["name"] == "demo-client"
    assert calls == [("GET", "https://pypi.org/pypi/demo-client/2.0/json")]
    with pytest.raises(ValueError):
        releases.lookup("demo-client", "1.0/../private")
    with pytest.raises(ValueError):
        releases.lookup("../private", "2.0")
    assert len(calls) == 1
    Response.status_code = 404
    assert releases.lookup("demo-client", "1.0") is None
    Response.status_code = 302
    with pytest.raises(RuntimeError):
        releases.lookup("demo-client", "1.1")
    Response.status_code = 200
    monkeypatch.setattr(ci_data, "MAX_BYTES", 10)
    with pytest.raises(ValueError):
        releases.lookup("demo-client", "1.2")
