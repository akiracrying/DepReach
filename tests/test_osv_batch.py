"""Entirely synthetic OSV server responses, including mid-scan changes."""
import json

import pytest

from scripts import ci_data, osv_batch
from scripts.osv_batch import batch_lookup


POST = "https://api.osv.dev/v1/querybatch"
GET = "https://api.osv.dev/v1/vulns/"
STAMP = "2026-04-04T10:11:12.123456789Z"
A = "pkg:pypi/demo-client@1.2.0"
B = "pkg:npm/%40team/client@1.2.0"
C = "pkg:golang/example.org/Client@v1.2.3"


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("No real provider requests allowed")
    monkeypatch.setattr(ci_data.requests.Session, "request", fail)


def stub(identifier="TEST-1", modified=STAMP):
    return {"id": identifier, "modified": modified}


def package(name="demo_client", ecosystem="PyPI", version="1.2.0"):
    return {"package": {"name": name, "ecosystem": ecosystem}, "versions": [version]}


def record(identifier="TEST-1", **changes):
    return {**stub(identifier), "affected": [package()], **changes}


def page(*results):
    return {"results": list(results)}


def hit(*ids, **changes):
    return {"vulns": [stub(ident) for ident in ids], **changes}


class API:
    def __init__(self, *responses, details=None):
        self.responses = iter(responses)
        self.details = details or {}
        self.posts, self.gets = [], []

    def __call__(self, url, payload=None):
        if payload is None:
            assert url.startswith(GET)
            self.gets.append(url)
            result = self.details[url.removeprefix(GET)]
        else:
            assert url == POST and set(payload) == {"queries"}
            self.posts.append(payload["queries"])
            result = next(self.responses)
        if isinstance(result, Exception):
            raise result
        return result


def test_query_minimization_deduplication_and_original_identity():
    private = "pkg:pypi/Demo.client@1.2.0?location=private&repository_url=https%3A%2F%2Fsecret.invalid#src/project"
    api = API(page(hit("TEST-1"), {}, {}, {}, {}, {}, {}, {}), details={"TEST-1": record()})
    purls = [private, A, B, C, "pkg:nuget/Client@1.0", "pkg:composer/Vendor/Client@1.0",
             "pkg:maven/example.group/client@1.0", "pkg:gem/client@1.0", "pkg:cargo/client@1.0", A]
    answer = batch_lookup(iter(purls), fetch=api)
    identities = [("PyPI", "demo-client", "1.2.0"), ("npm", "@team/client", "1.2.0"),
                  ("Go", "example.org/Client", "v1.2.3"), ("NuGet", "client", "1.0"),
                  ("Packagist", "vendor/client", "1.0"), ("Maven", "example.group:client", "1.0"),
                  ("RubyGems", "client", "1.0"), ("crates.io", "client", "1.0")]
    assert api.posts == [[{"package": {"ecosystem": eco, "name": name}, "version": version}
                          for eco, name, version in identities]]
    assert api.gets == [GET + "TEST-1"]
    assert set(answer) == set(purls)
    for key in [private, A]:
        findings, issues = answer[key]
        assert not issues and len(findings) == 1
        assert findings[0]["purl"] == key
        assert findings[0]["source_records"][0]["modified"] == STAMP
    for key in purls[2:-1]:
        assert answer[key] == ([], [])


@pytest.mark.parametrize("purl", [
    "not-a-package", "pkg:pypi/client", "pkg:generic/demo@1", "pkg:maven/client@1",
    "pkg:pypi/private/src/client@1", "pkg:npm/private/src/client@1",
    "pkg:pypi/x@https%3A%2F%2Fprivate.invalid", "pkg:pypi/x@file%3A%2Fetc%2Fsecret",
    "pkg:pypi/x@%2Fetc%2Fsecret", "pkg:npm/x@..%5Cprivate", "pkg:npm/x@1%0Atoken",
    "pkg:composer/vendor/subpackage/name@1", "pkg:golang/example.org/../pkg@v1",
    "pkg:pypi/" + "x" * 513 + "@1", "pkg:pypi/demo@" + "1" * 257,
])
def test_unsupported_identity_or_source_never_leaves_process(purl):
    assert batch_lookup([purl], fetch=API()) == {purl: ([], ["osv_unsupported_package"])}


def test_per_query_pagination_aliases_and_cross_package_detail_deduplication():
    api = API(
        page(hit("TEST-1", next_page_token="p2"), {}, {"next_page_token": "q2"}),
        page(hit("TEST-1", "TEST-2"), hit("TEST-1", next_page_token="q3")),
        page({}),
        details={
            "TEST-1": record(affected=[package(), package("example.org/Client", "Go", "v1.2.3"),
                                       package("@team/client", "npm")]),
            "TEST-2": record("TEST-2", aliases=["TEST-1", "CVE-2099-0001"]),
        },
    )
    results = batch_lookup([A, B, C], fetch=api)
    first, second, third = api.posts
    assert second == [{**first[0], "page_token": "p2"}, {**first[2], "page_token": "q2"}]
    assert third == [{**first[2], "page_token": "q3"}]
    assert api.gets == [GET + "TEST-1", GET + "TEST-2"]
    assert results[B] == ([], [])  # also named in TEST-1, absent from its own query
    assert all(not issues for _, issues in results.values())
    assert [row["cve"] for row in results[A][0]] == ["CVE-2099-0001"]
    assert len(results[A][0][0]["source_records"]) == 2
    assert [row["cve"] for row in results[C][0]] == ["TEST-1"]


def test_distinct_versions_cross_post_boundary_get_one_detail_and_separate_verdicts(monkeypatch):
    monkeypatch.setattr(osv_batch, "BATCH_SIZE", 1)
    second = "pkg:pypi/demo-client@2.0.0"
    api = API(page(hit("TEST-1")), page(hit("TEST-1")), details={"TEST-1": record()})
    result = batch_lookup([A, second], fetch=api)
    assert [queries[0]["version"] for queries in api.posts] == ["1.2.0", "2.0.0"]
    assert api.gets == [GET + "TEST-1"]
    assert result[A][0] and not result[A][1]
    assert result[second][0] and result[second][1] == ["osv_server_disagreement"]


@pytest.mark.parametrize("response", [
    None, [], {}, {"error": "failed"}, {"results": None}, page({}), page({}, {}, {}),
    {"results": [{}, {}], "next_page_token": "extra"}, {"results": [{}, {}], "error": {}},
    ValueError("provider private data"), RuntimeError("HTTP 500"), TimeoutError(),
])
def test_invalid_envelope_or_positional_count_cannot_shift_results(response):
    api = API(response)
    results = batch_lookup([A, B], fetch=api)
    assert all(not findings and issues for findings, issues in results.values())
    assert "private" not in repr(results) and not api.gets


@pytest.mark.parametrize("bad", [
    None, [], {"error": "failed"}, {"vulns": None}, {"vulns": {}}, {"vulns": [None]},
    {"vulns": [{"id": "TEST-1"}]}, {"vulns": [{"modified": STAMP}]}, {"vulns": [record()]},
    {"next_page_token": None}, {"next_page_token": 123}, {"next_page_token": "x" * 4097},
    {"next_page_token": "\n"}, {"next_page_token": " "},
])
def test_bad_row_is_local_to_its_package(bad):
    api = API(page(bad, {"vulns": []}))
    results = batch_lookup([A, B], fetch=api)
    assert results[A][1] and results[B] == ([], [])
    assert not api.gets


@pytest.mark.parametrize("identifier", [
    None, [], "", ".", "..", "../escape", "TEST-a%2Fb", "TEST-?extra", "TEST-#section",
    "TEST-1\n", "TEST-☃", "https://unknown.invalid", "TEST-\\redirect", "A" * 193,
])
def test_no_detail_request_from_unsafe_id(identifier):
    api = API(page(hit(identifier)))
    assert batch_lookup([A], fetch=api)[A] == ([], ["osv_batch_reference_invalid"])
    assert api.gets == []


def test_valid_case_sensitive_id_and_reference_urls_are_not_request_targets():
    identifier = "TEST-abc.1:rev_2"
    detail = record(identifier, references=[{"url": "https://private.invalid/a"}, {"url": "http://bad.invalid"}])
    api = API(page(hit(identifier)), details={"TEST-abc.1%3Arev_2": detail})
    rows, issues = batch_lookup([A], fetch=api)[A]
    assert not issues and rows[0]["references"] == ["https://private.invalid/a"]
    assert api.gets == [GET + "TEST-abc.1%3Arev_2"]


@pytest.mark.parametrize("modified", [
    None, 1, "", "2026-02-31T12:00:00Z", "2026-04-04", "2026-04-04T10:11:12",
    "2026-04-04T10:11:12+01:00", "2026-04-04T10:11:12.1234567890Z",
])
def test_invalid_revision_in_batch_rejected_even_if_detail_would_agree(modified):
    api = API(page({"vulns": [stub(modified=modified)]}))
    assert batch_lookup([A], fetch=api)[A][1] == ["osv_batch_reference_invalid"]
    assert not api.gets


def test_repeated_id_at_different_revisions_abstains_for_all_affected_queries():
    later = "2026-04-04T10:11:12.123456790Z"
    api = API(page(hit("TEST-1"), {"vulns": [stub(modified=later)]}, {}))
    result = batch_lookup([A, B, C], fetch=api)
    assert result[A] == result[B] == ([], ["osv_modified_mismatch"])
    assert result[C] == ([], []) and not api.gets


@pytest.mark.parametrize("fraction,detail", [
    ("085813", "085813876"), ("085810", "08581001"), ("000000", "0000001"),
    ("999999", "999999999"),
])
def test_microsecond_stub_preserves_finer_detail_evidence(fraction, detail):
    prefix = "2026-04-04T10:11:12."
    modified = prefix + detail + "Z"
    api = API(page({"vulns": [stub(modified=prefix + fraction + "Z")]}),
              details={"TEST-1": record(modified=modified)})
    findings, issues = batch_lookup([A], fetch=api)[A]
    assert not issues and len(findings) == 1
    assert findings[0]["source_records"][0]["modified"] == modified


@pytest.mark.parametrize("batch,detail", [
    ("12.085813876Z", "12.085813Z"), ("12.085813876Z", "12.085813877Z"),
    ("12.085813000Z", "12.085813876Z"), ("12.0858130Z", "12.085813876Z"),
    ("12.08581Z", "12.085810876Z"), ("12Z", "12.000000876Z"),
    ("12.085813Z", "12.085814Z"), ("12.085813Z", "12.085812999Z"),
    ("12.085813Z", "13.085813876Z"), ("12.085813Z", "12.0858138760Z"),
    ("12.085813Z", "12.085813876+00:00"), ("12.085813Z", "12.085813xyzZ"),
])
def test_only_batch_microsecond_truncation_is_compatible(batch, detail):
    prefix = "2026-04-04T10:11:"
    api = API(page({"vulns": [stub(modified=prefix + batch)]}),
              details={"TEST-1": record(modified=prefix + detail)})
    assert batch_lookup([A], fetch=api)[A] == ([], ["osv_modified_mismatch"])


@pytest.mark.parametrize("other", ["123456789", "123456000"])
@pytest.mark.parametrize("reverse", [True, False])
def test_every_stub_must_allow_the_detail_precision(other, reverse):
    stubs = [stub(modified=f"2026-04-04T10:11:12.{digits}Z") for digits in ("123456", other)]
    if reverse:
        stubs.reverse()
    api = API(page({"vulns": [stubs[0]]}, {"vulns": [stubs[1]]}), details={"TEST-1": record()})
    result = batch_lookup([A, B], fetch=api)
    assert result[A] == result[B] == ([], ["osv_modified_mismatch"])
    if other == "123456789":
        assert not api.gets  # Conflicting stubs never reach detail lookup.


@pytest.mark.parametrize("change,reason", [
    ({"id": "TEST-2"}, "osv_detail_invalid"),
    ({"withdrawn": STAMP}, "osv_detail_withdrawn"),
    ({"modified": "2026-02-31T10:11:12.123456789Z"}, "osv_modified_mismatch"),
    ({"affected": [package("other")]}, "osv_package_mismatch"),
])
def test_matching_microseconds_do_not_override_other_checks(change, reason):
    api = API(page({"vulns": [stub(modified="2026-04-04T10:11:12.123456Z")]}),
              details={"TEST-1": record(**change)})
    assert batch_lookup([A], fetch=api)[A] == ([], [reason])


def test_microsecond_stub_keeps_unsupported_npm_range_gap():
    affected = package("@team/client", "npm")
    del affected["versions"]
    affected["ranges"] = [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "deadbeef"}]}]
    api = API(page({"vulns": [stub(modified="2026-04-04T10:11:12.123456Z")]}),
              details={"TEST-1": record(affected=[affected])})
    findings, issues = batch_lookup([B], fetch=api)[B]
    assert findings and issues == ["osv_range_unresolved"]
    assert not findings[0]["osv_fix_versions"]


def test_fractional_zero_padding_is_equivalent():
    api = API(page({"vulns": [stub(modified="2026-04-04T10:11:12.001Z")]}),
              details={"TEST-1": record(modified="2026-04-04T10:11:12.001000000Z")})
    findings, issues = batch_lookup([A], fetch=api)[A]
    assert findings and not issues


@pytest.mark.parametrize("bad", [
    None, {}, [], record("OTHER-1"), record(modified="2026-04-04T10:11:12.123456788Z"),
    record(modified=None), record(withdrawn=STAMP), record(affected=[]), record(affected=[package("other")]),
    record(affected=[{**package(), "versions": 7}]), record(aliases=["../bad"]),
    record(error="bad"), record(next_page_token="extra"), OSError("private"), RuntimeError("HTTP 500"),
])
def test_failed_detail_does_not_hide_a_valid_peer_or_yield_empty_success(bad):
    api = API(page(hit("TEST-1", "TEST-2")), details={"TEST-1": bad, "TEST-2": record("TEST-2")})
    rows, issues = batch_lookup([A], fetch=api)[A]
    assert [r["cve"] for r in rows] == ["TEST-2"] and issues
    assert "private" not in repr(issues)


def test_missing_affected_versions_does_not_turn_server_hit_into_clean_result():
    api = API(page(hit("TEST-1")), details={"TEST-1": record(affected=[{**package(), "versions": []}])})
    findings, issues = batch_lookup([A], fetch=api)[A]
    assert findings and issues == ["osv_affected_versions_missing"]


def test_prefetched_gap_is_cached_and_blocks_candidate_recheck(monkeypatch):
    api = API(page(hit("TEST-1"), {}), details={"TEST-1": None})
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    provider = ci_data.Advisories("osv")
    provider.prefetch([A, B])
    provider.prefetch([B, A, B])
    assert provider.lookup(B) == ([], ["osv_detail_missing"])
    with pytest.raises(ValueError, match="Incomplete candidate search"):
        provider.checked(B)
    assert provider.checked(A) == []
    assert len(api.posts) == len(api.gets) == 1


@pytest.mark.parametrize("interval", [{}, {"type": "SEMVER"}, {"type": "ECOSYSTEM", "events": []}])
def test_incomplete_affected_ranges_are_explicit_even_with_a_server_match(interval):
    detail = record(affected=[{**package(), "ranges": [interval]}])
    api = API(page(hit("TEST-1")), details={"TEST-1": detail})
    rows, issues = batch_lookup([A], fetch=api)[A]
    assert rows and issues == ["osv_detail_invalid"]


@pytest.mark.parametrize("last", [
    page({"next_page_token": "loop"}), RuntimeError("HTTP 503"), page(), page({"error": "bad"}),
])
def test_failed_followup_keeps_known_findings_and_completed_neighbors(last):
    api = API(page(hit("TEST-1", next_page_token="loop"), {}), last, details={"TEST-1": record()})
    result = batch_lookup([A, B], fetch=api)
    assert result[A][0] and result[A][1]
    assert result[B] == ([], [])
    assert len(api.posts) == 2


@pytest.mark.parametrize(("limit", "reason"), [
    ("MAX_POSTS", "osv_batch_request_limit"),
    ("MAX_PAGES", "osv_batch_page_limit"),
    ("MAX_DETAILS", "osv_detail_count_limit"),
    ("MAX_STUBS", "osv_batch_stub_limit"),
    ("MAX_DETAIL_BYTES", "osv_detail_resource_limit"),
])
def test_explicit_bounds_never_clear_an_incomplete_query(monkeypatch, limit, reason):
    monkeypatch.setattr(osv_batch, limit, 1)
    row = hit("TEST-1", "TEST-2")
    if limit in {"MAX_POSTS", "MAX_PAGES"}:
        row["next_page_token"] = "page2"
    api = API(page(row), details={"TEST-1": record(), "TEST-2": record("TEST-2")})
    findings, issues = batch_lookup([A], fetch=api)[A]
    assert issues == [reason]
    if limit in {"MAX_DETAILS", "MAX_STUBS"}:
        assert len(api.gets) == len(findings) == 1
    if limit == "MAX_DETAIL_BYTES":
        assert len(api.gets) == 1 and not findings


def test_expired_budget_prevents_new_calls(monkeypatch):
    monkeypatch.setattr(osv_batch, "MAX_SECONDS", 0)
    assert batch_lookup([A], fetch=API())[A] == ([], ["osv_batch_request_limit"])
    assert batch_lookup([], fetch=API()) == {}


def test_shared_details_have_a_separate_evidence_expansion_budget(monkeypatch):
    detail = record()
    detail["affected"][0]["versions"].append("2.0.0")
    size = len(json.dumps(detail, separators=(",", ":")))
    monkeypatch.setattr(osv_batch, "MAX_MATCH_BYTES", size)
    second = "pkg:pypi/demo-client@2.0.0"
    api = API(page(hit("TEST-1"), hit("TEST-1")), details={"TEST-1": detail})
    result = batch_lookup([second, A], fetch=api)
    assert api.gets == [GET + "TEST-1"]
    assert result[A][0] and not result[A][1]
    assert result[second] == ([], ["osv_detail_expansion_limit"])


@pytest.mark.parametrize("redirect_method", ["POST", "GET"])
def test_production_transport_rejects_redirects_for_both_phases(monkeypatch, redirect_method):
    calls = []

    def mocked(session, method, url, **kwargs):
        assert not session.trust_env and kwargs["allow_redirects"] is False
        assert url == (POST if method == "POST" else GET + "TEST-1")
        calls.append(method)
        response = ci_data.requests.Response()
        response.status_code = 302 if method == redirect_method else 200
        response.headers["Location"] = "http://untrusted.invalid"
        response._content = json.dumps(page(hit("TEST-1"))).encode()
        response._content_consumed = True
        return response

    monkeypatch.setattr(ci_data.requests.Session, "request", mocked)
    findings, issues = batch_lookup([A], fetch=ci_data._fetch_json)[A]
    assert not findings and issues
    assert calls == (["POST"] if redirect_method == "POST" else ["POST", "GET"])
