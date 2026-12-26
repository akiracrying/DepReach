"""Case-sensitive public CRAN lookups with synthetic OSV records and transports."""
from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, public_cran_purl
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
BASE = "pkg:cran/rCodec"
PUBLIC = BASE + "@1.2-3"
PRIVATE = PUBLIC + "?repository_url=https%3A%2F%2Fprivate.invalid"
QUERY = {"package": {"ecosystem": "CRAN", "name": "rCodec"}, "version": "1.2-3"}


def _advisory(*ranges, versions=(), **attrs):
    return record(name="rCodec", ecosystem="CRAN", ranges=ranges, versions=versions, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    PRIVATE, PUBLIC + "#src", PUBLIC + "?repository_url=", PUBLIC + "#..",
    "pkg:cran/private/rCodec@1.2-3", "pkg:cran/%2FrCodec@1.2-3", "pkg:cran/R@4.1",
    "pkg:cran/r_Codec@1.2-3", BASE, BASE + "@1", BASE + "@1.0-rc", BASE + "@1.2147483648",
])
def test_unsupported_coordinates_never_reach_a_provider(purl):
    expected = ([], ["osv_unsupported_package"])
    assert osv_batch.query_key(purl) is None
    assert OsvIndex([_advisory(versions=["1.2-3"])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


def test_component_version_can_complete_only_an_exact_unqualified_name():
    package = PackageURL.from_string(PUBLIC)
    assert not public_cran_purl(package, BASE)
    assert public_cran_purl(package, BASE, component_version=True)
    for raw in (BASE.lower(), BASE + "?repository_url=", BASE + "@1.2.3", PRIVATE):
        assert not public_cran_purl(package, raw, component_version=True)


@pytest.mark.parametrize("scope", [BASE, PUBLIC, BASE + "@1.2.3.0"])
def test_equivalent_versions_keep_the_installed_spelling_and_case(tmp_path, scope):
    item = _advisory(versions=["1.02.3-0"])
    item["affected"][0]["package"]["purl"] = scope
    items = [item, record("OTHER", name="rcodec", ecosystem="CRAN", versions=["1.2-3"], aliases=["TEST-1"]),
             record("PUB", name="rCodec", ecosystem="Pub", versions=["1.2-3"], aliases=["TEST-1"])]
    provider = ci_data.Advisories(snapshot=document(tmp_path, items), offline=True)
    rows, gaps = provider.lookup(PUBLIC)
    row, = rows
    assert not gaps and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == ("rCodec", "1.2-3", PUBLIC)


@pytest.mark.parametrize("version,matched", [
    ("1.2", False), ("1.2-3", True), ("1.2.3.0", True), ("1.2-9", True),
    ("1.2.10", False), ("1.10", False),
])
def test_numeric_bounds_and_fix_hints(version, matched):
    bounds = interval(("introduced", "1.2.3"), ("fixed", "1.2-10"))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(BASE + "@" + version)
    assert not gaps and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == ["1.2-10"]


def test_last_affected_is_inclusive_and_limit_is_exclusive():
    last = interval(("introduced", "0"), ("last_affected", "1.2.3.0"))
    rows, gaps = OsvIndex([_advisory(last)]).lookup(PUBLIC)
    assert not gaps and rows[0]["osv_fix_versions"] == []
    limit = interval(("introduced", "0"), ("limit", "1.2.3.0"))
    assert OsvIndex([_advisory(limit)]).lookup(PUBLIC) == ([], [])


def test_semver_requires_unambiguous_spelling_for_target_and_bounds():
    bounds = interval(("introduced", "0"), ("fixed", "1.2.4"), kind="SEMVER")
    index = OsvIndex([_advisory(bounds)])
    rows, gaps = index.lookup(BASE + "@1.2.3")
    assert not gaps and rows[0]["osv_fix_versions"] == ["1.2.4"]
    assert index.lookup(BASE + "@1.2.3-1") == ([], ["osv_range_unresolved"])


@pytest.mark.parametrize("kind,fixed", [
    ("ECOSYSTEM", "2"), ("ECOSYSTEM", "1.2-rc"), ("ECOSYSTEM", "2.2147483648"),
    ("SEMVER", "1.2.3-4"), ("GIT", "abcdef"),
])
def test_unresolved_ranges_cannot_suggest_fixes_or_supply_server_hits(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    query = BASE + "@1.2.3"
    assert OsvIndex([_advisory(bounds)]).lookup(query, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=["1.2-3", "v2"])]).lookup(query)
    assert gaps == (["osv_invalid_version"] if kind == "GIT" else ["osv_invalid_version", "osv_range_unresolved"])
    assert rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("scope", [PRIVATE, BASE.lower(), BASE + "@1.2-4", BASE + "#.",
                                   "pkg:cran/private/rCodec", "pkg:pub/rCodec", "", None, 42])
def test_conflicting_affected_purl_never_matches_even_on_server_hit(scope):
    item = _advisory(versions=["1.2-3"])
    item["affected"][0]["package"]["purl"] = scope
    assert OsvIndex([item]).lookup(PUBLIC, server_matched=True) == ([], ["osv_cran_scope_unresolved"])


def test_server_cannot_override_the_case_sensitive_name():
    item = record(name="rcodec", ecosystem="CRAN", versions=["1.2-3"])
    assert OsvIndex([item]).lookup(PUBLIC, server_matched=True) == ([], ["osv_package_mismatch"])


def test_private_rows_cannot_supply_aliases_severity_or_fixes():
    item = _advisory(versions=["1.2-3"])
    private = _advisory(interval(("introduced", "0"), ("fixed", "9.0")),
                        identifier="CVE-2099-0001", aliases=["TEST-1"])
    row = private["affected"][0]
    row["package"]["purl"] = PRIVATE
    row["database_specific"] = {"severity": "CRITICAL"}
    item["affected"].append(row)
    rows, gaps = OsvIndex([item, private]).lookup(PUBLIC)
    result, = rows
    assert gaps == ["osv_cran_scope_unresolved"]
    assert result["severity"] == "UNKNOWN" and result["osv_fix_versions"] == []
    assert result["cve"] == "TEST-1" and result["aliases"] == []
    assert [entry["ranges"] for entry in result["source_records"]] == [[]]


@pytest.mark.parametrize("server_matched", [False, True])
@pytest.mark.parametrize("record_level,expected", [("UNKNOWN", "LOW"), ("HIGH", "HIGH")])
def test_severity_uses_record_and_matching_rows_only(server_matched, record_level, expected):
    item = _advisory(versions=["1.2.3"], database_specific={"severity": record_level})
    item["affected"][0]["database_specific"] = {"severity": "LOW"}
    other = _advisory(versions=["9.0"])["affected"][0]
    other["database_specific"] = {"severity": "CRITICAL"}
    other["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    item["affected"].append(other)
    index = OsvIndex([item])
    rows, gaps = index.lookup(PUBLIC, server_matched=server_matched)
    assert not gaps and rows[0]["severity"] == expected and rows[0]["score"] is None
    assert rows[0]["source_records"][0]["versions"] == ["1.2.3", "9.0"]
    rows, gaps = index.lookup(BASE + "@9.0", server_matched=server_matched)
    assert not gaps and rows[0]["severity"] == "CRITICAL" and rows[0]["score"] == 9.8


@pytest.mark.parametrize("version", ["1.2.3.0", "1.2-4"])
def test_single_and_batch_recheck_the_returned_version(monkeypatch, version):
    item = _advisory(versions=[version])
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    groups = osv_batch.batch_lookup([PUBLIC, PRIVATE], fetch=api)
    assert api.posts == [[QUERY]] and groups[PRIVATE] == ([], ["osv_unsupported_package"])

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert groups[PUBLIC] == ci_data.Advisories("osv").lookup(PUBLIC)
    if version == "1.2-4":
        assert groups[PUBLIC] == ([], ["osv_server_disagreement"])
    else:
        assert groups[PUBLIC] == OsvIndex([item]).lookup(PUBLIC)
        assert groups[PUBLIC][0][0]["purl"] == PUBLIC


def test_no_local_vdb_fallback_for_cran(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No CRAN VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PUBLIC) == ([], ["vdb_unsupported_package"])
