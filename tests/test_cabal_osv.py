"""Public Hackage identities and Cabal version boundaries with offline OSV data."""
from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, public_hackage_purl
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
NAME = "AC-HalfInteger"
BASE = "pkg:hackage/" + NAME
VERSION = "1.2.1"
PUBLIC = BASE + "@" + VERSION
PRIVATE = PUBLIC + "?repository_url=https%3A%2F%2Fprivate.invalid"
QUERY = {"package": {"ecosystem": "Hackage", "name": NAME}, "version": VERSION}


def _advisory(*ranges, versions=(), **attrs):
    return record(name=NAME, ecosystem="Hackage", versions=versions, ranges=ranges, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, PRIVATE, PUBLIC + "?repository_url=", PUBLIC + "#src", PUBLIC + "#..", PUBLIC + "?arch=amd64",
    PUBLIC.replace(NAME, "org/" + NAME), PUBLIC.replace(NAME, "%2F" + NAME), PUBLIC.replace("AC", "%41C"),
    PUBLIC.replace(NAME, "Cabal--Client"), PUBLIC.replace(NAME, "http-123"), PUBLIC.replace(NAME, "Codec_lib"),
    PUBLIC.replace(NAME, "Codec.cabal"), PUBLIC.replace(NAME, "a" * 101), PUBLIC + "-rc1", PUBLIC + "+0",
    BASE + "@v1.2", BASE + "@1.02", BASE + "@1.1234567890",
])
def test_private_or_noncanonical_inputs_never_reach_a_provider(purl):
    assert not public_hackage_purl(PackageURL.from_string(purl), purl)
    expected = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=[VERSION])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


@pytest.mark.parametrize("scope", [BASE, PUBLIC])
def test_snapshot_keeps_exact_package_case_and_ecosystem(scope, tmp_path):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = scope
    other = record("TEST-2", name=NAME.lower(), ecosystem="Hackage", versions=[VERSION], aliases=["TEST-1"])
    npm = record("TEST-npm", name=NAME, ecosystem="npm", versions=[VERSION], aliases=["TEST-1"])
    provider = ci_data.Advisories(snapshot=document(tmp_path, [item, other, npm]), offline=True)
    rows, gaps = provider.lookup(PUBLIC)
    row, = rows
    assert not gaps and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == (NAME, VERSION, PUBLIC)
    expected = [] if scope == BASE else ["osv_hackage_scope_unresolved"]
    assert provider.lookup(PUBLIC + ".0") == ([], expected)


@pytest.mark.parametrize("scope", [
    PRIVATE, BASE.lower(), PUBLIC.lower(), BASE + "@1.2", PUBLIC + ".0", BASE + "#..",
    PUBLIC + "?repository_url=", "pkg:npm/" + NAME, "", None, 42, [],
])
def test_conflicting_purl_blocks_even_a_server_hit(scope):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = scope
    assert OsvIndex([item]).lookup(PUBLIC, server_matched=True) == ([], ["osv_hackage_scope_unresolved"])


def test_private_repository_cannot_contribute_severity_alias_or_fix():
    first = _advisory(versions=[VERSION])
    second = _advisory(versions=[VERSION], identifier="TEST-2", database_specific={"severity": "HIGH"})
    bridge = _advisory(interval(("introduced", "0"), ("fixed", "9.0")),
                       identifier="CVE-2099-0001", aliases=["TEST-1", "TEST-2"])
    detail = bridge["affected"][0]
    detail["package"]["purl"] = PRIVATE
    detail["database_specific"] = {"severity": "CRITICAL"}
    first["affected"].append(detail)
    rows, issues = OsvIndex([first, second, bridge]).lookup(PUBLIC)
    assert issues == ["osv_hackage_scope_unresolved"]
    assert [(r["cve"], r["severity"]) for r in rows] == [("TEST-1", "UNKNOWN"), ("TEST-2", "HIGH")]
    assert all(not r["aliases"] and not r["osv_fix_versions"] and not r["source_records"][0]["ranges"] for r in rows)


@pytest.mark.parametrize("version,matched", [
    ("1", False), ("1.2", False), ("1.2.0", True), ("1.2.0.0", True), ("1.2.1", True),
    ("1.2.9.9", True), ("1.2.10", True), ("1.2.10.0", False), ("1.3", False),
])
def test_ecosystem_orders_all_numeric_parts_including_trailing_zeros(version, matched):
    bounds = interval(("introduced", "1.2.0"), ("fixed", "1.2.10.0"))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(BASE + "@" + version)
    assert not gaps and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == ["1.2.10.0"]


@pytest.mark.parametrize("op,expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_exact_boundary_with_inclusive_or_exclusive_end(op, expected):
    bounds = interval(("introduced", "0"), (op, VERSION))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(PUBLIC)
    assert not gaps and bool(rows) == expected and not any(r["osv_fix_versions"] for r in rows)


def test_semver_requires_both_endpoints_and_target_to_be_numeric_triples():
    bounds = interval(("introduced", "0"), ("fixed", "1.2.10"), kind="SEMVER")
    index = OsvIndex([_advisory(bounds)])
    rows, gaps = index.lookup(PUBLIC)
    assert not gaps and rows[0]["osv_fix_versions"] == ["1.2.10"]
    assert index.lookup(BASE + "@1.2.10") == ([], [])
    assert index.lookup(BASE + "@1.2.1.0") == ([], ["osv_range_unresolved"])
    assert index.lookup(BASE + "@1.2") == ([], ["osv_range_unresolved"])


@pytest.mark.parametrize("kind,fixed", [
    ("ECOSYSTEM", "1.02.3"), ("ECOSYSTEM", "1.2.3-rc1"), ("ECOSYSTEM", "1234567890.0"),
    ("SEMVER", "2.0.0+1"), ("SEMVER", "2.0.0-rc.1"), ("SEMVER", "1.3"),
    ("SEMVER", "1.3.0.0"), ("GIT", "abcdef"),
])
def test_unresolved_ranges_cannot_supply_a_server_match_or_fix(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    assert OsvIndex([_advisory(bounds)]).lookup(PUBLIC, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=[VERSION, "v2"])]).lookup(PUBLIC)
    assert gaps == (["osv_invalid_version"] if kind == "GIT" else ["osv_invalid_version", "osv_range_unresolved"])
    assert rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("level,expected", [("UNKNOWN", "LOW"), ("HIGH", "HIGH")])
def test_matching_severity_and_saved_evidence_are_scoped_to_the_release(level, expected):
    item = _advisory(versions=[VERSION], database_specific={"severity": level})
    item["affected"][0]["database_specific"] = {"severity": "LOW"}
    other = _advisory(versions=[VERSION + ".0"])["affected"][0]
    other["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    item["affected"].append(other)
    index = OsvIndex([item])
    rows, gaps = index.lookup(PUBLIC, server_matched=True)
    assert not gaps and rows[0]["severity"] == expected and rows[0]["score"] is None
    evidence, = rows[0]["source_records"]
    assert evidence["versions"] == [VERSION, VERSION + ".0"]
    assert _match([evidence], PackageURL.from_string(PUBLIC)) == (True, set(), set())
    rows, gaps = index.lookup(PUBLIC + ".0")
    assert not gaps and rows[0]["severity"] == "CRITICAL" and rows[0]["score"] == 9.8


@pytest.mark.parametrize("version", [VERSION, "1.2.1.0", "1.2", "1.2-beta"])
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
    if version != VERSION:
        issue = "osv_invalid_version" if version == "1.2-beta" else "osv_server_disagreement"
        assert groups[PUBLIC] == ([], [issue])
    else:
        assert groups[PUBLIC] == OsvIndex([item]).lookup(PUBLIC)
        assert groups[PUBLIC][0][0]["purl"] == PUBLIC


def test_batch_keeps_adjacent_versions_separate():
    other = PUBLIC + ".0"
    item = _advisory(interval(("introduced", VERSION), ("fixed", VERSION + ".0")))
    api = API(page(hit("TEST-1"), hit("TEST-1")), details={"TEST-1": item})
    results = osv_batch.batch_lookup([PUBLIC, other, PUBLIC], fetch=api)
    assert api.posts == [[QUERY, dict(QUERY, version=VERSION + ".0")]]
    assert len(api.gets) == 1
    assert results[other] == ([], ["osv_server_disagreement"])
    assert results[PUBLIC][0][0]["osv_fix_versions"] == [VERSION + ".0"]


def test_vdb_cannot_replace_the_hackage_identity_check(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No Hackage VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PUBLIC) == ([], ["vdb_unsupported_package"])
