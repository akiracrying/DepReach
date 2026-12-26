"""Julia General advisory scopes and version ordering using offline OSV fixtures."""
from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, public_julia_purl
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OTHER_UUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
NAME = "Codec_jll"
BASE = "pkg:julia/Codec_jll"
VERSION = "1.2.3+1"
PUBLIC = BASE + "@1.2.3%2B1?uuid=" + UUID
OTHER = PUBLIC.replace(UUID, OTHER_UUID)
PRIVATE = PUBLIC + "&repository_url=https%3A%2F%2Fprivate.invalid"
QUERY = {"package": {"ecosystem": "Julia", "name": NAME}, "version": VERSION}


def _purl(version):
    return PackageURL(type="julia", name=NAME, version=version, qualifiers={"uuid": UUID}).to_string()


def _advisory(*ranges, versions=(), **attrs):
    return record(name=NAME, ecosystem="Julia", ranges=ranges, versions=versions, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, _purl(None), PUBLIC.split("?")[0], PUBLIC.replace(UUID, UUID.upper()),
    PUBLIC.replace(UUID, "bad"), PUBLIC.replace(UUID, "00000000-0000-0000-0000-000000000000"),
    PUBLIC + "&uuid=" + UUID, PRIVATE, PUBLIC + "&repository_url=", PUBLIC + "#src", PUBLIC + "#..",
    PUBLIC.replace(NAME, "private/" + NAME), PUBLIC.replace(NAME, "%2F" + NAME),
    PUBLIC.replace(NAME, NAME + ".jl"), PUBLIC.replace(NAME, "Codec-jll"),
    PUBLIC.replace("%2B", "+"), PUBLIC.replace("%2B", "%2b"),
    _purl("1.2"), _purl("v1.2.3"), _purl("1.2.3+01"), _purl("4294967296.0.0"),
])
def test_unapproved_or_ambiguous_identity_never_reaches_a_provider(purl):
    assert not public_julia_purl(PackageURL.from_string(purl), purl)
    expected = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=[VERSION])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


@pytest.mark.parametrize("scope", [_purl(None), PUBLIC])
def test_snapshot_preserves_build_uuid_and_exact_name(tmp_path, scope):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = scope
    other = record("OTHER", name=NAME.lower(), ecosystem="Julia", versions=[VERSION], aliases=["TEST-1"])
    npm = record("OTHER-NPM", name=NAME, ecosystem="npm", versions=[VERSION], aliases=["TEST-1"])
    provider = ci_data.Advisories(snapshot=document(tmp_path, [item, other, npm]), offline=True)
    rows, gaps = provider.lookup(PUBLIC)
    row, = rows
    assert not gaps and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == (NAME, VERSION, PUBLIC)
    assert provider.lookup(OTHER) == ([], ["osv_julia_scope_unresolved"])


@pytest.mark.parametrize("scope", [
    BASE, PUBLIC.split("?")[0], OTHER, OTHER.replace("@1.2.3%2B1", ""), _purl("1.2.3+2"),
    PUBLIC.lower(), PRIVATE, PUBLIC + "#.", PUBLIC + "&repository_url=", "pkg:npm/Codec_jll",
    "", None, 42, [],
])
def test_conflicting_affected_purl_blocks_even_a_server_hit(scope):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = scope
    assert OsvIndex([item]).lookup(PUBLIC, server_matched=True) == ([], ["osv_julia_scope_unresolved"])


@pytest.mark.parametrize("scope", [OTHER, PRIVATE])
def test_conflicting_uuid_or_repository_cannot_bridge_alias_groups(scope):
    low = _advisory(versions=[VERSION])
    high = _advisory(versions=[VERSION], identifier="TEST-2", database_specific={"severity": "HIGH"})
    bridge = _advisory(interval(("introduced", "0"), ("fixed", "9.0.0")),
                       identifier="CVE-2099-0001", aliases=["TEST-1", "TEST-2"])
    row = bridge["affected"][0]
    row["package"]["purl"] = scope
    row["database_specific"] = {"severity": "CRITICAL"}
    low["affected"].append(row)
    rows, gaps = OsvIndex([bridge, low, high]).lookup(PUBLIC)
    assert gaps == ["osv_julia_scope_unresolved"]
    assert [(r["cve"], r["severity"]) for r in rows] == [("TEST-1", "UNKNOWN"), ("TEST-2", "HIGH")]
    assert all(not r["aliases"] and not r["osv_fix_versions"] for r in rows)
    assert all(not r["source_records"][0]["ranges"] for r in rows)


@pytest.mark.parametrize("version,matched", [
    ("1.2.3-rc.2", False), ("1.2.3", False), ("1.2.3+0", False), (VERSION, True),
    ("1.2.3+2", True), ("1.2.3+9", True), ("1.2.3+10", False), ("1.2.4", False),
])
def test_builds_have_numeric_order_in_ecosystem_ranges(version, matched):
    bounds = interval(("introduced", VERSION), ("fixed", "1.2.3+10"))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(_purl(version))
    assert not gaps and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == ["1.2.3+10"]


@pytest.mark.parametrize("op,expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_exact_build_endpoints(op, expected):
    bounds = interval(("introduced", "0"), (op, VERSION))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(PUBLIC)
    assert not gaps and bool(rows) == expected and not any(r["osv_fix_versions"] for r in rows)


def test_semver_only_without_build_metadata():
    bounds = interval(("introduced", "1.2.3-rc.2"), ("fixed", "1.2.3"), kind="SEMVER")
    index = OsvIndex([_advisory(bounds)])
    rows, gaps = index.lookup(_purl("1.2.3-rc.10"))
    assert not gaps and rows[0]["osv_fix_versions"] == ["1.2.3"]
    assert index.lookup(_purl("1.2.3")) == ([], [])
    assert index.lookup(PUBLIC) == ([], ["osv_range_unresolved"])


@pytest.mark.parametrize("kind,fixed", [
    ("ECOSYSTEM", "1.3"), ("ECOSYSTEM", "4294967296.0.0"), ("SEMVER", "1.3.0+1"),
    ("SEMVER", "4294967296.0.0"), ("GIT", "abcdef"),
])
def test_unresolved_ranges_cannot_supply_a_server_match_or_fix(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    query = _purl("1.2.3")
    assert OsvIndex([_advisory(bounds)]).lookup(query, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=["1.2.3", "v2"])]).lookup(query)
    assert gaps == (["osv_invalid_version"] if kind == "GIT" else ["osv_invalid_version", "osv_range_unresolved"])
    assert rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("level,expected", [("UNKNOWN", "LOW"), ("HIGH", "HIGH")])
def test_severity_and_saved_match_follow_the_selected_build(level, expected):
    item = _advisory(versions=[VERSION], database_specific={"severity": level})
    item["affected"][0]["database_specific"] = {"severity": "LOW"}
    other = _advisory(versions=["1.2.3+2"])["affected"][0]
    other["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    item["affected"].append(other)
    index = OsvIndex([item])
    rows, gaps = index.lookup(PUBLIC, server_matched=True)
    assert not gaps and rows[0]["severity"] == expected and rows[0]["score"] is None
    evidence, = rows[0]["source_records"]
    assert evidence["versions"] == [VERSION, "1.2.3+2"]
    assert _match([evidence], PackageURL.from_string(PUBLIC)) == (True, set(), set())
    rows, gaps = index.lookup(_purl("1.2.3+2"))
    assert not gaps and rows[0]["severity"] == "CRITICAL" and rows[0]["score"] == 9.8


@pytest.mark.parametrize("purls", [[PUBLIC, OTHER, PRIVATE], [OTHER, PUBLIC, PRIVATE]])
def test_batch_shares_a_query_but_rechecks_each_uuid(purls):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = _purl(None)
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    groups = osv_batch.batch_lookup(purls, fetch=api)
    assert api.posts == [[QUERY]]
    assert groups[PUBLIC] == OsvIndex([item]).lookup(PUBLIC)
    assert groups[OTHER] == ([], ["osv_julia_scope_unresolved"])
    assert groups[PRIVATE] == ([], ["osv_unsupported_package"])


@pytest.mark.parametrize("version", [VERSION, "1.2.3", "1.2.3+2"])
def test_single_and_batch_recheck_the_returned_version(monkeypatch, version):
    item = _advisory(versions=[version])
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    groups = osv_batch.batch_lookup([PUBLIC], fetch=api)
    assert api.posts == [[QUERY]]

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert groups[PUBLIC] == ci_data.Advisories("osv").lookup(PUBLIC)
    if version != VERSION:
        assert groups[PUBLIC] == ([], ["osv_server_disagreement"])
    else:
        assert groups[PUBLIC] == OsvIndex([item]).lookup(PUBLIC)
        assert groups[PUBLIC][0][0]["purl"] == PUBLIC


def test_no_local_vdb_fallback_for_julia(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No Julia VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PUBLIC) == ([], ["vdb_unsupported_package"])
