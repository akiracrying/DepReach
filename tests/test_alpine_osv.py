"""Alpine source advisory matching with offline and mocked OSV data."""
import pytest
from packageurl import PackageURL

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, package_key, public_apk_purl
from tests.apk_fixtures import FIX, PURL, VERSION
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
BASE = "pkg:apk/alpine/codec"
OTHER = PURL.replace("alpine-3.24", "alpine-3.23")
BOUNDS = interval(("introduced", "1.2.3_rc1"), ("fixed", FIX))


def _advisory(*ranges, versions=(), name="codec", ecosystem="Alpine:v3.24", **attrs):
    return record(name=name, ecosystem=ecosystem, versions=versions, ranges=ranges, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, BASE + "@" + VERSION, BASE + "?arch=source&distro=alpine-3.24", PURL + "#src", PURL + "#..",
    PURL + "&origin=private", PURL + "&repository_url=", PURL + "&distro=alpine-3.24",
    PURL.replace("arch=source&", ""), PURL.replace("source", "noarch"), PURL.replace("source", "x86_64"),
    PURL.replace("&distro=alpine-3.24", ""), PURL.replace("alpine-3.24", "3.24"),
    PURL.replace("alpine-3.24", "alpine-edge"), PURL.replace("3.24", "3.024"),
    PURL.replace("alpine/", "openwrt/"), PURL.replace("alpine/", ""), PURL.replace("codec", "%63odec"),
    PURL.replace("codec", "Codec"), PURL.replace(VERSION, "1:2.3-r0"), PURL.replace(VERSION, "0" * 257),
])
def test_unapproved_coordinate_blocks_all_transports(purl):
    assert not public_apk_purl(PackageURL.from_string(purl), purl)
    blocked = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(BOUNDS)]).lookup(purl) == blocked
    assert ci_data.Advisories("osv").lookup(purl) == blocked
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: blocked}


@pytest.mark.parametrize("scope", [
    PURL, BASE + "?arch=source&distro=alpine-3.24", BASE + "?arch=source", BASE + "@" + VERSION + "?arch=source",
])
def test_snapshot_scopes_to_origin_and_release(scope, tmp_path):
    item = _advisory(versions=["01.2.3_rc01-r02"])
    item["affected"][0]["package"]["purl"] = scope
    records = [item]
    for ecosystem, name in [("Alpine:v3.23", "codec"), ("Alpine", "codec"), ("Alpine:3.24", "codec"),
                            ("Alpine:v3.024", "codec"), ("Alpine:v3.24", "codec-libs"), ("Alpine:v3.24", "Codec")]:
        records.append(_advisory(BOUNDS, name=name, ecosystem=ecosystem, identifier=f"TEST-{len(records)+1}",
                                 aliases=["TEST-1"], database_specific={"severity": "CRITICAL"}))
    rows, issues = ci_data.Advisories(snapshot=document(tmp_path, records), offline=True).lookup(PURL)
    row, = rows
    assert not issues and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == ("codec", VERSION, PURL)
    assert row["severity"] == "UNKNOWN" and not row["osv_fix_versions"]
    assert _match(row["source_records"], PackageURL.from_string(PURL)) == (True, set(), set())


@pytest.mark.parametrize("scope", [
    None, [], BASE, BASE + "?distro=alpine-3.24", OTHER, PURL.replace("codec", "codec-libs"),
    BASE + "?arch=source&distro=alpine-edge", BASE + "?arch=source&distro=alpine-3.024",
    PURL.replace("source", "x86_64"), PURL.replace("alpine/", "openwrt/"), PURL + "&origin=private",
    PURL + "#..", PURL.replace(VERSION, FIX), PURL.replace(VERSION, "01.2.3_rc1-r2"),
])
def test_conflicting_purl_cannot_donate_alias_severity_evidence_or_fix(scope):
    other = _advisory(BOUNDS, identifier="CVE-2099-0001", aliases=["TEST-1"])
    bad = other["affected"][0]
    bad["package"]["purl"] = scope
    bad["database_specific"] = {"severity": "CRITICAL"}
    good = _advisory(versions=[VERSION])
    good["affected"].append(bad)
    rows, issues = OsvIndex([good, other]).lookup(PURL, server_matched=True)
    row, = rows
    assert issues == ["osv_apk_scope_unresolved"]
    assert row["cve"] == "TEST-1" and not row["aliases"] and not row["osv_fix_versions"]
    assert row["severity"] == "UNKNOWN" and row["source_records"] == [
        {"id": "TEST-1", "modified": STAMP, "matched": True, "ranges": [], "versions": [VERSION]}]


@pytest.mark.parametrize("other", [OTHER, PURL.replace("codec", "other")])
def test_contradiction_warns_both_identities(other):
    item = _advisory(BOUNDS)
    item["affected"][0]["package"]["purl"] = other
    index = OsvIndex([item])
    assert index.lookup(PURL) == index.lookup(other) == ([], ["osv_apk_scope_unresolved"])


@pytest.mark.parametrize("version,matched", [
    ("1.02.3", False), ("1.2.3_beta2", False), ("1.2.3_rc1_pre", False), ("1.2.3_rc01", True),
    (VERSION, True), ("1.2.3_rc2-r1", True), ("1.2.3", True), ("1.2.3-r00", False),
    ("1.2.3-r1", False), ("1.2.3_p", False), ("1.2.3a", False), ("1.2.3.0", False),
])
def test_ecosystem_order_and_fix(version, matched):
    purl = PackageURL.from_string(PURL)._replace(version=version).to_string()
    rows, issues = OsvIndex([_advisory(BOUNDS)]).lookup(purl)
    assert not issues and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == [FIX]


@pytest.mark.parametrize("op,expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_equal_boundary(op, expected):
    bounds = interval(("introduced", "0"), (op, "1.2.3_rc01-r02"))
    rows, issues = OsvIndex([_advisory(bounds)]).lookup(PURL)
    assert not issues and bool(rows) == expected and not any(r["osv_fix_versions"] for r in rows)


@pytest.mark.parametrize("kind,fixed", [
    ("SEMVER", "2.0.0"), ("GIT", "abcdef"), ("ECOSYSTEM", "1:2.0"), ("ECOSYSTEM", "0" * 257),
])
def test_invalid_ranges_cannot_supply_a_server_match_or_fix(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    target = PURL.replace(VERSION, "1.0.0")
    assert OsvIndex([_advisory(bounds)]).lookup(target, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, issues = OsvIndex([_advisory(bounds, versions=["1.0.0", "invalid"])]).lookup(target)
    assert "osv_invalid_version" in issues and not rows[0]["osv_fix_versions"]


def test_batch_and_single_query_only_origin_and_recheck_release(monkeypatch):
    item = _advisory(BOUNDS)
    item["affected"][0]["package"]["purl"] = BASE + "?arch=source"
    api = API(page(hit("TEST-1"), hit("TEST-1")), details={"TEST-1": item})
    results = osv_batch.batch_lookup([PURL, OTHER, PURL], fetch=api)
    query = {"package": {"ecosystem": "Alpine:v3.24", "name": "codec"}, "version": VERSION}
    assert api.posts == [[query, {"package": {"ecosystem": "Alpine:v3.23", "name": "codec"}, "version": VERSION}]]
    assert len(api.gets) == 1
    assert results[OTHER] == ([], ["osv_package_mismatch"])
    assert results[PURL] == OsvIndex([item]).lookup(PURL)

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == query
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert ci_data.Advisories("osv").lookup(PURL) == results[PURL]
    item["affected"][0]["ranges"] = [interval(("introduced", FIX))]
    assert ci_data.Advisories("osv").lookup(PURL) == ([], ["osv_server_disagreement"])


def test_encoded_origin_and_commit_version_survive_in_query():
    pkg = PackageURL.from_string(PURL)._replace(name="libcodec++", version="1_git20260101~deadbeef-r1")
    assert package_key(pkg) == ("Alpine:v3.24", "libcodec++")
    assert osv_batch.query_key(pkg.to_string()) == ("Alpine:v3.24", "libcodec++", "1_git20260101~deadbeef-r1")


def test_vdb_cannot_replace_the_origin_identity_check(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No Alpine VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PURL) == ([], ["vdb_unsupported_package"])
