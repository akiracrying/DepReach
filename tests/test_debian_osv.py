"""Debian source advisories with synthetic snapshots and mock OSV transports."""
import pytest
from packageurl import PackageURL

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, package_key, public_deb_purl
from tests.deb_fixtures import PURL, VERSION
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
BASE = "pkg:deb/debian/codec"
OTHER = PURL.replace("distro=13", "distro=12")
QUERY = {"package": {"ecosystem": "Debian:13", "name": "codec"}, "version": VERSION}
FIX = "1:1.2.3-1"
BOUNDS = interval(("introduced", "1:1.2.3~rc1"), ("fixed", FIX))


def _advisory(*ranges, versions=(), name="codec", ecosystem="Debian:13", **attrs):
    return record(name=name, ecosystem=ecosystem, versions=versions, ranges=ranges, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, BASE + "@" + VERSION, BASE + "?arch=source&distro=13", PURL + "#src", PURL + "#..",
    PURL + "&origin=private", PURL + "&repository_url=", PURL + "&distro=13",
    PURL.replace("arch=source&", ""), PURL.replace("source", "amd64"), PURL.replace("&distro=13", ""),
    PURL.replace("distro=13", "distro=013"), PURL.replace("distro=13", "distro=sid"),
    PURL.replace("debian", "ubuntu"), PURL.replace("debian/", ""), PURL.replace("codec", "%63odec"),
    PURL.replace("codec", "c"), PURL.replace(VERSION, "1:0:1"), PURL.replace(VERSION, "0" * 257),
])
def test_unsupported_coordinate_never_reaches_a_provider(purl):
    assert not public_deb_purl(PackageURL.from_string(purl), purl)
    blocked = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(BOUNDS)]).lookup(purl) == blocked
    assert ci_data.Advisories("osv").lookup(purl) == blocked
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: blocked}


@pytest.mark.parametrize("scope", [
    PURL, BASE + "?arch=source&distro=13", BASE + "?arch=source", BASE + "@" + VERSION + "?arch=source",
    BASE + "?arch=source&distro=trixie", PURL.replace("distro=13", "distro=trixie"),
])
def test_snapshot_preserves_release_source_and_version_spelling(scope, tmp_path):
    item = _advisory(versions=["01:1.02.3~rc1-01"])
    item["affected"][0]["package"]["purl"] = scope
    records = [item]
    for ecosystem, name in [("Debian:12", "codec"), ("Debian", "codec"), ("Debian:013", "codec"),
                            ("Ubuntu:13", "codec"), ("Debian:13", "libcodec1"), ("Debian:13", "Codec")]:
        records.append(_advisory(BOUNDS, ecosystem=ecosystem, name=name, identifier=f"TEST-{len(records)+1}",
                                 aliases=["TEST-1"], database_specific={"severity": "CRITICAL"}))
    rows, issues = ci_data.Advisories(snapshot=document(tmp_path, records), offline=True).lookup(PURL)
    row, = rows
    assert not issues and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == ("codec", VERSION, PURL)
    assert row["severity"] == "UNKNOWN" and not row["osv_fix_versions"]
    assert _match(row["source_records"], PackageURL.from_string(PURL)) == (True, set(), set())


@pytest.mark.parametrize("scope", [
    None, [], BASE, BASE + "?distro=13", OTHER, PURL.replace("codec", "another"),
    BASE + "?arch=source&distro=bookworm", BASE + "?arch=source&distro=stable",
    PURL.replace("source", "amd64"), PURL.replace("debian", "ubuntu"), PURL + "&origin=private",
    PURL + "#..", PURL.replace(VERSION, FIX), PURL.replace(VERSION, "01:1.2.3~rc1-1"),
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
    assert issues == ["osv_deb_scope_unresolved"]
    assert row["cve"] == "TEST-1" and not row["aliases"] and not row["osv_fix_versions"]
    assert row["severity"] == "UNKNOWN" and row["source_records"] == [
        {"id": "TEST-1", "modified": STAMP, "matched": True, "ranges": [], "versions": [VERSION]}]


@pytest.mark.parametrize("scope", [OTHER, BASE + "?arch=source&distro=bookworm"])
def test_contradiction_warns_both_releases(scope):
    item = _advisory(BOUNDS)
    item["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([item])
    assert index.lookup(PURL) == index.lookup(OTHER) == ([], ["osv_deb_scope_unresolved"])


@pytest.mark.parametrize("version,matched", [
    ("9.9-9", False), ("1:1.2.3~rc1-0~test", False), ("1:1.2.3~rc1-00", True),
    (VERSION, True), ("1:1.2.3~rc2-1+b1", True), ("1:1.2.3", True), ("1:1.2.3-01", False),
    ("1:1.2.3-2", False), ("2:0", False),
])
def test_ecosystem_order_and_fix(version, matched):
    purl = PackageURL.from_string(PURL)._replace(version=version).to_string()
    rows, issues = OsvIndex([_advisory(BOUNDS)]).lookup(purl)
    assert not issues and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == [FIX]


@pytest.mark.parametrize("op,expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_equal_boundary(op, expected):
    bounds = interval(("introduced", "0"), (op, "1:1.2.3~rc01-01"))
    rows, issues = OsvIndex([_advisory(bounds)]).lookup(PURL)
    assert not issues and bool(rows) == expected and not any(r["osv_fix_versions"] for r in rows)


@pytest.mark.parametrize("kind,fixed", [
    ("SEMVER", "2.0.0"), ("GIT", "abcdef"), ("ECOSYSTEM", "2:0:2"), ("ECOSYSTEM", "0" * 257),
])
def test_invalid_ranges_cannot_supply_a_server_match_or_fix(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    target = PURL.replace(VERSION, "1.0.0")
    assert OsvIndex([_advisory(bounds)]).lookup(target, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, issues = OsvIndex([_advisory(bounds, versions=["1.0.0", "invalid"])]).lookup(target)
    assert "osv_invalid_version" in issues and not rows[0]["osv_fix_versions"]


def test_batch_and_single_query_only_source_and_recheck_release(monkeypatch):
    item = _advisory(BOUNDS)
    api = API(page(hit("TEST-1"), hit("TEST-1")), details={"TEST-1": item})
    results = osv_batch.batch_lookup([PURL, OTHER, PURL], fetch=api)
    assert api.posts == [[QUERY, {"package": {"ecosystem": "Debian:12", "name": "codec"}, "version": VERSION}]]
    assert len(api.gets) == 1
    assert results[OTHER] == ([], ["osv_package_mismatch"])
    assert results[PURL] == OsvIndex([item]).lookup(PURL)

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert ci_data.Advisories("osv").lookup(PURL) == results[PURL]
    item["affected"][0]["ranges"] = [interval(("introduced", FIX))]
    assert ci_data.Advisories("osv").lookup(PURL) == ([], ["osv_server_disagreement"])


def test_encoded_plus_and_version_epoch_survive_in_query():
    pkg = PackageURL.from_string(PURL)._replace(name="libcodec++", version="1:0.1+deb13u1")
    assert package_key(pkg) == ("Debian:13", "libcodec++")
    assert osv_batch.query_key(pkg.to_string()) == ("Debian:13", "libcodec++", "1:0.1+deb13u1")


def test_vdb_cannot_replace_the_source_identity_check(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No Debian VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PURL) == ([], ["vdb_unsupported_package"])
