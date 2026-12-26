"""Use authored snapshots and fake transports for ConanCenter advisory matching."""
from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, public_conan_purl
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
PUBLIC = "pkg:conan/codec@1.2.3"
PRIVATE = PUBLIC + "?user=private&channel=testing"
QUERY = {"package": {"ecosystem": "ConanCenter", "name": "codec"}, "version": "1.2.3"}


def _advisory(*ranges, versions=(), name="codec"):
    return record(name=name, ecosystem="ConanCenter", ranges=ranges, versions=versions, modified=STAMP)


@pytest.mark.parametrize("purl", [
    PRIVATE, PUBLIC + "?user=", PUBLIC + "?channel=stable", PUBLIC + "?rrev=opaque", PUBLIC + "#.",
    PUBLIC + "#src", PUBLIC + "@user/channel", PUBLIC + "?repository_url=https%3A%2F%2Fprivate.invalid",
    "pkg:conan/team/codec@1.2.3", "pkg:conan/%2F/codec@1.2.3", "pkg:conan/%2Fcodec@1.2.3",
    "pkg:conan/%20/codec@1.2.3", "pkg:conan/codec", "pkg:conan/codec@latest", "pkg:conan/codec@v1.0",
    "pkg:conan/cod..ec@1", "pkg:conan/codec.@1", "pkg:conan/codec@1..2", "pkg:conan/codec@1.2.",
    "pkg:conan/Codec@1", "pkg:conan/-codec@1", "pkg:conan/a%40b@1", PUBLIC + "%0a",
    "pkg:conan/" + "a" * 101 + "@1", "pkg:conan/codec@" + "1" * 101,
])
def test_ambiguous_or_scoped_identifiers_cannot_select_a_public_package(purl):
    assert not public_conan_purl(PackageURL.from_string(purl), purl)
    assert osv_batch.query_key(purl) is None
    expected = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=["1.2.3"])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


@pytest.mark.parametrize("name,version", [
    ("3d_tool", "20250401"), ("c++", "3.1.0+build"), ("a.b-c", "1.2.3_legacy"),
    ("a" * 100, "1" * 100),
])
def test_snapshot_matches_only_the_exact_name_and_version_without_coercion(tmp_path, name, version):
    records = [_advisory(versions=[version], name=name),
               record("OTHER", name=name, ecosystem="Hex", versions=[version]),
               record("PRIVATE", name=name + "@team/channel", ecosystem="ConanCenter", versions=[version])]
    provider = ci_data.Advisories(snapshot=document(tmp_path, records), offline=True)
    purl = PackageURL(type="conan", name=name, version=version).to_string()
    assert osv_batch.query_key(purl) == ("ConanCenter", name, version)
    rows, gaps = provider.lookup(purl)
    row, = rows
    assert not gaps and row["cve"] == "TEST-1" and row["package"] == name and row["installed_version"] == version
    assert provider.lookup(purl.split("@")[0] + "@1.0.0") == ([], [])


@pytest.mark.parametrize("version,matched", [
    ("1.2.3-rc.1", False), ("1.2.3-rc.2", True), ("1.2.3-rc.10", True),
    ("1.2.3", True), ("1.2.4-rc.0", True), ("1.2.4", False), ("1.2.4%2Bbuild", False),
])
def test_explicit_semver_range_provides_a_hint_only_inside_the_bounds(version, matched):
    bounds = interval(("introduced", "1.2.3-rc.2"), ("fixed", "1.2.4"), kind="SEMVER")
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup("pkg:conan/codec@" + version)
    assert not gaps and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == ["1.2.4"]


@pytest.mark.parametrize("kind,version,fixed", [
    ("ECOSYSTEM", "1.2.3", "2.0.0"), ("SEMVER", "1.2", "2.0.0"), ("SEMVER", "1.2.3", "2.0"),
    ("SEMVER", "1.2.3", "2.0.0-" + "x" * 95),
])
def test_unmodeled_ordering_never_creates_a_fix(kind, version, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    purl = "pkg:conan/codec@" + version
    assert OsvIndex([_advisory(bounds)]).lookup(purl) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=[version])]).lookup(purl)
    assert gaps == ["osv_range_unresolved"] and rows[0]["osv_fix_versions"] == []


def test_single_osv_keeps_server_evidence_with_unverified_ordering(monkeypatch):
    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [_advisory(interval(("introduced", "0"), ("fixed", "1.2.4")))]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    rows, gaps = ci_data.Advisories("osv").lookup(PUBLIC)
    assert gaps == ["osv_range_unresolved"]
    assert rows[0]["purl"] == PUBLIC and not rows[0]["osv_fix_versions"]


def test_batch_uses_one_query_for_equivalent_spelling_and_no_private_sibling(monkeypatch):
    api = API(page(hit("TEST-1")), details={"TEST-1": _advisory(name="c++", versions=["1.2.3+build"])})
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    provider = ci_data.Advisories("osv")
    purl = "pkg:conan/c++@1.2.3+build"
    choices = [purl, purl.replace("+", "%2B"), purl.replace("+", "%2b")]
    provider.prefetch([*choices, PRIVATE])
    assert api.posts == [[{"package": {"ecosystem": "ConanCenter", "name": "c++"}, "version": "1.2.3+build"}]]
    for choice in choices:
        rows, gaps = provider.lookup(choice)
        assert not gaps and rows[0]["purl"] == choice
    assert provider.lookup(PRIVATE) == ([], ["osv_unsupported_package"])


def test_private_coordinates_cannot_reach_the_local_database(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    queries = []
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda name, **_: queries.append(name) or [])
    provider = ci_data.Advisories(offline=True)
    assert provider.lookup(PUBLIC) == ([], [])
    for blocked in (PRIVATE, PUBLIC + "?user=", PUBLIC + "#private"):
        assert provider.lookup(blocked) == ([], ["vdb_unsupported_package"])
    assert queries == [PUBLIC]
