"""Public Hex identities and bounded OSV comparisons using only synthetic records."""
from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, hex_coordinate
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
NAME = "public_codec"
PUBLIC = "pkg:hex/public_codec@1.2.3"
PRIVATE = "pkg:hex/private_org/public_codec@1.2.3"
OTHER_SOURCE = PUBLIC + "?repository_url=https%3A%2F%2Fprivate.invalid"
QUERY = {"package": {"ecosystem": "Hex", "name": NAME}, "version": "1.2.3"}


def _advisory(*ranges, versions=()):
    return record(name=NAME, ecosystem="Hex", ranges=ranges, versions=versions, modified=STAMP)


@pytest.mark.parametrize("purl", [
    PRIVATE, OTHER_SOURCE, PUBLIC + "#priv/static", PUBLIC + "?arch=arm64",
    "pkg:hex/private%2Fpublic_codec@1.2.3", "pkg:hex/public_codec", "pkg:hex/public_codec@latest",
    "pkg:hex/public_codec@v1.2.3", "pkg:hex/public_codec@1.2", "pkg:hex/public_codec@1.2.3-01",
    "pkg:hex/9codec@1.2.3", "pkg:hex/_codec@1.2.3", "pkg:hex/public-codec@1.2.3",
    "pkg:hex/" + "a" * 101 + "@1.2.3", PUBLIC + "-" + "a" * 251,
])
def test_unmodeled_hex_identity_never_reaches_a_provider(purl):
    assert not hex_coordinate(PackageURL.from_string(purl))
    assert osv_batch.query_key(purl) is None
    expected = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=["1.2.3"])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


@pytest.mark.parametrize("purl", [
    PUBLIC + "?repository_url=", PUBLIC + "#.", PUBLIC + "#..", "pkg:hex/%2f/public_codec@1.2.3",
    "pkg:hex/%20/public_codec@1.2.3", "pkg:hex/%09/public_codec@1.2.3", "pkg:hex/%2Fpublic_codec@1.2.3",
])
def test_normalized_away_source_annotations_still_block_public_queries(purl):
    assert osv_batch.query_key(purl) is None
    assert OsvIndex([]).lookup(purl) == ([], ["osv_unsupported_package"])


def test_exact_name_version_and_ecosystem_stay_distinct(tmp_path):
    records = [_advisory(versions=["1.2.3"]), record("OTHER", name=NAME, ecosystem="Pub", versions=["1.2.3"]),
               record("ALIAS", name="app", ecosystem="Hex", versions=["1.2.3"])]
    provider = ci_data.Advisories(snapshot=document(tmp_path, records), offline=True)
    findings, gaps = provider.lookup(PUBLIC)
    row, = findings
    assert not gaps and row["cve"] == "TEST-1" and row["package"] == NAME and row["purl"] == PUBLIC
    assert provider.lookup(PUBLIC + "%2Bcustom") == ([], [])
    assert provider.lookup(PRIVATE) == ([], ["osv_unsupported_package"])


@pytest.mark.parametrize("kind", ["ECOSYSTEM", "SEMVER"])
@pytest.mark.parametrize("version,matched", [
    ("1.2.3-rc.1", False), ("1.2.3-rc.2", True), ("1.2.3-rc.10", True),
    ("1.2.3", True), ("1.2.4-rc.0", True), ("1.2.4", False), ("1.2.4%2Bbuild", False),
])
def test_ordered_bounds_and_release_hint(kind, version, matched):
    bounds = interval(("introduced", "1.2.3-rc.2"), ("fixed", "1.2.4"), kind=kind)
    findings, gaps = OsvIndex([_advisory(bounds)]).lookup("pkg:hex/public_codec@" + version)
    assert not gaps and bool(findings) == matched
    if matched:
        assert findings[0]["osv_fix_versions"] == ["1.2.4"]


@pytest.mark.parametrize("invalid", [
    "1.2", "1.0.0-01", "v2.0.0", "100000000000000.0.0", "1.100000000000000.0",
    "1.2.100000000000000", "2.0.0-rc.100000000000000", "1.2.3\n", "2.0.0-" + "x" * 251,
])
def test_unmodeled_ecosystem_event_cannot_supply_a_fix(invalid):
    bounds = interval(("introduced", "0"), ("fixed", invalid))
    assert OsvIndex([_advisory(bounds)]).lookup(PUBLIC) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=["1.2.3"])]).lookup(PUBLIC)
    assert gaps == ["osv_range_unresolved"] and rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("fixed", ["99999999999999.0.0", "2.0.0-99999999999999",
                                   "2.0.0-rc100000000000000", "2.0.0+100000000000000"])
def test_numeric_cap_respects_build_metadata_and_prerelease_strings(fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(PUBLIC)
    assert not gaps and rows[0]["osv_fix_versions"] == [fixed]


def test_single_osv_transport_receives_just_the_public_identity(monkeypatch):
    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [_advisory(versions=["1.2.3"])]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    rows, gaps = ci_data.Advisories("osv").lookup(PUBLIC)
    assert not gaps and rows[0]["purl"] == PUBLIC


def test_private_siblings_are_excluded_from_batch_and_cache(monkeypatch):
    api = API(page(hit("TEST-1")), details={"TEST-1": _advisory(versions=["1.2.3"])})
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    provider = ci_data.Advisories("osv")
    provider.prefetch([PUBLIC, PRIVATE, OTHER_SOURCE, PUBLIC])
    assert api.posts == [[QUERY]]
    for unsupported in (PRIVATE, OTHER_SOURCE):
        assert provider.lookup(unsupported) == ([], ["osv_unsupported_package"])
    rows, gaps = provider.lookup(PUBLIC)
    assert not gaps and rows[0]["purl"] == PUBLIC


def test_only_public_hex_coordinates_reach_the_local_database(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    queries = []
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda name, **_: queries.append(name) or [])
    provider = ci_data.Advisories(offline=True)
    assert provider.lookup(PUBLIC) == ([], [])
    for unsupported in (PRIVATE, OTHER_SOURCE):
        assert provider.lookup(unsupported) == ([], ["vdb_unsupported_package"])
    assert queries == [PUBLIC]
