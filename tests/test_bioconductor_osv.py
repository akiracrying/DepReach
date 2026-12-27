"""Synthetic R registry comparisons with separate Bioconductor release and channel evidence."""
import json

from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, package_key, supported_coordinate
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
NAME, VERSION = "Codec", "1.2-3"
BASE = "pkg:generic/bioconductor/Codec"
QUALIFIERS = "?bioconductor_release=3.21&channel=software"
PUBLIC = BASE + "@" + VERSION + QUALIFIERS
OTHER = PUBLIC.replace("3.21", "3.22")
CHANNEL = PUBLIC.replace("software", "annotation")
PRIVATE = PUBLIC + "&repository_url=https%3A%2F%2Fprivate.invalid"
CRAN = "pkg:cran/Codec@1.2-3"
QUERY = {"package": {"ecosystem": "Bioconductor", "name": NAME}, "version": VERSION}
SCOPE = "osv_bioconductor_scope_unresolved"


def _advisory(*ranges, versions=(), **attrs):
    return record(name=NAME, ecosystem="Bioconductor", ranges=ranges, versions=versions, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, BASE + QUALIFIERS, BASE + "@1.2-3", "pkg:generic/Codec@1.2-3",
    "pkg:generic/Codec@1.2-3" + QUALIFIERS, PUBLIC.replace("bioconductor/", "private/"),
    PUBLIC.replace("/Codec", "/private/Codec"), PUBLIC.replace("/Codec", "/%43odec"),
    PUBLIC.replace("Codec", "R"), PUBLIC.replace("Codec", "foo_bar"), PUBLIC.replace("Codec", "Codec."),
    PUBLIC.replace("bioconductor/", "Bioconductor/"), PUBLIC.replace("3.21", "3.021"),
    PUBLIC.replace("3.21", "3.21.1"), PUBLIC.replace("software", "unknown"),
    PUBLIC.replace("software", "Software"), PUBLIC.replace(VERSION, "1"),
    PUBLIC.replace(VERSION, "1.2.3-beta"), PUBLIC.replace(VERSION, "1.2147483648"),
    PUBLIC.replace("bioconductor_release=3.21&", ""), PUBLIC.replace("&channel=software", ""),
    PUBLIC.replace(QUALIFIERS, "?channel=software&bioconductor_release=3.21"),
    PUBLIC + "&channel=software", PRIVATE, PUBLIC + "#src", PUBLIC + "#.", PUBLIC + "&other=",
])
def test_unqualified_or_rewritten_generic_purl_never_reaches_a_provider(purl):
    assert not supported_coordinate(PackageURL.from_string(purl), purl)
    expected = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=[VERSION])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


def test_generic_namespace_alone_has_no_ecosystem():
    for raw in (BASE, BASE + "@1.2-3", BASE + QUALIFIERS, PRIVATE):
        with pytest.raises(ValueError):
            package_key(PackageURL.from_string(raw))


@pytest.mark.parametrize("channel", ["software", "annotation", "experiment", "workflows", "books"])
@pytest.mark.parametrize("versioned", [False, True])
def test_release_specific_snapshot_excludes_same_named_cran_and_preserves_original_version(tmp_path, channel, versioned):
    purl = PUBLIC.replace("software", channel)
    assert package_key(PackageURL.from_string(purl)) == ("Bioconductor", NAME)
    item = _advisory(versions=["1.02.3-0", "1.2.3.0", "1.02.3-0"])
    item["affected"][0]["package"]["purl"] = purl if versioned else purl.replace("@1.2-3", "")
    records = [
        item, record("CRAN-1", name=NAME, ecosystem="CRAN", versions=[VERSION]),
        record("NAME-1", name=NAME.lower(), ecosystem="Bioconductor", versions=[VERSION], aliases=["TEST-1"]),
        record("OTHER-1", name=NAME, ecosystem="bioconductor", versions=[VERSION], aliases=["TEST-1"]),
    ]
    provider = ci_data.Advisories(snapshot=document(tmp_path, records), offline=True)
    rows, gaps = provider.lookup(purl)
    row, = rows
    assert not gaps and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == (NAME, VERSION, purl)
    assert row["source_records"][0]["versions"] == item["affected"][0]["versions"]
    assert _match(row["source_records"], PackageURL.from_string(purl)) == (True, set(), set())
    assert [r["cve"] for r in provider.checked(CRAN)] == ["CRAN-1"]
    assert provider.lookup(purl.replace("3.21", "3.20")) == ([], [SCOPE])


@pytest.mark.parametrize("scope", [
    CRAN, BASE, BASE + "@1.2-3", CHANNEL, OTHER, OTHER.replace("@1.2-3", ""),
    PUBLIC.lower(), PRIVATE, PUBLIC + "#.", PUBLIC + "&other=", PUBLIC.replace(VERSION, "1.2.3.0"),
    PUBLIC.replace(VERSION, "1.2-4"), "", None, 42, [],
])
def test_wrong_release_channel_or_version_cannot_link_aliases_or_raise_severity(scope):
    one = _advisory(versions=[VERSION])
    two = _advisory(versions=[VERSION], identifier="TEST-2")
    bridge = _advisory(interval(("introduced", "0"), ("fixed", "9.0")),
                       identifier="CVE-2099-0001", aliases=["TEST-1", "TEST-2"])
    affected = bridge["affected"][0]
    affected["package"]["purl"] = scope
    affected["database_specific"] = {"severity": "CRITICAL"}
    one["affected"].append(affected)
    index = OsvIndex([one, bridge, two])
    for server in (False, True):
        rows, issues = index.lookup(PUBLIC, server_matched=server)
        assert issues == [SCOPE]
        assert [r["cve"] for r in rows] == ["TEST-1", "TEST-2"]
        assert all(not r["aliases"] and not r["osv_fix_versions"] and r["severity"] == "UNKNOWN" for r in rows)
        assert all(not r["source_records"][0]["ranges"] for r in rows)


@pytest.mark.parametrize("ecosystem,scope", [
    ("CRAN", PUBLIC), ("CRAN", BASE), ("CRAN", PRIVATE), ("CRAN", PUBLIC.replace("Codec", "%43odec")),
    ("Bioconductor", CRAN), ("Bioconductor", "pkg:cran/Codec"), ("Bioconductor", "pkg:cran/%43odec?bad"),
])
def test_conflicting_package_key_is_not_authorized_by_a_purl(ecosystem, scope):
    item = record(name=NAME, ecosystem=ecosystem, versions=[VERSION])
    item["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([item])
    assert index.lookup(PUBLIC) == ([], [SCOPE])
    assert index.lookup(CRAN) == ([], ["osv_cran_scope_unresolved"])


@pytest.mark.parametrize("target,affected", [
    ("1.2", False), ("1.02.2", False), ("1.2-3", True), ("1.2.3.0", True),
    ("1.2.9", True), ("1.2.10", False), ("1.2.10-0", False), ("1.10", False),
])
def test_numeric_bounds_and_fix_hints_survive_local_replay(target, affected):
    bounds = interval(("introduced", "1.2.3"), ("fixed", "1.2-10"))
    purl = PUBLIC.replace(VERSION, target)
    rows, issues = OsvIndex([_advisory(bounds)]).lookup(purl)
    assert not issues and bool(rows) == affected
    if affected:
        assert rows[0]["osv_fix_versions"] == ["1.2-10"]
        assert _match(rows[0]["source_records"], PackageURL.from_string(purl)) == (True, set(), {"1.2-10"})


@pytest.mark.parametrize("op,affected", [("limit", False), ("fixed", False), ("last_affected", True)])
def test_equivalent_boundaries(op, affected):
    bounds = interval(("introduced", "0"), (op, "1.2.3.0"))
    rows, issues = OsvIndex([_advisory(bounds)]).lookup(PUBLIC)
    assert not issues and bool(rows) == affected and not any(row["osv_fix_versions"] for row in rows)


@pytest.mark.parametrize("kind,fixed", [
    ("ECOSYSTEM", "2"), ("ECOSYSTEM", "1.2-rc"), ("ECOSYSTEM", "2.2147483648"),
    ("SEMVER", "1.2.3-4"), ("GIT", "abcdef"),
])
def test_ambiguous_intervals_do_not_supply_server_hits_or_fix_versions(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    purl = PUBLIC.replace(VERSION, "1.2.3")
    assert OsvIndex([_advisory(bounds)]).lookup(purl, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=[VERSION, "v2"])]).lookup(purl)
    assert "osv_invalid_version" in gaps and rows[0]["osv_fix_versions"] == []


def test_hyphen_in_r_release_is_not_a_semver_prerelease():
    bounds = interval(("introduced", "0"), ("fixed", "1.2.4"), kind="SEMVER")
    index = OsvIndex([_advisory(bounds)])
    assert index.lookup(PUBLIC.replace(VERSION, "1.2.3-1")) == ([], ["osv_range_unresolved"])
    rows, issues = index.lookup(PUBLIC.replace(VERSION, "1.2.3"))
    assert not issues and rows[0]["osv_fix_versions"] == ["1.2.4"]


@pytest.mark.parametrize("purls", [[PUBLIC, CHANNEL, OTHER], [OTHER, CHANNEL, PUBLIC], [CHANNEL, PUBLIC, OTHER]])
def test_batch_shares_a_query_but_rechecks_each_release_channel_and_registry(purls):
    selected = _advisory(versions=[VERSION])
    selected["affected"][0]["package"]["purl"] = BASE + QUALIFIERS
    cran = record("CRAN-1", name=NAME, ecosystem="CRAN", versions=[VERSION], modified=STAMP)
    api = API(page(hit("TEST-1"), hit("CRAN-1")), details={"TEST-1": selected, "CRAN-1": cran})
    output = osv_batch.batch_lookup([*purls, PUBLIC, CRAN, PRIVATE], fetch=api)
    assert api.posts == [[QUERY, {"package": {"ecosystem": "CRAN", "name": NAME}, "version": VERSION}]]
    assert len(api.gets) == 2
    assert output[PUBLIC] == OsvIndex([selected]).lookup(PUBLIC)
    assert output[CRAN] == OsvIndex([cran]).lookup(CRAN)
    assert output[OTHER] == output[CHANNEL] == ([], [SCOPE])
    assert output[PRIVATE] == ([], ["osv_unsupported_package"])


def test_provider_prefetch_cache_cannot_transfer_results_across_channels(monkeypatch):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = PUBLIC
    api = API(page({}, hit("TEST-1")), details={"TEST-1": item})
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    provider = ci_data.Advisories("osv")
    provider.prefetch([PUBLIC, CHANNEL, OTHER, CRAN])
    assert api.posts == [[{"package": {"ecosystem": "CRAN", "name": NAME}, "version": VERSION}, QUERY]]
    assert provider.lookup(PUBLIC) == OsvIndex([item]).lookup(PUBLIC)
    assert provider.lookup(OTHER) == provider.lookup(CHANNEL) == ([], [SCOPE])
    assert provider.lookup(CRAN) == ([], [])


def test_batch_expansion_budget_covers_each_installation(monkeypatch):
    item = _advisory(versions=[VERSION])
    monkeypatch.setattr(osv_batch, "MAX_MATCH_BYTES", len(json.dumps(item, separators=(",", ":"))))
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    output = osv_batch.batch_lookup([PUBLIC, CHANNEL], fetch=api)
    assert api.posts == [[QUERY]]
    assert output[PUBLIC] == output[CHANNEL] == ([], ["osv_detail_expansion_limit"])


@pytest.mark.parametrize("version,diagnostic", [
    (VERSION, None), ("1.2.3.0", None), ("1.2-4", "osv_server_disagreement"), ("main", "osv_invalid_version"),
])
def test_single_and_batch_recheck_the_reported_version(monkeypatch, version, diagnostic):
    item = _advisory(versions=[version])
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    groups = osv_batch.batch_lookup([PUBLIC, PRIVATE], fetch=api)
    assert api.posts == [[QUERY]]

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert ci_data.Advisories("osv").lookup(PUBLIC) == groups[PUBLIC]
    if diagnostic:
        assert groups[PUBLIC] == ([], [diagnostic])
    else:
        assert groups[PUBLIC] == OsvIndex([item]).lookup(PUBLIC)
        assert groups[PUBLIC][0][0]["purl"] == PUBLIC


def test_no_local_vdb_fallback(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "_process_one_component", lambda *_: pytest.fail("No Bioconductor VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PUBLIC) == ([], ["vdb_unsupported_package"])
