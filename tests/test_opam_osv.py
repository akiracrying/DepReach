"""Verify public opam releases against authored OSV snapshots and a fake API."""
import pytest
from packageurl import PackageURL

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, public_opam_purl
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
NAME = "Codec_lib++"
BASE = "pkg:opam/Codec_lib%2B%2B"
VERSION = "1.0~rc2-1"
PUBLIC = BASE + "@" + VERSION
PRIVATE = PUBLIC + "?repository_url=https%3A%2F%2Fprivate.invalid"
QUERY = {"package": {"ecosystem": "opam", "name": NAME}, "version": VERSION}


def _advisory(*ranges, versions=(), **attrs):
    return record(name=NAME, ecosystem="opam", versions=versions, ranges=ranges, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, PRIVATE, PUBLIC + "#subdir", PUBLIC + "#..", PUBLIC + "?repository_url=",
    PUBLIC + "?pin=local", PUBLIC.replace("Codec", "%43odec"), PUBLIC.replace("%2B", "+"),
    PUBLIC.replace("Codec", "team/Codec"), PUBLIC.replace("Codec", "%2FCodec"),
    PUBLIC.replace(BASE, "pkg:opam/123-45"), PUBLIC.replace(BASE, "pkg:opam/a.b"),
    PUBLIC.replace(BASE, "pkg:opam/" + "a" * 101), BASE + "@" + "0" * 257,
    BASE + "@1%202", BASE + "@1.0%2Fprivate", BASE + "@1:1.0",
])
def test_unsupported_input_never_reaches_a_provider(purl):
    assert not public_opam_purl(PackageURL.from_string(purl), purl)
    blocked = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=[VERSION])]).lookup(purl) == blocked
    assert ci_data.Advisories("osv").lookup(purl) == blocked
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: blocked}


@pytest.mark.parametrize("scope", [PUBLIC, BASE])
def test_snapshot_keeps_case_ecosystem_and_installed_spelling(scope, tmp_path):
    item = _advisory(versions=["1.00~rc02-01"])
    item["affected"][0]["package"]["purl"] = scope
    records = [item, record("TEST-2", name=NAME.lower(), ecosystem="opam", versions=[VERSION], aliases=["TEST-1"]),
               record("TEST-3", name=NAME, ecosystem="OPAM", versions=[VERSION], aliases=["TEST-1"]),
               record("TEST-4", name=NAME, ecosystem="npm", versions=[VERSION], aliases=["TEST-1"])]
    provider = ci_data.Advisories(snapshot=document(tmp_path, records), offline=True)
    rows, issues = provider.lookup(PUBLIC)
    row, = rows
    assert not issues and row["cve"] == "TEST-1" and not row["aliases"]
    assert (row["package"], row["installed_version"], row["purl"]) == (NAME, VERSION, PUBLIC)
    assert row["source_records"][0]["versions"] == ["1.00~rc02-01"]


@pytest.mark.parametrize("scope", [
    PRIVATE, BASE.lower(), PUBLIC.lower(), BASE + "@1.0", BASE + "#..", PUBLIC + "?repository_url=",
    "pkg:npm/Codec_lib%2B%2B", "", None, 42, [],
])
def test_conflicting_affected_purl_excludes_a_server_match(scope):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = scope
    assert OsvIndex([item]).lookup(PUBLIC, server_matched=True) == ([], ["osv_opam_scope_unresolved"])


def test_other_repository_cannot_contribute_severity_aliases_or_fix():
    first = _advisory(versions=[VERSION])
    second = _advisory(versions=[VERSION], identifier="TEST-2", database_specific={"severity": "HIGH"})
    bridge = _advisory(interval(("introduced", "0"), ("fixed", "9.0")),
                       identifier="CVE-2099-0001", aliases=["TEST-1", "TEST-2"])
    other = bridge["affected"][0]
    other["package"]["purl"] = PRIVATE
    other["database_specific"] = {"severity": "CRITICAL"}
    first["affected"].append(other)
    rows, issues = OsvIndex([first, second, bridge]).lookup(PUBLIC)
    assert issues == ["osv_opam_scope_unresolved"]
    assert [(r["cve"], r["severity"]) for r in rows] == [("TEST-1", "UNKNOWN"), ("TEST-2", "HIGH")]
    assert all(not r["aliases"] and not r["osv_fix_versions"] and not r["source_records"][0]["ranges"] for r in rows)


@pytest.mark.parametrize("version,matched", [
    ("1.0~rc1", False), ("1.0~rc2", False), ("1.0~rc2-01", True), ("1.0~rc2-2", True),
    ("1.0~rc10", True), ("1.0", True), ("1.0-9", True), ("1.0-10", False), ("1.0+build", False),
])
def test_release_candidates_and_revisions_use_opam_order(version, matched):
    bounds = interval(("introduced", VERSION), ("fixed", "1.0-10"))
    purl = PackageURL(type="opam", name=NAME, version=version).to_string()
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(purl)
    assert not gaps and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == ["1.0-10"]


@pytest.mark.parametrize("op,expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_boundaries_use_opam_equivalence(op, expected):
    bounds = interval(("introduced", "0"), (op, "1.00~rc02-01"))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(PUBLIC)
    assert not gaps and bool(rows) == expected and not any(r["osv_fix_versions"] for r in rows)


def test_semver_only_accepts_unambiguous_numeric_triples():
    bounds = interval(("introduced", "0"), ("fixed", "1.2.10"), kind="SEMVER")
    index = OsvIndex([_advisory(bounds)])
    rows, gaps = index.lookup(BASE + "@1.2.9")
    assert not gaps and rows[0]["osv_fix_versions"] == ["1.2.10"]
    assert index.lookup(BASE + "@1.2.10") == ([], [])
    for version in ("1.0", "1.2.8-1", "1.2.8%2Bbuild", "1.2.08", "1.2.8~beta"):
        assert index.lookup(BASE + "@" + version) == ([], ["osv_range_unresolved"])


@pytest.mark.parametrize("kind,fixed", [
    ("ECOSYSTEM", "1.0/2"), ("ECOSYSTEM", "a" * 257), ("ECOSYSTEM", "1:2.0"),
    ("SEMVER", "2.0.0+1"), ("SEMVER", "2.0.0-rc.1"), ("SEMVER", "1.3"),
    ("SEMVER", "1.3.0.0"), ("GIT", "abcdef"),
])
def test_unresolved_ranges_cannot_supply_a_server_match_or_fix(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    target = BASE + "@1.0.0"
    assert OsvIndex([_advisory(bounds)]).lookup(target, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=["1.0.0", "v/2"])]).lookup(target)
    assert gaps == (["osv_invalid_version"] if kind == "GIT" else ["osv_invalid_version", "osv_range_unresolved"])
    assert rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("level,expected", [("UNKNOWN", "LOW"), ("HIGH", "HIGH")])
def test_matching_severity_and_replay_stay_scoped_to_the_release(level, expected):
    item = _advisory(versions=[VERSION], database_specific={"severity": level})
    item["affected"][0]["database_specific"] = {"severity": "LOW"}
    other = _advisory(versions=["1.0"])["affected"][0]
    other["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    item["affected"].append(other)
    index = OsvIndex([item])
    rows, gaps = index.lookup(PUBLIC, server_matched=True)
    assert not gaps and rows[0]["severity"] == expected and rows[0]["score"] is None
    evidence, = rows[0]["source_records"]
    assert evidence["versions"] == [VERSION, "1.0"]
    assert _match([evidence], PackageURL.from_string(PUBLIC)) == (True, set(), set())
    rows, gaps = index.lookup(BASE + "@1.0")
    assert not gaps and rows[0]["severity"] == "CRITICAL" and rows[0]["score"] == 9.8


@pytest.mark.parametrize("version", [VERSION, "1.0~rc2-01", "1.0~rc2", "1.0", "v/2"])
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
    if version in (VERSION, "1.0~rc2-01"):
        assert groups[PUBLIC] == OsvIndex([item]).lookup(PUBLIC)
        assert groups[PUBLIC][0][0]["purl"] == PUBLIC
    else:
        issue = "osv_invalid_version" if version == "v/2" else "osv_server_disagreement"
        assert groups[PUBLIC] == ([], [issue])


def test_batch_keeps_adjacent_builds_separate():
    first, second = BASE + "@1.0%2Blto1", BASE + "@1.0%2Blto2"
    item = _advisory(interval(("introduced", "1.0+lto1"), ("fixed", "1.0+lto2")))
    api = API(page(hit("TEST-1"), hit("TEST-1")), details={"TEST-1": item})
    results = osv_batch.batch_lookup([first, second, first], fetch=api)
    assert api.posts == [[dict(QUERY, version="1.0+lto1"), dict(QUERY, version="1.0+lto2")]]
    assert len(api.gets) == 1
    assert results[second] == ([], ["osv_server_disagreement"])
    assert results[first][0][0]["osv_fix_versions"] == ["1.0+lto2"]


def test_opam_specific_leading_characters_reach_both_apis(monkeypatch):
    purl = "pkg:opam/%2BCodec@~dev"
    item = record(name="+Codec", ecosystem="opam", versions=["~dev"], modified=STAMP)
    query = {"package": {"ecosystem": "opam", "name": "+Codec"}, "version": "~dev"}
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    expected = OsvIndex([item]).lookup(purl)
    assert expected[0][0]["installed_version"] == "~dev" and not expected[1]
    assert osv_batch.batch_lookup([purl], fetch=api)[purl] == expected
    assert api.posts == [[query]]

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == query
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.query_key("pkg:npm/%2BCodec@~dev") is None


def test_vdb_cannot_replace_the_opam_identity_check(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No opam VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PUBLIC) == ([], ["vdb_unsupported_package"])
