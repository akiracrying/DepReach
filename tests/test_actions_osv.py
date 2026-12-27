"""GitHub Actions OSV identities, approved release comparisons and synthetic responses."""
from packageurl import PackageURL
import pytest

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, public_github_purl, valid_github_version
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
BASE = "pkg:github/example/tool"
VERSION = "1.2.3"
APPROVED = BASE + "@" + VERSION
PATCH = BASE + "@1.2.4"
OTHER = "pkg:github/other/tool"
PRIVATE = APPROVED + "?repository_url=https%3A%2F%2Fprivate.invalid"
COMMIT = "abcd" * 10
SCOPE = "osv_github_scope_unresolved"
QUERY = {"package": {"ecosystem": "GitHub Actions", "name": "example/tool"}, "version": VERSION}


def _advisory(*ranges, versions=(), name="Example/TOOL", **fields):
    return record(name=name, ecosystem="GitHub Actions", versions=versions, ranges=ranges, modified=STAMP, **fields)


@pytest.mark.parametrize("release", [VERSION, "v1.2.3"])
@pytest.mark.parametrize("scope", [BASE, APPROVED, BASE + "@v1.2.3", "pkg:github/Example/Tool@v1.2.3"])
def test_snapshot_keeps_original_spelling_and_verified_identity(tmp_path, release, scope):
    item = _advisory(versions=[release])
    item["affected"][0]["package"]["purl"] = scope
    unrelated = _advisory(versions=[VERSION], name="other/tool", identifier="OTHER", aliases=["TEST-1"])
    npm = record("NPM", name="example/tool", ecosystem="npm", versions=[VERSION], aliases=["TEST-1"])
    provider = ci_data.Advisories(snapshot=document(tmp_path, [item, unrelated, npm]), offline=True)
    findings, issues = provider.lookup(APPROVED)
    row, = findings
    assert not issues and row["cve"] == "TEST-1" and row["aliases"] == []
    assert (row["package"], row["installed_version"], row["purl"]) == ("example/tool", VERSION, APPROVED)
    assert row["source_records"][0]["versions"] == [release]
    assert provider.lookup(PATCH) == ([], [SCOPE] if "@" in scope else [])


@pytest.mark.parametrize("value", [None, False, [], {}, 123, "", "1", "v1", "V1.2.3", "v1.2.3", "01.2.3",
                                   "1.02.3", "1.2.03", "1.2.3-alpha.1", "1.2.3+4", "1.2.3.0", "1.2.3\n",
                                   "１.2.3", "1.2.1000000000", "1.1000000000.3", COMMIT])
def test_only_canonical_releases_can_appear_in_approvals(value):
    assert not valid_github_version(value)


@pytest.mark.parametrize("purl", [
    BASE, BASE + "@v1.2.3", BASE + "@1", BASE + "@v1", BASE + "@main", BASE + "@" + COMMIT,
    BASE + "@1.2.3-rc.1", BASE + "@1.2.3%2B1", BASE + "@1.2.03", BASE + "@1.2.1000000000",
    PRIVATE, APPROVED + "?source=", APPROVED + "#.", APPROVED + "#.github/workflows/test.yml",
    APPROVED + "\n", APPROVED.replace("example", "Example"), APPROVED.replace("example", "example/other"),
    APPROVED.replace("example", "ex--ample"), APPROVED.replace("example", "a" * 40),
    APPROVED.replace("tool", "tool.git"), APPROVED.replace("tool", "tool."), APPROVED.replace("tool", "tool..x"),
    APPROVED.replace("tool", "%74ool"), APPROVED.replace("example/", ""), APPROVED.replace("/", "//", 1),
])
def test_noncanonical_references_never_reach_lookup(purl):
    assert not public_github_purl(PackageURL.from_string(purl), purl)
    expected = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(versions=[VERSION])]).lookup(purl) == expected
    assert ci_data.Advisories("osv").lookup(purl) == expected
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: expected}


def test_normalization_cannot_turn_non_ascii_owner_into_an_approved_repository():
    index = OsvIndex([_advisory(versions=[VERSION], name="\u212A/tool")])
    assert index.lookup("pkg:github/k/tool@1.2.3") == ([], [])


@pytest.mark.parametrize("kind", ["ECOSYSTEM", "SEMVER"])
@pytest.mark.parametrize("op", ["fixed", "limit", "last_affected"])
def test_inclusive_and_exclusive_boundaries(kind, op):
    bounds = interval(("introduced", "v1.2.3"), (op, "v1.2.4"), kind=kind)
    index = OsvIndex([_advisory(bounds)])
    assert index.lookup(BASE + "@1.2.2") == ([], [])
    findings, gaps = index.lookup(APPROVED)
    assert not gaps and findings[0]["osv_fix_versions"] == (["v1.2.4"] if op == "fixed" else [])
    assert findings[0]["source_records"][0]["ranges"] == [bounds]
    findings, gaps = index.lookup(PATCH)
    assert not gaps and bool(findings) == (op == "last_affected")
    assert index.lookup(BASE + "@1.2.5") == ([], [])


@pytest.mark.parametrize("version,fix", [
    ("0.0.0", "v1.2.4"), ("1.2.3", "v1.2.4"), ("1.2.4", None), ("1.2.8", None),
    ("1.2.9", "1.2.10"), ("1.2.10", None), ("999999999.999999999.999999999", None),
])
def test_numeric_release_order_and_disjoint_intervals(version, fix):
    bounds = interval(("fixed", "1.2.10"), ("introduced", "0"), ("fixed", "v1.2.4"), ("introduced", "v1.2.9"))
    findings, gaps = OsvIndex([_advisory(bounds)]).lookup(BASE + "@" + version)
    assert not gaps and [row["osv_fix_versions"] for row in findings] == ([[fix]] if fix else [])


@pytest.mark.parametrize("kind", ["ECOSYSTEM", "SEMVER"])
@pytest.mark.parametrize("invalid", [
    "v1", "1.2", "main", COMMIT, "vv1.2.4", "V1.2.4", "v1.02.4", "1.2.4-rc.1", "1.2.4+local", "1.2.4\n",
    "v1.2.４", "1.2.1000000000", "1.2." + "4" * 512,
])
def test_inconclusive_version_data_cannot_supply_a_fix_or_erase_a_match(kind, invalid):
    item = _advisory(interval(("introduced", "0"), ("fixed", invalid), kind=kind), versions=[invalid, "v1.2.3"])
    index = OsvIndex([item])
    rows, gaps = index.lookup(APPROVED)
    assert gaps == ["osv_invalid_version", "osv_range_unresolved"]
    assert rows[0]["cve"] == "TEST-1" and not rows[0]["osv_fix_versions"]
    assert index.lookup(PATCH) == ([], gaps)


@pytest.mark.parametrize("scope", [
    OTHER, PATCH, BASE + "@v1.2.4", BASE + "@V1.2.3", BASE + "@v1", BASE + "@" + COMMIT,
    PRIVATE, APPROVED + "#.", APPROVED + "#src", APPROVED + "?source=", APPROVED.replace("tool", "%74ool"),
    "pkg:github/example/tool/action", "pkg:npm/example/tool", "", None, 42, [],
])
def test_contradictory_purl_cannot_merge_aliases_raise_severity_or_supply_a_fix(scope):
    low = _advisory(versions=[VERSION])
    high = _advisory(versions=[VERSION], identifier="TEST-2", database_specific={"severity": "HIGH"})
    bridge = _advisory(interval(("introduced", "0"), ("fixed", "9.0.0")),
                       identifier="CVE-2099-0001", aliases=["TEST-1", "TEST-2"])
    row = bridge["affected"][0]
    row["package"]["purl"] = scope
    row["database_specific"] = {"severity": "CRITICAL"}
    low["affected"].append(row)
    index = OsvIndex([low, high, bridge])
    for server in (False, True):
        findings, issues = index.lookup(APPROVED, server_matched=server)
        assert issues == [SCOPE]
        assert [(r["cve"], r["severity"]) for r in findings] == [("TEST-1", "UNKNOWN"), ("TEST-2", "HIGH")]
        assert all(not r["aliases"] and not r["osv_fix_versions"] for r in findings)
        assert all(not r["source_records"][0]["ranges"] for r in findings)


@pytest.mark.parametrize("scope", [BASE, APPROVED, PRIVATE, BASE + "?broken", APPROVED.replace("tool", "%74ool")])
def test_purl_alone_cannot_grant_a_match(scope):
    item = _advisory(versions=[VERSION], name="other/tool")
    item["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([item])
    assert index.lookup(APPROVED) == ([], [SCOPE])
    assert index.lookup(OTHER + "@" + VERSION) == ([], [SCOPE])


def test_nonmatching_release_cannot_supply_severity():
    item = _advisory(versions=["v1.2.3"])
    other = _advisory(versions=["1.2.4"])["affected"][0]
    other["database_specific"] = {"severity": "CRITICAL"}
    item["affected"].append(other)
    index = OsvIndex([item])
    for purl, severity in [(APPROVED, "UNKNOWN"), (PATCH, "CRITICAL")]:
        findings, gaps = index.lookup(purl)
        assert not gaps and findings[0]["severity"] == severity
        evidence, = findings[0]["source_records"]
        assert evidence["versions"] == ["v1.2.3", "1.2.4"]
        assert _match([evidence], PackageURL.from_string(purl)) == (True, set(), set())


@pytest.mark.parametrize("item,diagnostic,local,server", [
    (_advisory(versions=["v1.2.3"]), None, True, True),
    (_advisory(versions=["1.2.4"]), "osv_server_disagreement", False, True),
    (_advisory(versions=["v1"]), "osv_invalid_version", False, True),
    (_advisory(versions=[COMMIT]), "osv_invalid_version", False, True),
    (_advisory(), "osv_affected_versions_missing", False, True),
    (_advisory(interval(("introduced", "0"), ("fixed", COMMIT), kind="GIT")), "osv_range_unresolved", False, True),
    (_advisory(interval(("introduced", "0"), ("fixed", COMMIT), kind="GIT"), versions=[VERSION]),
     "osv_range_unresolved", True, True),
    (_advisory(versions=[VERSION], name="other/tool"), "osv_package_mismatch", False, False),
])
def test_single_and_batch_preserve_scoped_server_results(monkeypatch, item, diagnostic, local, server):
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    result = osv_batch.batch_lookup([APPROVED, APPROVED, PRIVATE], fetch=api)
    assert api.posts == [[QUERY]] and result[PRIVATE] == ([], ["osv_unsupported_package"])

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == QUERY
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    assert ci_data.Advisories("osv").lookup(APPROVED) == result[APPROVED]
    rows, issues = result[APPROVED]
    assert bool(rows) == server and issues == ([diagnostic] if diagnostic else [])
    if rows:
        assert rows[0]["source_records"][0]["matched"] is True and not rows[0]["osv_fix_versions"]
    assert bool(OsvIndex([item]).lookup(APPROVED)[0]) == local


def test_prefetch_does_not_transfer_an_approved_release_to_another_version_or_repository(monkeypatch):
    item = _advisory(versions=[VERSION])
    item["affected"][0]["package"]["purl"] = APPROVED
    api = API(page(hit("TEST-1"), hit("TEST-1"), {}), details={"TEST-1": item})
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    provider = ci_data.Advisories("osv")
    second = OTHER + "@" + VERSION
    provider.prefetch([PATCH, second, APPROVED, APPROVED])
    assert api.posts == [[QUERY, {**QUERY, "version": "1.2.4"},
                          {**QUERY, "package": {"ecosystem": "GitHub Actions", "name": "other/tool"}}]]
    assert len(api.gets) == 1
    assert provider.lookup(APPROVED) == OsvIndex([item]).lookup(APPROVED)
    assert provider.lookup(PATCH) == ([], [SCOPE])
    assert provider.lookup(second) == ([], [])


def test_no_local_vdb_fallback_for_actions(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "_process_one_component", lambda *_: pytest.fail("No GitHub VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(APPROVED) == ([], ["vdb_unsupported_package"])
