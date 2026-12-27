"""Use authored OSV snapshots and mocked requests for WordPress.org extensions."""
import pytest
from packageurl import PackageURL

from scripts import ci_data, osv_batch
from scripts.osv import OsvIndex, _match, package_key, supported_coordinate
from tests.test_fleet import offline
from tests.test_osv import document, interval, record
from tests.test_osv_batch import API, STAMP, hit, page


pytestmark = pytest.mark.usefixtures("offline")
BASE = "pkg:generic/wordpress/viewer"
QUALIFIERS = "?extension=plugin&registry=wordpress.org"
PLUGIN = BASE + "@1.0" + QUALIFIERS
THEME = PLUGIN.replace("plugin", "theme")
PRIVATE = PLUGIN.replace("wordpress.org", "private.invalid")
SCOPE = "osv_wordpress_scope_unresolved"
FIX = interval(("introduced", "0"), ("fixed", "1.0.0"))


def _advisory(*ranges, versions=(), name="viewer", ecosystem="WordPress:Plugin", **attrs):
    return record(name=name, ecosystem=ecosystem, versions=versions, ranges=ranges, modified=STAMP, **attrs)


@pytest.mark.parametrize("purl", [
    BASE, BASE + "@1.0", BASE + QUALIFIERS, PRIVATE, PLUGIN + "#source", PLUGIN + "#.",
    PLUGIN + "&other=", PLUGIN + "&extension=plugin", PLUGIN.replace("viewer", "%76iewer"),
    PLUGIN.replace("viewer", "Viewer"), PLUGIN.replace("viewer", "demo/viewer"),
    PLUGIN.replace("viewer", "v--w"), PLUGIN.replace("viewer", "v_w"), PLUGIN.replace("1.0", "01.0"),
    PLUGIN.replace("1.0", "1.0-rc"), PLUGIN.replace("/wordpress/", "/WordPress/"),
    PLUGIN.replace("/wordpress/", "/"), PLUGIN.replace("plugin", "Plugin"), PLUGIN.replace("plugin", "core"),
    PLUGIN.replace("extension=plugin&", ""), PLUGIN.replace("&registry=wordpress.org", ""),
    PLUGIN.replace(QUALIFIERS, "?registry=wordpress.org&extension=plugin"),
    PLUGIN + "&repository_url=https%3A%2F%2Fprivate.invalid",
])
def test_wrong_origin_kind_or_spelling_blocks_lookups(purl):
    assert not supported_coordinate(PackageURL.from_string(purl), purl)
    blocked = ([], ["osv_unsupported_package"])
    assert OsvIndex([_advisory(FIX)]).lookup(purl) == blocked
    assert ci_data.Advisories("osv").lookup(purl) == blocked
    assert osv_batch.batch_lookup([purl], fetch=API()) == {purl: blocked}


@pytest.mark.parametrize("purl", [BASE, PRIVATE, PLUGIN.replace("plugin", "core"), BASE + "@1.0"])
def test_key_requires_extension_kind_version_and_public_origin(purl):
    with pytest.raises(ValueError):
        package_key(PackageURL.from_string(purl))


@pytest.mark.parametrize("purl,other,ecosystem", [(PLUGIN, THEME, "WordPress:Plugin"),
                                                 (THEME, PLUGIN, "WordPress:Theme")])
@pytest.mark.parametrize("spelling", ["omitted", "canonical", "versioned"])
def test_snapshot_scopes_extensions_and_rechecks_evidence(tmp_path, purl, other, ecosystem, spelling):
    assert package_key(PackageURL.from_string(purl)) == (ecosystem, "viewer")
    item = _advisory(FIX, ecosystem=ecosystem)
    if spelling != "omitted":
        item["affected"][0]["package"]["purl"] = purl if spelling == "versioned" else purl.replace("@1.0", "")
    items = [item]
    for package, name in (("WordPress:Core", "viewer"), (ecosystem, "Viewer"), (ecosystem.lower(), "viewer"),
                          ("npm", "viewer"), ("Packagist", "wpackagist-plugin/viewer")):
        items.append(_advisory(versions=["1.0"], name=name, ecosystem=package, identifier=f"TEST-{len(items)+1}",
                               aliases=["TEST-1"], database_specific={"severity": "CRITICAL"}))
    provider = ci_data.Advisories(snapshot=document(tmp_path, items), offline=True)
    row, = provider.checked(purl)
    assert row["cve"] == "TEST-1" and row["severity"] == "UNKNOWN" and not row["aliases"]
    assert (row["package"], row["installed_version"], row["purl"]) == ("viewer", "1.0", purl)
    assert row["osv_fix_versions"] == ["1.0.0"]
    assert _match(row["source_records"], PackageURL.from_string(purl)) == (True, set(), {"1.0.0"})
    assert provider.lookup(other) == ([], [])


def test_bare_wordpress_slug_is_ambiguous_even_for_a_single_kind():
    item = _advisory(FIX, ecosystem="WordPress")
    index = OsvIndex([item])
    assert index.lookup(PLUGIN) == index.lookup(THEME) == ([], [SCOPE])
    assert index.lookup(PLUGIN.replace("viewer", "other")) == ([], [])


@pytest.mark.parametrize("scope", [
    None, [], "", BASE, BASE + "@1.0", PRIVATE, THEME, THEME.replace("@1.0", ""),
    PLUGIN + "&other=", PLUGIN + "#.", PLUGIN.replace("viewer", "Viewer"), PLUGIN.replace("viewer", "other"),
    PLUGIN.replace("viewer", "%76iewer"), PLUGIN.replace("1.0", "1.0.0"), PLUGIN.replace("plugin", "core"),
    PLUGIN.replace("&registry=wordpress.org", ""), "pkg:composer/wpackagist-plugin/viewer",
])
def test_wrong_purl_cannot_bridge_aliases_or_donate_severity_and_fix(scope):
    first = _advisory(versions=["1.0"])
    second = _advisory(versions=["1.0"], identifier="TEST-2")
    bridge = _advisory(FIX, identifier="CVE-2099-0001", aliases=["TEST-1", "TEST-2"])
    bad = bridge["affected"][0]
    bad["package"]["purl"] = scope
    bad["database_specific"] = {"severity": "CRITICAL"}
    first["affected"].append(bad)
    index = OsvIndex([first, second, bridge])
    for server in (False, True):
        rows, issues = index.lookup(PLUGIN, server_matched=server)
        assert issues == [SCOPE] and [row["cve"] for row in rows] == ["TEST-1", "TEST-2"]
        for row in rows:
            assert row["severity"] == "UNKNOWN" and not row["aliases"] and not row["osv_fix_versions"]
            assert len(row["source_records"]) == 1 and not row["source_records"][0]["ranges"]


@pytest.mark.parametrize("other", [THEME, PLUGIN.replace("viewer", "other"), THEME.replace("viewer", "other")])
def test_reverse_conflict_warns_both_identities_without_a_hit(other):
    item = _advisory(FIX)
    item["affected"][0]["package"]["purl"] = other
    index = OsvIndex([item])
    assert index.lookup(PLUGIN) == index.lookup(other) == ([], [SCOPE])


@pytest.mark.parametrize("version,matched", [
    ("0.1", False), ("1", False), ("1.0", True), ("1.0.0", True), ("1.9", True), ("1.10", False), ("2", False),
])
def test_numeric_php_order(version, matched):
    bounds = interval(("introduced", "1.0"), ("fixed", "1.10"))
    purl = PLUGIN.replace("1.0", version)
    rows, issues = OsvIndex([_advisory(bounds)]).lookup(purl)
    assert not issues and bool(rows) == matched
    if matched:
        assert rows[0]["osv_fix_versions"] == ["1.10"]


@pytest.mark.parametrize("op,expected", [("limit", False), ("last_affected", True), ("fixed", False)])
def test_numeric_endpoints(op, expected):
    item = _advisory(interval(("introduced", "0"), (op, "1.0")))
    rows, issues = OsvIndex([item]).lookup(PLUGIN)
    assert not issues and bool(rows) == expected and not any(r["osv_fix_versions"] for r in rows)


def test_explicit_releases_require_exact_component_count():
    item = _advisory(versions=["1.0.0"])
    assert OsvIndex([item]).lookup(PLUGIN) == ([], [])
    assert OsvIndex([item]).lookup(PLUGIN, server_matched=True) == ([], ["osv_server_disagreement"])


@pytest.mark.parametrize("kind,fixed", [
    ("ECOSYSTEM", "2.0.0-rc"), ("ECOSYSTEM", "1.02"), ("ECOSYSTEM", "9999999999"),
    ("SEMVER", "2.0"), ("SEMVER", "2.0.0+build"), ("SEMVER", "2.0.0-rc"), ("GIT", "abcdef"),
])
def test_unsupported_order_cannot_supply_a_server_match_or_a_fix(kind, fixed):
    bounds = interval(("introduced", "0"), ("fixed", fixed), kind=kind)
    purl = PLUGIN.replace("1.0", "1.0.0")
    assert OsvIndex([_advisory(bounds)]).lookup(purl, server_matched=True) == ([], ["osv_range_unresolved"])
    rows, gaps = OsvIndex([_advisory(bounds, versions=["1.0.0", "v1"])]).lookup(purl)
    assert gaps == ["osv_invalid_version", "osv_range_unresolved"]
    assert len(rows) == 1 and not rows[0]["osv_fix_versions"]


def test_semver_requires_compatible_numeric_triples():
    item = _advisory(interval(("introduced", "0"), ("fixed", "1.1.0"), kind="SEMVER"))
    index = OsvIndex([item])
    assert index.lookup(PLUGIN) == ([], ["osv_range_unresolved"])
    rows, gaps = index.lookup(PLUGIN.replace("1.0", "1.0.0"))
    assert not gaps and rows[0]["osv_fix_versions"] == ["1.1.0"]


def test_shared_server_detail_rechecks_each_kind_and_version(monkeypatch):
    item = _advisory(FIX)
    item["affected"] += _advisory(ecosystem="WordPress:Theme", versions=["2.0"])["affected"]
    fixed = PLUGIN.replace("1.0", "1.0.0")
    api = API(page(hit("TEST-1"), hit("TEST-1"), hit("TEST-1")), details={"TEST-1": item})
    output = osv_batch.batch_lookup([PLUGIN, THEME, PLUGIN, PRIVATE, fixed], fetch=api)
    queries = [{"package": {"ecosystem": "WordPress:" + kind, "name": "viewer"}, "version": version}
               for kind, version in (("Plugin", "1.0"), ("Theme", "1.0"), ("Plugin", "1.0.0"))]
    assert api.posts == [queries] and len(api.gets) == 1
    assert output[PLUGIN] == OsvIndex([item]).lookup(PLUGIN)
    assert output[THEME] == output[fixed] == ([], ["osv_server_disagreement"])
    assert output[PRIVATE] == ([], ["osv_unsupported_package"])

    def fetch(url, payload):
        assert url == "https://api.osv.dev/v1/query" and payload == queries.pop(0)
        return {"vulns": [item]}

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    provider = ci_data.Advisories("osv")
    for purl in (PLUGIN, THEME, PLUGIN, PRIVATE, fixed):
        assert provider.lookup(purl) == output[purl]
    assert not queries


def test_cross_kind_server_response_cannot_supply_a_match(monkeypatch):
    item = _advisory(FIX)
    api = API(page(hit("TEST-1"), hit("TEST-1")), details={"TEST-1": item})
    monkeypatch.setattr(ci_data, "_fetch_json", api)
    provider = ci_data.Advisories("osv")
    provider.prefetch([THEME, PLUGIN])
    assert len(api.posts[0]) == 2 and len(api.gets) == 1
    assert provider.lookup(THEME) == ([], ["osv_package_mismatch"])
    assert provider.lookup(PLUGIN) == OsvIndex([item]).lookup(PLUGIN)


@pytest.mark.parametrize("ecosystem", ["WordPress", "WordPress:Plugin", "WordPress:Core"])
def test_reverse_conflict_survives_server_mismatch_in_both_transports(monkeypatch, ecosystem):
    item = _advisory(FIX, ecosystem=ecosystem)
    if ecosystem != "WordPress":
        item["affected"][0]["package"]["purl"] = THEME
    expected = ([], ["osv_package_mismatch", SCOPE])
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    assert osv_batch.batch_lookup([THEME], fetch=api)[THEME] == expected
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *_: {"vulns": [item]})
    assert ci_data.Advisories("osv").lookup(THEME) == expected


def test_vdb_cannot_replace_the_extension_kind_check(monkeypatch):
    from scripts import composition_analysis as analysis, update_db
    monkeypatch.setattr(analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    monkeypatch.setattr(analysis, "search_by_any", lambda *a, **kw: pytest.fail("No WordPress VDB lookup"))
    assert ci_data.Advisories(offline=True).lookup(PLUGIN) == ([], ["vdb_unsupported_package"])
