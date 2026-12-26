"""One upstream query can cover several installed port revisions or triplets."""
import pytest

from scripts import ci_data, osv_batch, polyglot
from scripts.osv import OsvIndex
from tests.test_osv_batch import API, hit, package, page, record


BASE = "pkg:vcpkg/codec@1.2.3"
X64 = BASE + "?port_version=2&triplet=x64-linux"
ARM = BASE + "?port_version=2&triplet=arm64-linux"
OLD = BASE + "?port_version=0&triplet=x64-linux"


def _affected(scope=None):
    item = package("codec", "vcpkg", "1.2.3")
    if scope is not None:
        item["package"]["purl"] = scope
    return item


@pytest.mark.parametrize("scope,expected", [
    (None, {X64, ARM, OLD}), (BASE, {OLD}), (X64, {X64}), (ARM, {ARM}),
    (BASE + "?port_version=2", {X64, ARM}), (BASE + "?port_version=1", set()),
    (X64.replace("1.2.3", "1.2.4"), set()),
])
def test_one_query_is_rescoped_for_each_installation(scope, expected, monkeypatch):
    item = record(affected=[_affected(scope)])
    index = OsvIndex([item, record("TEST-2", affected=[package("codec", "ConanCenter", "1.2.3")])])
    api = API(page(hit("TEST-1")), details={"TEST-1": item})
    groups = osv_batch.batch_lookup([OLD, X64, ARM], fetch=api)
    assert api.posts == [[{"package": {"ecosystem": "vcpkg", "name": "codec"}, "version": "1.2.3"}]]
    assert len(api.gets) == 1
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *a: {"vulns": [item]})
    for key in (OLD, X64, ARM):
        rows, gaps = groups[key]
        assert groups[key] == index.lookup(key) == ci_data._osv_query(key)
        assert not gaps
        assert [(row["purl"], row["cve"]) for row in rows] == ([(key, "TEST-1")] if key in expected else [])


@pytest.mark.parametrize("raw", [
    BASE, BASE + "?triplet=x64-linux", ARM + "#src", ARM + "&repository_url=private",
    ARM.replace("port_version=2", "port_version=02"), ARM.replace("port_version=2", "port_version=2147483648"),
    ARM.replace("codec", "company/codec"), ARM.replace("arm64", "arm64_"),
    ARM + "&triplet=x64-linux", ARM.replace("1.2.3", ".."), ARM.replace("codec", "Codec"),
])
def test_refuse_collapsed_or_private_queries(raw):
    assert osv_batch.query_key(raw) is None
    assert polyglot._cdx_package({"purl": raw}) is None
    assert OsvIndex([]).lookup(raw) == ([], ["osv_unsupported_package"])


@pytest.mark.parametrize("scope", ["garbage", BASE + "?repository_url=private", "pkg:conan/codec@1.2.3",
                                   BASE + "?features=ssl", ARM.replace("codec", "other"), 42])
def test_unresolved_scope_never_matches_even_on_server_hit(scope):
    item = record(affected=[_affected(scope)])
    assert OsvIndex([item]).lookup(ARM, server_matched=True) == ([], ["osv_vcpkg_scope_unresolved"])


def test_ranges_and_aliases_do_not_move_across_triplets():
    arm = dict(_affected(ARM), versions=[], ranges=[{"type": "SEMVER", "events": [
        {"introduced": "1.0.0"}, {"fixed": "1.2.4"}]}])
    other = dict(_affected(X64), versions=[], ranges=[{"type": "ECOSYSTEM", "events": [
        {"introduced": "0"}, {"fixed": "2.0"}]}])
    items = [record(affected=[arm, other]), record("TEST-2", aliases=["TEST-1"], affected=[_affected(OLD)])]
    index = OsvIndex(items)
    rows, gaps = index.lookup(ARM)
    assert not gaps and len(rows) == 1 and rows[0]["aliases"] == [] and rows[0]["osv_fix_versions"] == ["1.2.4"]
    assert index.lookup(X64, server_matched=True) == ([], ["osv_range_unresolved"])
    assert index.lookup(OLD)[0][0]["osv_fix_versions"] == []


def test_repeated_scope_checks_share_the_expansion_budget(monkeypatch):
    api = API(page(hit("TEST-1")), details={"TEST-1": record(affected=[_affected()])})
    monkeypatch.setattr(osv_batch, "MAX_MATCH_BYTES", 230)
    result = osv_batch.batch_lookup([X64, OLD, ARM], fetch=api)
    assert all(value == ([], ["osv_detail_expansion_limit"]) for value in result.values())
