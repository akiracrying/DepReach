"""Check stable Packagist release ordering and fail closed on uncertain fix evidence."""
from itertools import product
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import composer_resolver, dependency_explain
from scripts.ci_data import Advisories
from scripts.osv import OsvIndex, _composer_version, _range
from tests.test_ci import read
from tests.test_ci_explain import snapshot
from tests.test_composer_paths import _project, _scan
from tests.test_osv import document, interval, no_provider_traffic, record
from tests.test_watch import recheck


_BASE = "pkg:composer/example/codec"
_INSTALLED = _BASE + "@1.2.3"
_PATCH = _BASE + "@1.2.4"
_OTHER = "pkg:composer/other/codec"
_SCOPE = "osv_composer_scope_unresolved"


def _advisory(*ranges, versions=(), name="example/codec", identifier="TEST-1", **fields):
    return record(identifier, ecosystem="Packagist", name=name, ranges=ranges, versions=versions, **fields)


@pytest.mark.parametrize("release", ["1.2.3", "v1.2.3", "1.2.3.0", "v1.2.3.0"])
@pytest.mark.parametrize("scope", [_BASE, _INSTALLED, _BASE + "@v1.2.3.0"])
def test_aliases_keep_queried_version_and_original_evidence(release, scope):
    item = _advisory(versions=[release], name="EXAMPLE/CODEC")
    item["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([item])
    rows, gaps = index.lookup(_INSTALLED)
    row, = rows
    assert not gaps and row["purl"] == _INSTALLED and row["installed_version"] == "1.2.3"
    assert row["source_records"][0]["versions"] == [release]
    assert index.lookup(_OTHER + "@1.2.3") == ([], [])


@pytest.mark.parametrize("version,expected", [
    ("1.2", []), ("1.2.3", ["v1.2.4"]), ("1.2.3.1", ["v1.2.4"]), ("1.2.4.0", []),
    ("1.2.5", []), ("v1.2.8", ["1.2.10"]), ("1.2.9", ["1.2.10"]), ("1.2.10", []),
])
def test_disjoint_intervals_never_supply_another_branch_fix(version, expected):
    bounds = interval(("fixed", "1.2.10"), ("introduced", "1.2.8.0"), ("fixed", "v1.2.4"),
                      ("introduced", "v1.2.3.0"))
    findings, gaps = OsvIndex([_advisory(bounds)]).lookup(_BASE + "@" + version)
    assert not gaps and [row["osv_fix_versions"] for row in findings] == ([expected] if expected else [])


@pytest.mark.parametrize("kind", ["ECOSYSTEM", "SEMVER"])
@pytest.mark.parametrize("op", ["fixed", "limit", "last_affected"])
def test_right_boundaries_and_fix_provenance(kind, op):
    bounds = interval(("introduced", "0"), (op, "1.2.4"), kind=kind)
    index = OsvIndex([_advisory(bounds)])
    rows, gaps = index.lookup(_INSTALLED)
    assert not gaps and rows[0]["osv_fix_versions"] == (["1.2.4"] if op == "fixed" else [])
    rows, gaps = index.lookup(_PATCH)
    assert not gaps and bool(rows) == (op == "last_affected")
    assert index.lookup(_BASE + "@1.2.5") == ([], [])


@pytest.mark.parametrize("invalid", [
    "1.2.4-stable", "1.2.4-p1", "1.2.4+local", "1.2.4 as 1.2.3", "dev-main", "1.2.x-dev",
    "1.2.3.4.5", "1.02.4", "v1.2.04", "V1.2.4", "1.２.4", " 1.2.4", "1.2.4\n", "vv1.2.4",
    "100000.1.1", "1.1000000000.1", "1.2.1000000000", "1.2.4.1000000000", "1." + "1" * 2048,
])
def test_unsupported_version_cannot_clear_a_candidate_or_erase_a_match(tmp_path, invalid):
    bounds = interval(("introduced", "0"), ("fixed", invalid))
    data = [_advisory(bounds, versions=["v1.2.3", invalid])]
    provider = Advisories(snapshot=document(tmp_path, data), offline=True)
    rows, issues = provider.lookup(_INSTALLED)
    assert issues == ["osv_invalid_version", "osv_range_unresolved"]
    assert rows[0]["osv_fix_versions"] == []
    assert provider.lookup(_PATCH) == ([], issues)
    with pytest.raises(ValueError, match="Incomplete candidate search"):
        provider.checked(_PATCH)


@pytest.mark.parametrize("bounds", [
    interval(("fixed", "1.2.4")),
    interval(("introduced", "1.2.4"), ("last_affected", "1.2.3")),
    interval(("introduced", "1.2.2"), ("introduced", "v1.2.2.0"), ("fixed", "1.2.3"), ("limit", "1")),
    interval(("introduced", "0"), ("fixed", "1.2.3"), ("fixed", "v1.2.3.0")),
    interval(("introduced", "0"), ("fixed", "deadbeef"), kind="GIT"),
    interval(("introduced", "0"), ("fixed", "1.2.4.0"), kind="SEMVER"),
    interval(("introduced", "0"), ("fixed", "1.2.4-p1"), kind="SEMVER"),
    interval(("introduced", "0"), ("fixed", "1.2.4+build"), kind="SEMVER"),
    interval(("introduced", "0"), ("fixed", "1.2.4-" + "x" * 256), kind="SEMVER"),
    {"type": "ECOSYSTEM", "events": [{"introduced": "0", "fixed": "1.2.4"}]},
    {"type": "ECOSYSTEM", "events": []},
])
def test_ambiguous_or_unordered_endpoints_cannot_clear_a_candidate(tmp_path, bounds):
    provider = Advisories(snapshot=document(tmp_path, [_advisory(bounds, versions=["1.2.3"])]), offline=True)
    assert provider.lookup(_PATCH) == ([], ["osv_range_unresolved"])
    with pytest.raises(ValueError, match="Incomplete candidate search"):
        provider.checked(_PATCH)


def test_semver_patch_suffix_retains_positive_evidence_without_a_fix():
    bounds = interval(("introduced", "1.2.3-p1"), ("fixed", "1.2.4"), kind="SEMVER")
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(_INSTALLED)
    assert gaps == ["osv_range_unresolved"] and rows[0]["osv_fix_versions"] == []
    assert rows[0]["source_records"][0]["ranges"] == [bounds]


def test_network_hit_does_not_hide_unresolved_ordering():
    bounds = interval(("introduced", "0"), ("fixed", "1.2.4-rc1"))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(_INSTALLED, server_matched=True)
    assert rows[0]["cve"] == "TEST-1" and gaps == ["osv_range_unresolved"]


@pytest.mark.parametrize("scope", [
    _OTHER, _PATCH, _BASE + "@v1.2.3.1", _BASE + "?source=local", _BASE + "#src",
    "pkg:npm/example/codec", "pkg:composer/", "", None, 12, {},
])
def test_contradictory_purl_cannot_supply_a_finding_alias_severity_or_patch(scope):
    other = _advisory(interval(("introduced", "0"), ("fixed", "1.2.4")), identifier="CVE-2099-0001",
                      aliases=["TEST-1"], database_specific={"severity": "CRITICAL"})
    other["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([other, _advisory(versions=["1.2.3"])])
    for server in (False, True):
        rows, gaps = index.lookup(_INSTALLED, server_matched=server)
        row, = rows
        assert gaps == [_SCOPE] and row["cve"] == "TEST-1"
        assert row["aliases"] == row["osv_fix_versions"] == [] and row["severity"] == "UNKNOWN"


@pytest.mark.parametrize("name,ecosystem", [
    ("other/codec", "Packagist"), ("example/codec", "npm"), ("other/codec", "Packagist-private"),
])
@pytest.mark.parametrize("scope", [
    _BASE, _PATCH, _BASE + "@v1.2.4.0", _BASE + "?source=other", _BASE + "?invalid",
    "pkg:/composer/Example/codec", "pkg:composer/example/%63odec",
])
def test_reverse_conflict_also_blocks_the_package_identified_only_by_purl(tmp_path, name, ecosystem, scope):
    inconsistent = record(name=name, ecosystem=ecosystem, versions=["1.2.4"])
    inconsistent["affected"][0]["package"]["purl"] = scope
    provider = Advisories(snapshot=document(tmp_path, [inconsistent]), offline=True)
    assert provider.lookup(_PATCH) == ([], [_SCOPE])
    with pytest.raises(ValueError, match="Incomplete candidate search"):
        provider.checked(_PATCH)
    if ecosystem == "Packagist":
        assert provider.lookup(_OTHER + "@1.2.4") == ([], [_SCOPE])
    assert provider.lookup("pkg:composer/unrelated/lib@1.2.4") == ([], [])


def test_disagreement_between_advisory_aliases_preserves_both_versions(tmp_path):
    records = [_advisory(versions=["v1.2.3.0"], aliases=["TEST-2"]),
               _advisory(versions=["1.2.4.0"], identifier="TEST-2")]
    provider = Advisories(snapshot=document(tmp_path, records), offline=True)
    for target, expected in [(_INSTALLED, [True, False]), (_PATCH, [False, True])]:
        findings, issues = provider.lookup(target)
        assert issues == ["osv_alias_disagreement"]
        assert [row["matched"] for row in findings[0]["source_records"]] == expected
        with pytest.raises(ValueError, match="Incomplete candidate search"):
            provider.checked(target)


@pytest.mark.usefixtures("no_provider_traffic")
def test_severity_and_fix_are_local_to_the_affected_release_across_exports(tmp_path):
    root = tmp_path / "checkout"
    _project(root)
    current = interval(("introduced", "0"), ("fixed", "1.2.4"), kind="SEMVER")
    future = interval(("introduced", "2.0.0"), ("fixed", "2.0.1"))
    item = _advisory(current, name="example/leaf", database_specific={"severity": "LOW"})
    other, = _advisory(future, name="example/leaf")["affected"]
    other["database_specific"] = {"severity": "CRITICAL"}
    other["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    item["affected"].append(other)
    out = _scan(root, [item], "--fail-on", "high")
    before = snapshot(out)
    root.rename(tmp_path / "removed")
    code, packets, omitted = dependency_explain.packets(out, 1)
    assert code == 0 and not omitted and packets[0][2]["evidence"][1]["value"]["fix_hints"] == 1
    replay, state = recheck(out, [item])
    assert not state["events"] and snapshot(out) == before
    for report in (out, replay):
        row, = read(report / "findings.json")
        assert row["severity"] == "LOW" and row["score"] is None
        assert row["osv_fix_versions"] == ["1.2.4"]
        assert row["source_records"][0]["ranges"] == [current, future]
        assert read(report / "project-0001/findings.json") == [row]
    index = OsvIndex([item])
    for server in (False, True):
        rows, gaps = index.lookup("pkg:composer/example/leaf@2.0.0", server_matched=server)
        assert not gaps and rows[0]["severity"] == "CRITICAL" and rows[0]["score"] == 9.8
        assert rows[0]["osv_fix_versions"] == ["2.0.1"]


_PHP = Path(os.environ.get("DEPREACH_PHP_SMOKE_BINARY", ""))
_PHAR = Path(os.environ.get("DEPREACH_COMPOSER_PHAR", ""))
_ORACLE = r"""
use Composer\Semver\Comparator;
use Composer\Semver\VersionParser;
require 'phar://' . $argv[1] . '/vendor/autoload.php';
$versions = json_decode(stream_get_contents(STDIN), true, 4, JSON_THROW_ON_ERROR);
$parser = new VersionParser();
$values = array_map([$parser, 'normalize'], $versions);
$result = [];
foreach ($values as $left) {
    foreach ($values as $right) {
        $result[] = [Comparator::lessThan($left, $right), Comparator::equalTo($left, $right)];
    }
}
echo json_encode($result, JSON_THROW_ON_ERROR);
"""


@pytest.mark.skipif(not (_PHP.is_absolute() and _PHAR.is_absolute()),
                    reason="requires explicitly provisioned PHP and Composer 2.11.4")
def test_native_composer_numeric_ordering(tmp_path):
    versions = [
        "0", "0.0", "0.0.0", "0.0.0.1", "0.1", "0.10.0", "0.11", "1", "v1", "1.0", "1.0.0",
        "v1.0.0.0", "1.0.0.1", "1.0.1", "1.1", "1.2", "1.2.3", "v1.2.3", "1.2.3.0", "v1.2.3.0",
        "1.2.3.1", "1.2.3.10", "v1.2.4", "1.2.9", "1.2.10", "1.10.0", "1.999999999", "2.0.0",
        "10", "100", "v2024.1.2", "2024.10.0", "99999", "99999.0.1", "99999.999999999.999999999",
        "99999.999999999.999999999.999999999",
    ]
    binary, _ = composer_resolver._tools(_PHP, _PHAR)
    flags = composer_resolver._command(binary, _PHAR)
    php = flags[:flags.index(str(_PHAR))]
    result = subprocess.run(
        [*php, "-r", _ORACLE, "--", _PHAR], input=json.dumps(versions).encode("ascii"),
        env=composer_resolver._environment(tmp_path), cwd=tmp_path, check=True, stdout=subprocess.PIPE, timeout=30)
    comparisons = json.loads(result.stdout)
    for (left, right), (less, equal) in zip(product(versions, repeat=2), comparisons, strict=True):
        assert (_composer_version(left) == _composer_version(right)) is equal, (left, right)
        fixed = interval(("introduced", "0"), ("fixed", right))
        assert _range(fixed, "Packagist", left) == (less, [right] if less else []), (left, right)
        last = interval(("introduced", "0"), ("last_affected", right))
        assert _range(last, "Packagist", left) == (less or equal, []), (left, right)
