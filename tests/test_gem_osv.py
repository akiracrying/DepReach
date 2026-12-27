"""RubyGems version, identity and advisory checks over offline snapshots."""
from itertools import product
import os
from pathlib import Path
import subprocess

import pytest

from scripts.ci_data import Advisories
from scripts.osv import OsvIndex, _gem_version, _range
from tests.test_osv import document, interval, no_provider_traffic, record


pytestmark = pytest.mark.usefixtures("no_provider_traffic")
_BASE = "pkg:gem/Test_Codec"
_INSTALLED = _BASE + "@1.2.3"
_PATCH = _BASE + "@1.2.4"
_BOUNDS = interval(("introduced", "0"), ("fixed", "1.2.4"))
_RUBY = Path(os.environ.get("DEPREACH_RUBY_SMOKE_BINARY", ""))


def _advisory(*ranges, versions=(), name="Test_Codec", identifier="TEST-1", **fields):
    return record(identifier, ecosystem="RubyGems", name=name, ranges=ranges, versions=versions, **fields)


@pytest.mark.parametrize("release", ["1.2.3", "1.2.3.0", "1.02.003.0", "1.2.3.0.0.0.0.0"])
@pytest.mark.parametrize("scope", [_BASE, _INSTALLED, _INSTALLED + ".0"])
def test_explicit_equivalent_numeric_release_keeps_original_name_and_version(release, scope):
    item = _advisory(versions=[release])
    item["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([item])
    rows, gaps = index.lookup(_INSTALLED)
    row, = rows
    assert not gaps and row["purl"] == _INSTALLED and row["installed_version"] == "1.2.3"
    assert row["source_records"][0]["versions"] == [release] and not row["osv_fix_versions"]
    assert row["package"] == "Test_Codec"
    for other in ("test_codec", "Test-Codec", "Test.Codec"):
        assert index.lookup(f"pkg:gem/{other}@1.2.3") == ([], [])


@pytest.mark.parametrize("version,fixes", [
    ("1.2", []), ("1.2.3", ["1.2.4"]), ("1.2.3.1", ["1.2.4"]), ("1.2.4.0", []),
    ("1.2.5", []), ("1.2.8", ["1.2.10"]), ("1.2.09", ["1.2.10"]), ("1.2.10", []),
])
def test_disjoint_intervals_never_supply_another_branch_fix(version, fixes):
    bounds = interval(("fixed", "1.2.10"), ("introduced", "1.2.8.0"), ("fixed", "1.2.4"),
                      ("introduced", "1.2.3.0"))
    findings, gaps = OsvIndex([_advisory(bounds)]).lookup(_BASE + "@" + version)
    assert not gaps and [row["osv_fix_versions"] for row in findings] == ([fixes] if fixes else [])


@pytest.mark.parametrize("kind", ["ECOSYSTEM", "SEMVER"])
@pytest.mark.parametrize("op", ["fixed", "limit", "last_affected"])
def test_only_exclusive_fixed_boundaries_are_patch_hints(kind, op):
    bounds = interval(("introduced", "0"), (op, "1.2.4"), kind=kind)
    index = OsvIndex([_advisory(bounds)])
    rows, gaps = index.lookup(_INSTALLED)
    assert not gaps and rows[0]["osv_fix_versions"] == (["1.2.4"] if op == "fixed" else [])
    rows, gaps = index.lookup(_PATCH)
    assert not gaps and bool(rows) == (op == "last_affected")
    assert index.lookup(_BASE + "@1.2.5") == ([], [])


@pytest.mark.parametrize("invalid", [
    "1.2.4.pre", "1.2.4-x64-mingw", "1.2.4+local", "v1.2.4", "1.2.", "1.2.3.4.5.6.7.8.9",
    "1.２.4", " 1.2.4", "1.2.4\n", "1000000000.1.1", "1.1000000000.1", "1." + "1" * 2048,
])
def test_unsupported_version_cannot_clear_a_candidate_or_erase_a_match(tmp_path, invalid):
    with pytest.raises(ValueError):
        _gem_version(invalid)
    bounds = interval(("introduced", "0"), ("fixed", invalid))
    data = [_advisory(bounds, versions=["1.2.3", invalid])]
    provider = Advisories(snapshot=document(tmp_path, data), offline=True)
    rows, issues = provider.lookup(_INSTALLED)
    assert issues == ["osv_invalid_version", "osv_range_unresolved"]
    assert rows[0]["osv_fix_versions"] == []
    assert provider.lookup(_PATCH) == ([], issues)
    with pytest.raises(ValueError, match="Incomplete candidate search"):
        provider.checked(_PATCH)


def test_prerelease_exact_match_stays_visible_but_ordering_is_unknown():
    release = "1.2.4.rc1"
    rows, gaps = OsvIndex([_advisory(versions=[release])]).lookup(_BASE + "@" + release)
    assert gaps == ["osv_invalid_version"]
    assert rows[0]["installed_version"] == release and not rows[0]["osv_fix_versions"]


@pytest.mark.parametrize("bounds", [
    interval(("fixed", "1.2.4")),
    interval(("introduced", "1.2.4"), ("last_affected", "1.2.3")),
    interval(("introduced", "1.2.2"), ("introduced", "1.2.2.0"), ("fixed", "1.2.3"), ("limit", "1")),
    interval(("introduced", "0"), ("fixed", "1.2.4"), ("fixed", "1.2.4.0")),
    interval(("introduced", "0"), ("fixed", "deadbeef"), kind="GIT"),
    interval(("introduced", "0"), ("fixed", "1.2.4.0"), kind="SEMVER"),
    interval(("introduced", "0"), ("fixed", "1.2.4-rc1"), kind="SEMVER"),
    interval(("introduced", "0"), ("fixed", "1.2.4+build"), kind="SEMVER"),
    {"type": "ECOSYSTEM", "events": [{"introduced": "0", "fixed": "1.2.4"}]},
    {"type": "ECOSYSTEM", "events": []},
])
def test_unresolved_endpoints_cannot_clear_a_candidate(tmp_path, bounds):
    provider = Advisories(snapshot=document(tmp_path, [_advisory(bounds, versions=["1.2.3"])]), offline=True)
    assert provider.lookup(_PATCH) == ([], ["osv_range_unresolved"])
    with pytest.raises(ValueError, match="Incomplete candidate search"):
        provider.checked(_PATCH)


def test_unverified_semver_suffix_keeps_hit_but_withholds_patch():
    bounds = interval(("introduced", "1.2.3-rc1"), ("fixed", "1.2.4"), kind="SEMVER")
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(_INSTALLED)
    assert gaps == ["osv_range_unresolved"] and rows[0]["osv_fix_versions"] == []


def test_server_hit_does_not_hide_unresolved_ordering():
    bounds = interval(("introduced", "0"), ("fixed", "1.2.4.rc1"))
    rows, gaps = OsvIndex([_advisory(bounds)]).lookup(_INSTALLED, server_matched=True)
    assert rows[0]["cve"] == "TEST-1" and gaps == ["osv_range_unresolved"]


@pytest.mark.parametrize("scope", [
    "pkg:gem/test_codec", _PATCH, _BASE + "?platform=ruby", _BASE + "#src",
    "pkg:npm/Test_Codec", "pkg:gem/", "", None, 12, {},
])
def test_conflicting_package_url_cannot_supply_a_finding_or_severity(scope):
    other = _advisory(_BOUNDS, identifier="CVE-2099-0001", aliases=["TEST-1"],
                      database_specific={"severity": "CRITICAL"})
    other["affected"][0]["package"]["purl"] = scope
    index = OsvIndex([_advisory(versions=["1.2.3"]), other])
    rows, gaps = index.lookup(_INSTALLED)
    row, = rows
    assert gaps == ["osv_gem_scope_unresolved"]
    assert row["cve"] == "TEST-1" and row["severity"] == "UNKNOWN"
    assert not row["aliases"] and not row["osv_fix_versions"]


def test_reverse_conflict_warns_both_identities_and_protects_the_candidate(tmp_path):
    item = _advisory(_BOUNDS, name="other")
    item["affected"][0]["package"]["purl"] = _BASE
    provider = Advisories(snapshot=document(tmp_path, [item]), offline=True)
    for purl in (_INSTALLED, _PATCH, "pkg:gem/other@1.2.3"):
        assert provider.lookup(purl) == ([], ["osv_gem_scope_unresolved"])
        with pytest.raises(ValueError, match="Incomplete candidate search"):
            provider.checked(purl)


@pytest.mark.parametrize("purl", [
    _INSTALLED + "?source=local", _INSTALLED + "#lib", "pkg:gem/owner/Test_Codec@1.2.3",
    "pkg:gem/T%65st_Codec@1.2.3", _BASE,
])
def test_unsupported_coordinate_never_reuses_an_unqualified_match(purl):
    assert OsvIndex([_advisory(_BOUNDS)]).lookup(purl) == ([], ["osv_unsupported_package"])


@pytest.mark.skipif(not _RUBY.is_absolute(), reason="requires explicitly provisioned Ruby with RubyGems")
def test_native_rubygems_numeric_ordering(tmp_path):
    versions = (
        "0", "00", "0.0", "0.0.0", "0.0.0.0.0.0.0.1", "0.0.0.1", "0.1", "0.1.0", "0.10", "0.11",
        "1", "01", "1.0", "1.0.0", "1.0.0.0", "1.0.0.1", "1.0.1", "1.1", "1.2", "1.2.3",
        "1.2.3.0", "1.02.003.0", "1.2.3.1", "1.2.3.10", "1.2.4", "1.2.9", "1.2.10", "1.10.0",
        "1.999999999", "2.0.0", "10", "100", "2024.1.2", "2024.10.0", "99999", "99999.0.1",
        "99999.999999999.999999999", "99999.999999999.999999999.999999999", "999999999", "999999999.1",
    )
    env = {
        "PATH": str(_RUBY.parent), "LANG": "C",
        **{key: str(tmp_path) for key in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR", "GEM_HOME", "GEM_PATH")},
        **{key: os.environ[key] for key in ("SystemRoot", "SystemDrive") if key in os.environ},
    }
    # Only the numeric literals above are sent to the trusted version parser.
    code = "v = STDIN.each_line.map { |s| Gem::Version.new(s.chomp) }; v.product(v).each { |x, y| puts(x <=> y) }"
    result = subprocess.run([_RUBY, "--disable-gems", "--disable=rubyopt", "-rrubygems/version", "-e", code],
                            cwd=tmp_path, env=env, input="\n".join(versions), text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    for (left, right), value in zip(product(versions, repeat=2), result.stdout.splitlines(), strict=True):
        order = int(value)
        a, b = _gem_version(left), _gem_version(right)
        assert (a > b) - (a < b) == order, (left, right)
        for op, expected in (("fixed", order < 0), ("last_affected", order <= 0), ("limit", order < 0)):
            bounds = interval(("introduced", "0"), (op, right))
            assert _range(bounds, "RubyGems", left) == (expected, [right] if expected and op == "fixed" else [])
