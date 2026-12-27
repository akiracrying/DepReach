"""Synthetic Alpine records. No host database, package manager or external services."""
import json

import pytest

from scripts import apk_installed, polyglot
from tests.apk_fixtures import PURL, VERSION


_APP = dict(binary="app", architecture="x86_64", origin="viewer", version="1.0-r0", root=True)
_DEP = dict(binary="codec-libs", architecture="x86_64", origin="codec", version=VERSION, root=False)


def _record(package, *extra):
    fields = [f"P:{package['binary']}", f"V:{package['version']}", f"A:{package['architecture']}"]
    if origin := package.get("origin"):
        fields.append(f"o:{origin}")
    return "\n".join([*fields, *extra])


def _scan(*records, packages=None):
    text = "\n\n".join(records)
    inv = polyglot._Inventory("apk", include_dev=True)
    counts = apk_installed.read_apk(inv, text, packages=packages, release="3.24" if packages is not None else None)
    return inv.export(text.encode()), counts


@pytest.mark.parametrize("bound,matched", [
    ("", True), ("=" + VERSION, True), ("=1.2.3_rc01-r02", True), (">=" + VERSION, True),
    ("<=" + VERSION, True), (">" + VERSION, False), ("<" + VERSION, False), ("=1.2.3-r0", False),
    ("<1.2.3-r0", True), (">1.2.3_rc1-r1", True), (">=1.2.3_rc2-r0", False), ("<=1.2.3_beta", False),
])
def test_constraints_compare_the_installed_subpackage_version(bound, matched):
    bom, counts = _scan(_record(_APP, f"D:codec-libs{bound}"), _record(_DEP), packages=[_DEP, _APP])
    assert counts["edges"] == int(matched)
    assert counts["missing"] == counts["unrooted"] == int(not matched)
    assert counts["requirements"] == 1
    assert bom["components"][1]["purl"] == PURL
    assert bom["depreach"]["completeness"] == "partial"


@pytest.mark.parametrize("token", [
    "so:libcodec.so.3", "cmd:codec", "pc:codec", "codec-libs~1.2", "codec-libs>~1.2", "codec-libs=bad",
    "codec-libs:armv7", "codec-libs@testing", "codec-libs|other", "app", "codec-libs><Q1abc", "Virtual",
])
def test_only_concrete_unambiguous_names_create_edges(token):
    _, counts = _scan(_record(_APP, f"D:{token}"), _record(_DEP), packages=[_APP, _DEP])
    assert counts["ambiguous"] == counts["requirements"] == counts["unrooted"] == 1
    assert counts["edges"] == counts["missing"] == 0


@pytest.mark.parametrize("provision", ["codec-libs", "codec-libs=1.2.3", "codec-libs=0"])
def test_a_private_provider_can_shadow_an_approved_name(provision):
    private = dict(_DEP, binary="private-provider", origin=None)
    bom, counts = _scan(_record(_APP, "D:codec-libs alias"), _record(_DEP),
                        _record(private, f"p:so:libcodec.so.1=1 {provision} alias cmd:private-app=3.0", "D:app"),
                        packages=[_APP, _DEP])
    assert counts["ambiguous"] == counts["requirements"] == 2
    assert counts["other"] == counts["unrooted"] == 1 and not counts["edges"]
    assert "private" not in json.dumps(bom)


def test_missing_private_parent_cannot_finish_a_public_path():
    private = dict(_DEP, binary=".private-build", origin=None)
    bom, counts = _scan(_record(_APP, "D:private-parent"),
                        _record(private, "D:codec-libs"), _record(dict(private, binary="private-parent"), "D:codec-libs"),
                        _record(_DEP), packages=[_APP, _DEP])
    assert counts["requirements"] == counts["missing"] == counts["unrooted"] == 1
    assert counts["other"] == 2 and not counts["edges"]
    assert "private" not in json.dumps(bom)


def test_repeated_dependencies_keep_one_edge_and_omit_conflicts_and_file_metadata():
    dep = dict(_DEP, architecture="noarch")
    app = _record(_APP, "C:private", "T:Private café", "D:codec-libs  !private codec-libs>1.0-r0",
                  "i:codec-libs", "r:private", "f:S", "F:usr/lib", "R:private.so", "a:0:0:755",
                  "Z:private", "F:etc", "M:0:0:755", "R:private", "Z:private")
    bom, counts = _scan(app.replace("\n", "\r\n"), _record(dep, "D:app"), packages=[dep, _APP])
    assert counts["requirements"] == 3 and counts["edges"] == 2 and counts["unrooted"] == 0
    assert "private" not in json.dumps(bom).lower()
    assert "apk_resolution_unverified" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("change", [
    {"binary": "Private"}, {"binary": ".private"}, {"origin": "Private"}, {"origin": None},
])
def test_anonymous_local_records_cannot_be_approved(change):
    row = dict(_APP, **change)
    bom, counts = _scan(_record(row))
    assert counts["other"] == counts["records"] == 1 and not bom["components"]
    with pytest.raises(ValueError):
        _scan(_record(row), packages=[row])


@pytest.mark.parametrize("extra", [
    "P:private", "o:private", "A:private", "V:2", "T:private\nT:duplicate", "D:other\nD:private",
    "p:private\np:again", " T:private", "T:private\rD:codec", "T:private\u2028p:other", "T:private\x00",
    "F:usr\nP:private", "R:private\nD:codec", "F:etc\np:other", "unknown:private",
    "D:codec-libs | private", "D:codec-libs >=1", "D:! private", "p:private>1.0",
])
def test_duplicate_ambiguous_or_hidden_fields_fail_without_disclosing_record_data(extra):
    with pytest.raises(ValueError) as error:
        _scan(_record(_APP, extra))
    assert "private" not in str(error.value)


@pytest.mark.parametrize("flags", ["f", "s", "x", "Sfs", "unknown"])
def test_broken_package_flags_block_approval(flags):
    row = _record(_APP, "f:" + flags)
    assert _scan(row)[1]["other"] == 1
    with pytest.raises(ValueError):
        _scan(row, packages=[_APP])


@pytest.mark.parametrize("arch", ["aarch64", "armv7", "source", "all", "any", "x86___64", "amd64\nP:other"])
def test_one_database_may_not_mix_target_architectures(arch):
    with pytest.raises(ValueError):
        _scan(_record(_APP), _record(dict(_DEP, architecture=arch)))


def test_bound_counts_and_reject_duplicate_installed_names():
    with pytest.raises(ValueError):
        _scan(_record(_APP), _record(dict(_APP, architecture="noarch")))
    for field in ("D", "p"):
        with pytest.raises(ValueError):
            _scan(_record(_APP, field + ":" + "alias " * 50_001))
    with pytest.raises(ValueError):
        _scan(*(_record(dict(_APP, binary=f"app-{n}")) for n in range(10_001)))
    with pytest.raises(ValueError):
        _scan(" " * (16 * 1024 * 1024 + 1))
