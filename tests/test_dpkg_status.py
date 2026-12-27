"""Synthetic status records only. Never inspect a host dpkg database."""
import json

import pytest

from scripts import dpkg_status, polyglot


_APP = {"binary": "app", "architecture": "amd64", "version": "1", "source": "app",
        "source_version": "1", "root": True}
_DEP = dict(_APP, binary="libdep", source="dep", version="1:2.0~rc1-1+b1", source_version="1:2.0~rc1-1", root=False)


def _record(row, *fields, status="install ok installed"):
    lines = [f"Package: {row['binary']}", f"Status: {status}", f"Architecture: {row['architecture']}",
             f"Version: {row['version']}"]
    if row["source_version"] != row["version"]:
        lines.append(f"Source: {row['source']} ({row['source_version']})")
    elif row["source"] != row["binary"]:
        lines.append(f"Source: {row['source']}")
    return "\n".join([*lines, *fields])


def _scan(*records, packages=None):
    inv = polyglot._Inventory("dpkg", include_dev=True)
    text = "\n\n".join(records)
    counts = dpkg_status.read_dpkg(inv, text, packages=packages, release="13" if packages is not None else None)
    return inv.export(text.encode()), counts


def test_counts_keep_excluded_records_without_exporting_private_names():
    excluded = ["deinstall ok config-files", "install ok unpacked", "purge ok not-installed",
                "install ok half-configured", "install ok half-installed", "install ok triggers-awaited",
                "install ok triggers-pending", "install reinstreq installed"]
    bom, counts = _scan(_record(_APP, "Depends: libdep", status="hold ok installed"),
                        *(_record(dict(_DEP, binary=f"private-{i}"), status=value) for i, value in enumerate(excluded)))
    assert counts == dict(records=9, installed=1, approved=0, other=1, roots=0, requirements=0,
                          missing=0, ambiguous=0, edges=0, unrooted=0)
    assert bom["components"] == bom["dependencies"] == []
    assert not any(value in json.dumps(bom) for value in ("private-", "libdep", "amd64", "1:2.0"))
    assert "dpkg_registry_unapproved" in bom["depreach"]["reasons"]
    assert bom["depreach"]["completeness"] == "unknown"


@pytest.mark.parametrize("bound,matched", [
    ("<< 1:2.0", True), ("<= 1:2.0~rc1-1", False), ("= 1:2.0~rc1-1+b01", True),
    (">= 1:2.0~rc1-1+b1", True), (">> 1:2.0~rc1-1+b1", False), ("<< 999", False),
])
def test_constraint_compares_binary_version_only(bound, matched):
    bom, counts = _scan(_record(_APP, f"Depends: libdep ({bound})"), _record(_DEP), packages=[_DEP, _APP])
    assert counts["edges"] == int(matched)
    assert counts["unrooted"] == counts["missing"] == int(not matched)
    assert counts["requirements"] == 1
    assert bom["components"][1]["purl"] == "pkg:deb/debian/dep@1:2.0~rc1-1?arch=source&distro=13"


@pytest.mark.parametrize("requirement,arch,kind", [
    ("libdep:i386", "i386", "edges"), ("libdep", "i386", "missing"), ("libdep", "all", "edges"),
    ("libdep:i386", "all", "missing"), ("libdep:all", "all", "ambiguous"),
    ("libdep:arm64", "amd64", "missing"), ("libdep:any", "amd64", "ambiguous"),
    ("libdep:native", "amd64", "ambiguous"), ("app", "amd64", "ambiguous"),
    ("libdep | private", "amd64", "ambiguous"), ("libdep (> 1)", "amd64", "ambiguous"),
    ("libdep (= invalid)", "amd64", "ambiguous"), ("libdep [amd64]", "amd64", "ambiguous"),
])
def test_only_concrete_compatible_links_resolve(requirement, arch, kind):
    child = dict(_DEP, architecture=arch)
    _, counts = _scan(_record(_APP, f"Depends: {requirement}"), _record(child), packages=[_APP, child])
    assert counts[kind] == counts["requirements"] == 1
    assert counts["unrooted"] == int(kind != "edges")


def test_unsupported_virtual_providers_shadow_concrete_name_even_when_unapproved():
    private = dict(_DEP, binary="private-provider")
    bom, counts = _scan(_record(_APP, "Pre-Depends: virtual, libdep"),
                        _record(private, "Provides: virtual,", " libdep (= 1.0)", "Depends: libdep"),
                        _record(_DEP), packages=[_APP, _DEP])
    assert counts["requirements"] == counts["ambiguous"] == 2
    assert counts["edges"] == 0 and counts["other"] == counts["unrooted"] == 1
    assert "private-provider" not in json.dumps(bom)


def test_unapproved_or_ambiguous_architecture_cannot_bridge_two_approved_nodes():
    other = dict(_DEP, architecture="all")
    _, counts = _scan(_record(_APP, "Depends: libdep"), _record(_DEP), _record(other), packages=[_APP, _DEP])
    assert counts["ambiguous"] == counts["unrooted"] == 1
    foreign = dict(_DEP, architecture="i386")
    _, counts = _scan(_record(_APP, "Depends: libdep"), _record(foreign, "Multi-Arch: foreign"),
                      packages=[_APP, foreign])
    assert counts["ambiguous"] == counts["unrooted"] == 1
    _, counts = _scan(_record(_APP, "Depends: libdep"), _record(_DEP), _record(foreign), packages=[_APP, foreign])
    assert counts["missing"] == counts["unrooted"] == 1


def test_folded_fields_distinct_groups_repeated_edges_and_source_inheritance():
    child = dict(_DEP, version="1", source_version="1")
    app = _record(_APP, "Pre-Depends: libdep", "Depends: libdep,",
                  "\tlibdep (>= 1)", "Recommends: private", "Description: Synthetic", " Unicode café.")
    bom, counts = _scan(app.replace("\n", "\r\n"), _record(child, "dEpEnDs: app"), packages=[child, _APP])
    assert counts["requirements"] == 4 and counts["edges"] == 2
    assert counts["unrooted"] == 0
    assert [row["name"] for row in bom["components"]] == ["app", "dep"]
    assert bom["depreach"]["completeness"] == "partial"


@pytest.mark.parametrize("extra", [
    "pACKAGE: private", "Description: private\nDescription: private", "Description: private\n Depends: libdep",
    "Description: private\u2028Depends: libdep", "Description: bad\x00", "Description: bad\rSource: private",
    "Source: private (1) junk", "Source: private\n (1)", "Source: private (bad)", " broken",
    "Provides: private | libdep", "Depends: libdep,,private", "Depends: libdep\n Status: hold ok installed",
])
def test_invalid_or_shadowed_fields_do_not_disclose_identifiers(extra):
    with pytest.raises(ValueError) as error:
        _scan(_record(_APP, extra))
    assert "private" not in str(error.value)


@pytest.mark.parametrize("status", ["install ok unpacked", "install reinstreq installed", "purge ok config-files"])
def test_excluded_state_cannot_be_approved(status):
    with pytest.raises(ValueError):
        _scan(_record(_APP, status=status), packages=[_APP])


def test_bound_counts_and_reject_duplicate_instances():
    with pytest.raises(ValueError):
        _scan(_record(_APP), _record(_APP))
    with pytest.raises(ValueError):
        _scan(_record(_APP, "Depends: " + ",".join(["libdep"] * 50_001)))
    with pytest.raises(ValueError):
        _scan(*(_record(dict(_APP, binary=f"app-{n}")) for n in range(10_001)))
    with pytest.raises(ValueError):
        _scan(" " * (16 * 1024 * 1024 + 1))


def test_encoded_source_must_fit_the_same_bound_at_approval_and_replay():
    oversized = dict(_DEP, source="a" + "+" * 127, source_version="1" + "+" * 255)
    inv = polyglot._Inventory("dpkg", include_dev=True)
    status = _record(_APP) + "\n\n" + _record(oversized)
    with pytest.raises(ValueError):
        dpkg_status.read_dpkg(inv, status, packages=[_APP, oversized], release="13")
    assert not inv.components and not inv.edges
