"""Reconcile public vcpkg installations with an approved, immutable build snapshot."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, vcpkg_build
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_GATEWAY = "pkg:vcpkg/gateway@1.0.0?port_version=0&triplet=x64-linux"
_CODEC = "pkg:vcpkg/codec@1.2.3?port_version=2&triplet=x64-linux"
_OTHER = "pkg:vcpkg/codec@2.0.0?port_version=0&triplet=arm64-linux"
_STATUS = f"""Package: gateway
Version: 1.0.0
Depends: codec, codec:arm64-linux, internal-lib
Architecture: x64-linux
Multi-Arch: same
Status: install ok installed

Package: codec
Version: 1.2.3
Port-Version: 2
Architecture: x64-linux
Multi-Arch: same
Abi: {"b" * 64}
Status: install ok installed

Package: codec
Feature: fast
Depends: codec
Architecture: x64-linux
Multi-Arch: same
Status: install ok installed

Package: codec
Version: 2.0.0
Architecture: arm64-linux
Multi-Arch: same
Status: install ok installed

Package: internal-lib
Version: 6.7.8
Architecture: x64-linux
Multi-Arch: same
Abi: {"c" * 64}
Description: PRIVATE_INFORMATION
Status: install ok installed
"""


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path):
    source = tmp_path / "source"
    manifest = write(source / "vcpkg.json", {"dependencies": [{"name": "gateway", "default-features": False}]})
    status = tmp_path / "status"
    status.write_bytes(_STATUS.encode("ascii"))
    ports = [
        {"name": "gateway", "triplet": "x64-linux", "version": "1.0.0", "port_version": 0,
         "features": [], "abi": None, "direct": True},
        {"name": "codec", "triplet": "x64-linux", "version": "1.2.3", "port_version": 2,
         "features": ["fast"], "abi": "b" * 64, "direct": False},
        {"name": "codec", "triplet": "arm64-linux", "version": "2.0.0", "port_version": 0,
         "features": [], "abi": None, "direct": False},
    ]
    approval = write(tmp_path / "approval.json", {"schema": 1, "manifest_sha256": _sha(manifest),
                                                  "status_sha256": _sha(status), "public_ports": ports})
    snapshot = write(tmp_path / "osv.json", [record("vcpkg", "codec")])
    return [str(source), "--offline", "--advisories", str(snapshot), "--vcpkg-status", str(status),
            "--vcpkg-build", str(approval), "--fail-on", "any", "-o", str(tmp_path / "out")]


def _selection(argv):
    return vcpkg_build.Selection(Path(argv[0]) / "vcpkg.json", Path(argv[5]), Path(argv[7]), Path(argv[-1]))


def _replace_status(argv, old, new):
    status, approval = Path(argv[5]), Path(argv[7])
    text = status.read_text(encoding="ascii")
    assert old in text
    status.write_bytes(text.replace(old, new).encode("ascii"))
    write(approval, dict(read(approval), status_sha256=_sha(status)))


def test_only_public_installations_are_matched_per_triplet(tmp_path, monkeypatch):
    argv = _prepare(tmp_path)
    queries = []
    original = ci.Advisories.lookup

    def lookup(self, purl):
        queries.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", lookup)
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    summary = read(report / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "vcpkg" and project["manifest"] == "vcpkg.json"
    assert project["instances"] == project["versions_checked"] == 3
    assert queries == project["packages"] == sorted([_CODEC, _GATEWAY, _OTHER])
    assert project["completeness"] == summary["coverage"] == "partial"
    assert set(project["inventory_reasons"]) == {"vcpkg_coverage_unverified", "vcpkg_missing_dependencies",
                                                 "vcpkg_unapproved_ports"}
    build = project["vcpkg_build"]
    assert build["manifest_sha256"] == project["input_sha256"] == _sha(Path(argv[0]) / "vcpkg.json")
    assert build["status_sha256"] == _sha(Path(argv[5])) and build["build_sha256"] == _sha(Path(argv[7]))
    assert build["installed"] == 4 and build["selected"] == 3 and build["direct"] == build["missing_edges"] == 1
    bom = read(report / project["artifacts"] / "sbom.json")
    vcpkg_build.validate_saved(project, bom)
    assert [vcpkg_build.package(c).to_string() for c in bom["components"]] == [_OTHER, _CODEC, _GATEWAY]
    row, = read(report / "findings.json")
    assert row["component_refs"] == ["depreach:vcpkg:2"] and row["purl"] == _CODEC
    path, = row["dependency_paths"]
    assert path["vcpkg"] == {"triplet": "x64-linux", "port_version": 2, "features": ["fast"], "abi": "b" * 64}
    assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == [_GATEWAY, _CODEC]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    for file in report.rglob("*"):
        if file.is_file():
            assert not any(token in file.read_bytes() for token in
                           (b"internal-lib", b"6.7.8", b"c" * 64, b"PRIVATE_INFORMATION"))
    assert ci.main([*argv[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3


@pytest.mark.parametrize("reason", ["no_direct", "omitted_parent", "other_triplet", "missing_port"])
def test_an_inventory_hit_does_not_invent_a_path(tmp_path, reason):
    argv = _prepare(tmp_path)
    if reason in ("no_direct", "omitted_parent"):
        path = Path(argv[7])
        doc = read(path)
        if reason == "no_direct":
            doc["public_ports"][0]["direct"] = False
        else:
            doc["public_ports"].pop(0)
        write(path, doc)
    else:
        replacement = "codec:arm64-linux" if reason == "other_triplet" else "codec:x86-linux"
        _replace_status(argv, "codec, codec:arm64-linux, internal-lib", replacement)
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    project, = read(report / "summary.json")["projects"]
    assert "vcpkg_paths_unknown" in project["inventory_reasons"]
    if reason == "missing_port":
        assert project["vcpkg_build"]["missing_edges"] == 1
    row, = read(report / "findings.json")
    route, = row["dependency_paths"]
    assert route["status"] == "unknown" and not route["steps"] and route["vcpkg"]["triplet"] == "x64-linux"
    vcpkg_build.validate_saved(project, read(report / project["artifacts"] / "sbom.json"))


def test_feature_edges_are_bound_to_the_installation_and_not_the_name(tmp_path):
    argv = _prepare(tmp_path)
    _replace_status(argv, "codec, codec:arm64-linux, internal-lib", "codec")
    _replace_status(argv, "Feature: fast\nDepends: codec", "Feature: fast\nDepends: codec, codec:arm64-linux")
    selection = _selection(argv)
    bom, inventory, paths, _ = selection.scan()
    assert inventory["evidence"] == "installed_status" and selection.build["missing_edges"] == 0
    path = paths.path(bom["components"][0]["bom-ref"])
    assert path["vcpkg"] == {"triplet": "arm64-linux", "port_version": 0, "features": [], "abi": None}
    assert [step["purl"] for step in path["steps"]] == [_GATEWAY, _CODEC, _OTHER]


@pytest.mark.parametrize("case", [
    "schema", "receipt", "extra", "manifest_sha256", "status_sha256", "duplicate", "absent", "type",
    "version", "name", "triplet", "port", "bool", "abi", "missing", "feature", "duplicate_feature",
    "unknown_direct", "direct_flag", "registry", "cycle", "orphan_cycle",
])
def test_stale_or_conflicting_evidence_fails_before_lookup(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    path = Path(argv[7])
    doc = read(path)
    ports = doc["public_ports"]
    if case == "schema":
        doc["schema"] = True
    elif case == "receipt":
        doc["public_ports"] = {}
    elif case == "extra":
        doc["registry"] = "private"
    elif case in ("manifest_sha256", "status_sha256"):
        doc[case] = "f" * 64
    elif case == "duplicate":
        ports.append(ports[0])
    elif case == "absent":
        ports.clear()
    elif case == "type":
        ports[0] = None
    elif case == "missing":
        del ports[1]["abi"]
    elif case == "bool":
        ports[0]["port_version"] = False
    elif case in ("cycle", "orphan_cycle"):
        if case == "orphan_cycle":
            ports[0]["direct"] = False
    else:
        ports[1].update({
            "version": {"version": "2.0.0"}, "name": {"name": "other"}, "triplet": {"triplet": "arm64-linux"},
            "port": {"port_version": 1}, "abi": {"abi": None}, "feature": {"features": []},
            "duplicate_feature": {"features": ["fast", "fast"]}, "unknown_direct": {"direct": True},
            "direct_flag": {"direct": 0}, "registry": {"registry": "private"},
        }[case])
    write(path, doc)
    if case in ("cycle", "orphan_cycle"):
        _replace_status(argv, "Feature: fast\nDepends: codec", "Feature: fast\nDepends: gateway")
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("No unapproved match"))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No unapproved batch"))
    assert ci.main(argv) == 4
    assert all(not read(file) for file in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("dependencies", [None, "gateway", {}, [True], [{}], [{"name": 1}], ["other"]])
def test_manifest_requires_declarations_for_direct_ports(tmp_path, dependencies):
    argv = _prepare(tmp_path)
    manifest = write(Path(argv[0]) / "vcpkg.json", {"dependencies": dependencies})
    approval = Path(argv[7])
    write(approval, dict(read(approval), manifest_sha256=_sha(manifest)))
    with pytest.raises(ValueError):
        _selection(argv)


@pytest.mark.parametrize("case", [
    "root", "duplicate", "order", "cycle", "self", "unknown", "flag", "boolean", "missing", "negative",
    "dropped_gap", "private_registry", "port", "triplet", "reserved", "unsorted", "abi", "overflow",
])
def test_saved_installations_are_validated_even_after_rehashing(tmp_path, case):
    selection = _selection(_prepare(tmp_path))
    bom, inventory, _, _ = selection.scan()
    build = selection.build
    project = {"provider": "vcpkg", "manifest": "vcpkg.json", "manifest_sha256": None,
               "input_sha256": inventory["input_sha256"], "update": "not_requested", "instances": 3,
               "completeness": "partial", "inventory_reasons": inventory["reasons"],
               "packages": sorted([_CODEC, _GATEWAY, _OTHER]), "vcpkg_build": build}
    vcpkg_build.validate_saved(project, bom)
    root, gateway = bom["dependencies"]
    first, codec, parent = bom["components"]
    if case == "root":
        root["dependsOn"] = [codec["bom-ref"]]
    elif case == "duplicate":
        gateway["dependsOn"].append(first["bom-ref"])
    elif case == "order":
        gateway["dependsOn"].reverse()
    elif case == "cycle":
        bom["dependencies"].append({"ref": first["bom-ref"], "dependsOn": [parent["bom-ref"]]})
    elif case == "self":
        gateway["dependsOn"] = [parent["bom-ref"]]
    elif case == "unknown":
        gateway["dependsOn"] = ["depreach:vcpkg:4"]
    elif case == "boolean":
        build["direct"] = True
    elif case == "missing":
        build["missing_edges"] += 1
    elif case == "negative":
        build["installed"] = -1
    elif case == "dropped_gap":
        project["inventory_reasons"].remove("vcpkg_missing_dependencies")
    elif case == "private_registry":
        codec["purl"] += "&repository_url=file:private"
    else:
        field, value = {
            "port": ("port_version", "0"), "overflow": ("port_version", "2147483648"),
            "triplet": ("triplet", "arm64-linux"), "flag": ("direct", "true"),
            "reserved": ("features", "core"), "unsorted": ("features", "fast,extra"),
            "abi": ("abi", "g" * 64),
        }[case]
        prop, = [p for p in codec["properties"] if p["name"] == "depreach:" + field]
        prop["value"] = value
    build["selection_sha256"] = vcpkg_build._digest(bom, build)
    with pytest.raises(ValueError):
        vcpkg_build.validate_saved(project, bom)


def test_paths_keep_the_search_limit_separate_from_graph_validity(tmp_path):
    argv = _prepare(tmp_path)
    manifest = write(Path(argv[0]) / "vcpkg.json", {"dependencies": ["lib0"]})
    status, approval = Path(argv[5]), Path(argv[7])
    paragraphs, ports = [], []
    for i in range(65):
        edge = f"Depends: lib{i + 1}\n" if i < 64 else ""
        paragraphs.append(f"Package: lib{i}\nVersion: 1.0\n{edge}Architecture: arm64-linux\n"
                          "Multi-Arch: same\nStatus: install ok installed\n")
        ports.append({"name": f"lib{i}", "triplet": "arm64-linux", "version": "1.0", "port_version": 0,
                      "features": [], "abi": None, "direct": i == 0})
    status.write_bytes("\n".join(paragraphs).encode("ascii"))
    write(approval, dict(read(approval), public_ports=ports,
                         manifest_sha256=_sha(manifest), status_sha256=_sha(status)))
    bom, _, paths, _ = _selection(argv).scan()
    refs = {c["name"]: c["bom-ref"] for c in bom["components"]}
    assert len(paths.path(refs["lib63"])["steps"]) == 64
    route = paths.path(refs["lib64"])
    assert route["status"] == "unknown" and route["reasons"] == ["path_depth_limit"] and not route["steps"]
