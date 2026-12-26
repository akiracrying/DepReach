"""Rebar approvals identify applications independently of package names and parent guesses."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, rebar_build
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_GATEWAY = ("private_alias", "gateway", "1.0.0", "a" * 64, 0)
_CODEC = ("local_codec", "public_codec", "1.2.3", "b" * 64, 1)
_OTHER = ("hidden_app", "secret_package", "4.5.6", "c" * 64, 0)
_PUBLIC = "pkg:hex/public_codec@1.2.3"
_PARENT = "pkg:hex/gateway@1.0.0"


def _fixture(tmp_path, pins, edges, *, excluded=()):
    source = tmp_path / "source"
    source.mkdir(parents=True)
    lock = source / "rebar.lock"
    rows, hashes, approved = [], [], []
    for app, name, version, outer, level in pins:
        rows.append(f'{{<<"{app}">>,{{pkg,<<"{name}">>,<<"{version}">>}}, {level}}}')
        if outer:
            hashes.append(f'{{<<"{app}">>,<<"{outer.upper()}">>}}')
        if app not in excluded:
            approved.append({"app": app, "name": name, "version": version, "outer_sha256": outer})
    lock.write_text('{"1.2.0", [' + ",\n".join(rows) + ']}.\n[{pkg_hash,[]},{pkg_hash_ext,['
                    + ",".join(reversed(hashes)) + ']}].\n', encoding="utf-8")
    receipt = {"schema": 1, "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
               "public_packages": approved[::-1]}
    if edges is not None:
        receipt["edges"] = [{"from": parent, "to": child} for parent, child in edges]
    approval = write(tmp_path / "build.json", receipt)
    snapshot = write(tmp_path / "osv.json", [
        record("Hex", "public_codec"), dict(record("Hex", "secret_package", "4.5.6"), id="TEST-private"),
    ])
    return [str(source), "--offline", "--advisories", str(snapshot), "--rebar-build", str(approval),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


def _prepare(tmp_path, *, graph=True):
    return _fixture(tmp_path, [_GATEWAY, _OTHER, _CODEC],
                    [("private_alias", "local_codec")] if graph else None, excluded={"hidden_app"})


def _reject(argv):
    assert ci.main(argv) == 4
    directory = Path(argv[-1])
    assert read(directory / "summary.json")["errors"]
    assert all(not read(path) for path in directory.rglob("findings.json"))


@pytest.mark.parametrize("graph", [True, False])
def test_approved_instances_do_not_infer_parentage_from_levels(tmp_path, graph):
    argv = _prepare(tmp_path, graph=graph)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "rebar" and project["manifest"] == "rebar.lock"
    assert project["packages"] == [_PARENT, _PUBLIC] and summary["versions_checked"] == 2
    assert project["completeness"] == summary["coverage"] == "partial"
    build = project["rebar_build"]
    assert build["counts"] == project["rebar_counts"] == {"pins": 3, "packages": 3, "other": 0, "direct": 2}
    assert build["selected"] == 2 and build["graph"] is graph
    assert build["lock_sha256"] == project["input_sha256"] == read(Path(argv[5]))["lock_sha256"]
    assert build["build_sha256"] == hashlib.sha256(Path(argv[5]).read_bytes()).hexdigest()
    assert {"rebar_coverage_unverified", "rebar_unapproved_pins"} <= set(project["inventory_reasons"])
    assert ("rebar_parents_unknown" in project["inventory_reasons"]) is (not graph)
    bom = read(out / project["artifacts"] / "sbom.json")
    rebar_build.validate_saved(project, bom)
    assert [(item["bom-ref"], item["purl"]) for item in bom["components"]] == [
        ("depreach:rebar:1", _PARENT), ("depreach:rebar:2", _PUBLIC)]
    row, = read(out / "findings.json")
    assert row["component_refs"] == ["depreach:rebar:2"] and row["purl"] == _PUBLIC
    evidence, = row["dependency_paths"]
    assert evidence["rebar_level"] == 1 and evidence["outer_sha256"] == _CODEC[3]
    assert evidence["status"] == ("resolved" if graph else "unknown")
    assert [s["purl"] for s in evidence["steps"]] == ([_PARENT, _PUBLIC] if graph else [])
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(out / "results.sarif")["runs"][0]["results"]
    assert item["properties"]["dependency_paths"] == [evidence] and "codeFlows" not in item
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (
                b"private_alias", b"local_codec", b"secret_package", b"hidden_app", b"4.5.6", b"c" * 64))
    assert ci.main([*argv[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3


def test_aliases_are_distinct_instances_and_versions_are_not_pooled(tmp_path):
    duplicate = ("second_copy", *_CODEC[1:])
    newer = ("newer_copy", "public_codec", "2.0.0", "e" * 64, 0)
    argv = _fixture(tmp_path, [_GATEWAY, _CODEC, duplicate, newer], [
        ("private_alias", "local_codec"), ("newer_copy", "second_copy")])
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    project, = read(out / "summary.json")["projects"]
    assert project["instances"] == 4 and project["versions_checked"] == 3
    row, = read(out / "findings.json")
    assert row["component_refs"] == ["depreach:rebar:2", "depreach:rebar:3"]
    assert [path["steps"][0]["purl"] for path in row["dependency_paths"]] == [
        _PARENT, "pkg:hex/public_codec@2.0.0"]
    assert all(path["steps"][-1]["to"] == path["component_ref"] for path in row["dependency_paths"])


def test_public_transitive_without_public_parent_has_no_application_path(tmp_path):
    argv = _fixture(tmp_path, [_OTHER, _CODEC], None, excluded={"hidden_app"})
    assert ci.main(argv) == 1
    row, = read(Path(argv[-1]) / "findings.json")
    route, = row["dependency_paths"]
    assert route["rebar_level"] == 1 and route["status"] == "unknown" and not route["steps"]


def test_shortest_path_survives_a_longer_route_to_the_same_alias(tmp_path):
    intermediate = ("bridge", "bridge", "1.0.0", "d" * 64, 1)
    argv = _fixture(tmp_path, [_GATEWAY, intermediate, _CODEC], [
        ("private_alias", "local_codec"), ("private_alias", "bridge"), ("bridge", "local_codec")])
    assert ci.main(argv) == 1
    row, = read(Path(argv[-1]) / "findings.json")
    route, = row["dependency_paths"]
    assert route["rebar_level"] == 1
    assert [s["purl"] for s in route["steps"]] == [_PARENT, _PUBLIC]
    assert route["steps"][-1]["alternate_parents"] == ["depreach:rebar:2"]


@pytest.mark.parametrize("damage", [
    "schema", "lock_sha256", "extra", "empty", "wrong_type", "null_edges", "missing", "unknown",
    "null", "wrong_app", "wrong_name", "wrong_version", "wrong_digest", "uppercase", "duplicate",
    "private", "orphan", "cycle", "self", "repeat", "depth", "edge_field", "bad_alias", "edge_limit",
])
def test_approval_is_reconciled_before_matching_any_advisories(tmp_path, damage):
    argv = _prepare(tmp_path)
    approval = Path(argv[5])
    doc = read(approval)
    entries, edges = doc["public_packages"], doc["edges"]
    leaf = entries[0]
    if damage == "schema":
        doc["schema"] = True
    elif damage == "lock_sha256":
        doc["lock_sha256"] = "0" * 64
    elif damage == "extra":
        doc["extra"] = "unsupported"
    elif damage == "empty":
        entries.clear()
    elif damage == "wrong_type":
        doc["public_packages"] = "text"
    elif damage == "null_edges":
        doc["edges"] = None
    elif damage == "missing":
        del leaf["outer_sha256"]
    elif damage == "unknown":
        leaf["repository"] = "https://private.invalid"
    elif damage == "null":
        entries[0] = None
    elif damage == "wrong_app":
        leaf["app"] = "public_codec"
    elif damage == "wrong_name":
        leaf["name"] = "local_codec"
    elif damage == "wrong_version":
        leaf["version"] = "1.2.4"
    elif damage == "wrong_digest":
        leaf["outer_sha256"] = "a" * 64
    elif damage == "uppercase":
        leaf["outer_sha256"] = leaf["outer_sha256"].upper()
    elif damage == "duplicate":
        entries.append(leaf)
    elif damage == "private":
        edges[0]["from"] = "hidden_app"
    elif damage == "orphan":
        edges.clear()
    elif damage == "cycle":
        edges.append({"from": "local_codec", "to": "private_alias"})
    elif damage == "self":
        edges.append({"from": "local_codec", "to": "local_codec"})
    elif damage == "repeat":
        edges.append(edges[0])
    elif damage == "depth":
        argv = _fixture(tmp_path / "depth", [_GATEWAY, (*_CODEC[:4], 2)], [("private_alias", "local_codec")])
        approval = Path(argv[5])
        doc = read(approval)
    elif damage == "edge_field":
        edges[0]["source"] = "extra"
    elif damage == "bad_alias":
        edges[0]["to"] = {"name": "local_codec"}
    else:
        doc["edges"] = edges * 50_001
    write(approval, doc)
    write(Path(argv[3]), [])
    _reject(argv)


@pytest.mark.parametrize("name,version,outer", [
    ("Corp", "1.0.0", "a" * 64), ("org.pkg", "1.0.0", "a" * 64), ("codec", "2.3", "a" * 64),
    ("codec", "01.2.3", "a" * 64), ("codec", "1.2.3", None),
])
def test_approval_cannot_turn_unverified_names_or_versions_into_public_hex(tmp_path, name, version, outer):
    argv = _fixture(tmp_path, [("local", name, version, outer, 0)], None)
    _reject(argv)


@pytest.mark.parametrize("kind", ["inner", "outer"])
def test_two_aliases_cannot_approve_conflicting_digests_for_one_public_release(tmp_path, kind):
    other = ("other", *_CODEC[1:3], _CODEC[3] if kind == "inner" else "0" * 64, 1)
    argv = _fixture(tmp_path, [_GATEWAY, _CODEC, other], None)
    if kind == "inner":
        lock = Path(argv[0]) / "rebar.lock"
        hashes = ','.join(f'{{<<"{app}">>,<<"{letter * 64}">>}}' for app, letter in
                          [("local_codec", "e"), ("other", "f")])
        lock.write_bytes(lock.read_bytes().replace(b"pkg_hash,[]", f"pkg_hash,[{hashes}]".encode()))
        path = Path(argv[5])
        write(path, dict(read(path), lock_sha256=hashlib.sha256(lock.read_bytes()).hexdigest()))
    _reject(argv)


@pytest.mark.parametrize("damage", ["metadata", "alias", "scope", "ref", "edge", "level", "graph",
                                    "direct", "packages", "boolean", "omitted", "reasons", "receipt"])
def test_recomputed_digest_does_not_authorize_an_impossible_projection(tmp_path, damage):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    project, = read(out / "summary.json")["projects"]
    bom = read(out / project["artifacts"] / "sbom.json")
    build = project["rebar_build"]
    parent, leaf = bom["components"]
    if damage == "metadata":
        bom["metadata"]["component"]["name"] = "private_alias"
    elif damage == "alias":
        parent["properties"].append({"name": "alias", "value": "private_alias"})
    elif damage == "scope":
        leaf["purl"] = "pkg:hex/example/public_codec@1.2.3"
    elif damage == "ref":
        leaf["bom-ref"] += "0"
    elif damage == "edge":
        bom["dependencies"].append({"ref": leaf["bom-ref"], "dependsOn": [parent["bom-ref"]]})
    elif damage == "level":
        leaf["properties"][0]["value"] = "2"
    elif damage == "graph":
        build["graph"] = False
    elif damage == "direct":
        build["counts"]["direct"] = project["rebar_counts"]["direct"] = 0
    elif damage == "packages":
        build["counts"]["packages"] = project["rebar_counts"]["packages"] = 1
        build["counts"]["other"] = project["rebar_counts"]["other"] = 2
    elif damage == "boolean":
        build["counts"]["other"] = False
    elif damage == "omitted":
        project["packages"].pop()
    elif damage == "reasons":
        project["inventory_reasons"].remove("rebar_unapproved_pins")
    else:
        build["schema"] = True
    build["selection_sha256"] = rebar_build._digest(bom, build)
    with pytest.raises(ValueError):
        rebar_build.validate_saved(project, bom)
