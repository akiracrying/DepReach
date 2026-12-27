"""Exercise approved Zig content identities, alias edges and saved graph consistency."""
from hashlib import sha256
import json
import os

import pytest

from scripts import polyglot, snapshot_graph, zig_build
from tests.zig_fixtures import PURL, REGISTRY, add_package, build, declaration, read, write, zon


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _archive(case, label="demo"):
    return case.archives / (case.rows[label]["archive_sha256"] + ".tar.gz")


def _selection(case):
    return zig_build.Selection(case.manifest, case.approval, case.root / "out", case.archives)


def _saved(case, *, raw=False, include_dev=True):
    if raw:
        bom = polyglot.read_lock(case.manifest, include_dev=include_dev)
        meta, receipt = bom.pop("depreach"), None
    else:
        selection = _selection(case)
        bom, meta, _, _ = selection.scan()
        receipt = selection.build
        assert receipt == dict(schema=1, manifest_sha256=_digest(case.manifest), registry=REGISTRY,
                               build_sha256=_digest(case.approval), zig_version="0.15.2",
                               selection_sha256=receipt["selection_sha256"])
    assert meta["input_sha256"] == _digest(case.manifest) and meta["evidence"] == "declaration"
    assert meta["installed_tree_verified"] is meta["source_artifacts_verified"] is False
    saved = {k: meta[k] for k in ("input_sha256", "zig_counts", "zig_graph_sha256", "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="src/build.zig.zon" if raw else "build.zig.zon",
                 manifest_sha256=None, update="not_requested", inventory_reasons=meta["reasons"])
    if receipt:
        saved["zig_build"] = receipt
    zig_build.validate_saved(saved, bom, include_dev)
    return saved, bom


def _replace_manifest(case, raw):
    case.manifest.write_bytes(raw)
    write(case.approval, dict(read(case.approval), manifest_sha256=_digest(case.manifest)))


@pytest.mark.parametrize("include_dev", [True, False])
@pytest.mark.parametrize("mode,count,lazy,local", [("diamond", 2, 0, 0), ("lazy", 2, 2, 0), ("missing", 3, 0, 1)])
def test_raw_manifest_never_exposes_unreviewed_sources(tmp_path, include_dev, mode, count, lazy, local):
    case = build(tmp_path, mode=mode)
    saved, bom = _saved(case, raw=True, include_dev=include_dev)
    assert saved["zig_counts"] == dict(approved=0, declarations=count, roots=0, aliases=0, edges=0, local=local,
                                       missing=count - lazy, lazy=lazy, skipped_lazy=lazy)
    assert saved["completeness"] == "unknown"
    assert not bom["components"] and not bom["dependencies"]
    assert "zig_registry_unapproved" in saved["inventory_reasons"]
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) is (not include_dev)
    assert not any(key in json.dumps([saved, bom]) for key in ("github", "private", "demo", "acme", "opaque"))


def test_empty_manifest_is_unknown(tmp_path):
    case = build(tmp_path)
    _replace_manifest(case, zon("empty"))
    saved, _ = _saved(case, raw=True)
    assert not any(saved["zig_counts"].values())
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("mode,approved,roots,edges,aliases,lazy,skipped,missing", [
    ("direct", 1, 1, 0, 1, 0, 0, 0),
    ("aliases", 1, 1, 0, 2, 0, 0, 0),
    ("lazy", 1, 1, 0, 1, 2, 1, 0),
    ("nested_lazy", 3, 2, 2, 4, 1, 0, 0),
    ("skipped", 1, 1, 0, 1, 1, 1, 0),
    ("diamond", 3, 2, 2, 4, 0, 0, 0),
    ("missing", 1, 1, 0, 1, 0, 0, 2),
    ("conflict", 2, 2, 0, 2, 0, 0, 0),
])
def test_approved_instances_and_only_selected_aliases(tmp_path, mode, approved, roots, edges, aliases,
                                                       lazy, skipped, missing):
    case = build(tmp_path, mode=mode)
    saved, bom = _saved(case)
    assert saved["zig_counts"] == dict(approved=approved, roots=roots, declarations=aliases + missing + skipped,
                                       edges=edges, aliases=aliases, lazy=lazy, skipped_lazy=skipped,
                                       missing=missing, local=int(bool(missing)))
    assert saved["completeness"] == "partial" and "zig_installation_unverified" in saved["inventory_reasons"]
    assert ("zig_lazy_skipped" in saved["inventory_reasons"]) == bool(skipped)
    assert ("zig_local_dependency" in saved["inventory_reasons"]) == bool(missing)
    assert ("zig_source_unapproved" in saved["inventory_reasons"]) == bool(missing)
    assert not any(key in json.dumps([saved, bom]) for key in ("private-", "opaque", "private.invalid", "alternate"))
    items = {item["purl"]: item for item in bom["components"]}
    assert set(items) == {row["purl"] for row in case.rows.values()}
    assert len({item["bom-ref"] for item in items.values()}) == approved
    if mode == "skipped":
        assert PURL not in items
        return
    demo = items[PURL]
    assert zig_build.package(demo).version == "a" * 40
    path = _selection(case).scan()[2].path(demo["bom-ref"])
    assert path["status"] == "resolved" and len(path["steps"]) == (2 if edges else 1)
    assert path["zig"] == dict(hash=case.rows["demo"]["hash"], archive_sha256=_digest(_archive(case)),
                               aliases=2 if edges or mode == "aliases" else 1, root=not edges)
    assert len(path["steps"][-1]["alternate_parents"]) == int(bool(edges))
    if mode == "conflict":
        assert items[case.rows["other"]["purl"]]["version"] == "d" * 40
        assert items[case.rows["other"]["purl"]]["name"] == demo["name"] == "demo"


def test_repeated_but_unselected_lazy_target_does_not_add_a_parent(tmp_path):
    case = build(tmp_path, mode="nested_lazy")
    write(case.approval, dict(read(case.approval), lazy=[]))
    saved, bom = _saved(case)
    assert saved["zig_counts"]["edges"] == saved["zig_counts"]["skipped_lazy"] == 1
    leaf, = [item for item in bom["components"] if item["purl"] == PURL]
    path = _selection(case).scan()[2].path(leaf["bom-ref"])
    assert path["steps"][0]["purl"] == case.rows["right"]["purl"]
    assert not path["steps"][-1]["alternate_parents"] and path["zig"]["aliases"] == 1
    assert sha256(b"private-child").hexdigest() not in json.dumps(bom)


def test_unapproved_parent_prevents_child_authorization(tmp_path):
    case = build(tmp_path, mode="diamond")
    receipt = read(case.approval)
    write(case.approval, dict(receipt, packages=[case.rows["demo"]]))
    with pytest.raises(ValueError):
        _selection(case)
    write(case.approval, dict(receipt, packages=[case.rows["left"]]))
    saved, bom = _saved(case)
    assert saved["zig_counts"]["missing"] == 2 and not saved["zig_counts"]["edges"]
    assert len(bom["components"]) == 1 and bom["components"][0]["purl"] == case.rows["left"]["purl"]
    for key in ("demo", "right"):
        for value in case.rows[key].values():
            assert value not in json.dumps([saved, bom])


def test_approval_order_cannot_create_new_instances(tmp_path):
    case = build(tmp_path)
    first, bom = _saved(case)
    receipt = read(case.approval)
    receipt["packages"].reverse()
    write(case.approval, receipt)
    second, after = _saved(case)
    assert after == bom
    assert first["zig_graph_sha256"] != second["zig_graph_sha256"]


@pytest.mark.parametrize("kwargs", [
    {"schema": True}, {"extra": 0}, {"schema": "1"}, {"schema": 2}, {"zig_version": "0.15.1"},
    {"registry": REGISTRY}, {"manifest_sha256": "0" * 64}, {"packages": []}, {"packages": {}},
    {"packages": [42]}, {"packages": [{"purl": PURL}]}, {"packages": [None]}, {"packages": None},
    {"lazy": None}, {"lazy": {}}, {"lazy": [None]}, {"lazy": [{"parent": {}, "alias": "test"}]},
    {"lazy": [{"parent": "root", "alias": "private-root"}]}, {"lazy": [{"parent": "root", "alias": "fake"}]},
    {"lazy": [{"parent": "no-such-node", "alias": "private-root"}]}, {"lazy": [{"parent": "root", "alias": []}]},
])
def test_bad_header_or_unconfirmed_lazy_selection(tmp_path, kwargs):
    case = build(tmp_path, mode="direct")
    write(case.approval, {**read(case.approval), **kwargs})
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("field,value", [
    ("purl", None), ("purl", 1), ("purl", PURL.upper()), ("purl", PURL[:-1]), ("purl", PURL + "#src"),
    ("purl", PURL + "?registry=example"), ("purl", "pkg:luarocks/demo@1.2-3"),
    ("purl", "pkg:github/acme/demo@" + "b" * 40), ("purl", "pkg:github/other/demo@" + "a" * 40),
    ("purl", "pkg:github/acme/other@" + "a" * 40), ("hash", ""), ("hash", "bad"), ("hash", []),
    ("archive_sha256", "../bad"), ("archive_sha256", "F" * 64), ("archive_sha256", None),
    ("archive_sha256", "0" * 64), ("archive", "ignored"),
])
def test_reject_approval_identity_conflicts(tmp_path, field, value):
    case = build(tmp_path, mode="direct")
    receipt = read(case.approval)
    receipt["packages"][0][field] = value
    write(case.approval, receipt)
    with pytest.raises(ValueError, match="^Invalid reviewed Zig selection$"):
        _selection(case)


@pytest.mark.parametrize("problem", ["duplicate", "origin", "token", "archive", "lazy", "disconnected", "missing"])
def test_conflicting_or_unused_approvals(tmp_path, problem):
    case = build(tmp_path, mode="nested_lazy")
    receipt = read(case.approval)
    first, second, _ = receipt["packages"]
    if problem == "duplicate":
        receipt["packages"].append(first)
    elif problem == "lazy":
        receipt["lazy"] *= 2
    elif problem == "disconnected":
        receipt["packages"].append(add_package(case.archives, "other", "f" * 40))
    elif problem == "missing":
        receipt["packages"].remove(first)
    else:
        key = {"origin": "purl", "token": "hash", "archive": "archive_sha256"}[problem]
        second[key] = first[key]
    write(case.approval, receipt)
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("before,after", [
    (b"/acme/", b"/Acme/"), (b"/demo/", b"/other/"), (b"/archive/", b"/refs/tags/"),
    (b".tar.gz", b".zip"), (b"https://", b"http://"), (b"github.com/", b"github.com.invalid/"),
    (b"a" * 40, b"b" * 40), (b".tar.gz", b".tar.gz?extra"), (b"demo-1.0.0-", b"demo-1.0.1-"),
    (b"demo-1.0.0-", b"invalid-"), (b".lazy = false", b".lazy = true"),
])
def test_reject_selected_source_or_token_with_a_different_partner(tmp_path, before, after):
    case = build(tmp_path, mode="direct")
    raw = case.manifest.read_bytes()
    assert before in raw
    _replace_manifest(case, raw.replace(before, after))
    with pytest.raises(ValueError):
        _selection(case)


def test_archive_approval_binds_bytes_outside_selected_paths(tmp_path):
    case = build(tmp_path, mode="direct")
    other = add_package(case.archives, "demo", "a" * 40, ignored=b"altered documentation")
    assert other["hash"] == case.rows["demo"]["hash"]
    assert other["archive_sha256"] != case.rows["demo"]["archive_sha256"]
    _archive(case).write_bytes((case.archives / (other["archive_sha256"] + ".tar.gz")).read_bytes())
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("which", ["manifest", "approval", "demo", "left", "right"])
def test_changed_content_after_capture_rejects_restored_mtime(tmp_path, which):
    case = build(tmp_path)
    selected = _selection(case)
    file = _archive(case, which) if which in case.rows else getattr(case, which)
    before = file.stat()
    raw = file.read_bytes()
    file.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    os.utime(file, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(ValueError):
        selected.scan()


@pytest.mark.parametrize("problem", ["approval", "archive", "output", "inside", "traversal", "external"])
def test_approval_and_archive_paths_require_distinct_external_inputs(tmp_path, problem):
    case = build(tmp_path, mode="direct")
    if problem == "approval":
        case.approval = write(case.app / "build.json", read(case.approval))
    elif problem == "archive":
        case.approval = write(case.archives / "build.json", read(case.approval))
    elif problem == "traversal":
        case.archives = case.archives / ".." / "archives"
    elif problem == "external":
        case.archives = case.root
    else:
        directory = case.app if problem == "inside" else case.root / "out"
        directory.mkdir(exist_ok=True)
        (directory / _archive(case).name).write_bytes(_archive(case).read_bytes())
        case.archives = directory
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("name,bound", [("_MAX_BYTES", 256), ("_MAX_PACKAGES", 2), ("_MAX_LINKS", 3)])
def test_aggregate_limits(tmp_path, monkeypatch, name, bound):
    case = build(tmp_path)
    saved, bom = _saved(case)
    monkeypatch.setattr(zig_build, name, bound)
    with pytest.raises(ValueError):
        _selection(case)
    with pytest.raises(ValueError):
        zig_build.validate_saved(saved, bom, True)


def test_identical_contents_from_a_different_commit_have_a_different_ref(tmp_path):
    case = build(tmp_path, mode="direct")
    _, first = _saved(case)
    row = add_package(case.archives, "demo", "b" * 40)
    assert row["hash"] == case.rows["demo"]["hash"]
    _replace_manifest(case, zon("application", [declaration("private-root", row)]))
    write(case.approval, dict(read(case.approval), packages=[row]))
    _, second = _saved(case)
    assert first["components"][0]["bom-ref"] != second["components"][0]["bom-ref"]


def test_limit_expansion_across_archives(tmp_path, monkeypatch):
    case = build(tmp_path)
    # Each authored archive expands to 10 KiB. Compressed inputs fit in either budget.
    monkeypatch.setattr(zig_build, "_MAX_BYTES", 30 << 10)
    _saved(case)
    monkeypatch.setattr(zig_build, "_MAX_BYTES", (30 << 10) - 1)
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("file", ["approval", "manifest", "archive"])
def test_removed_artifact_during_replay_exposes_no_path(tmp_path, file):
    case = build(tmp_path)
    selection = _selection(case)
    (_archive(case) if file == "archive" else getattr(case, file)).unlink()
    with pytest.raises(ValueError, match="^Reviewed Zig inputs changed$"):
        selection.scan()


@pytest.mark.parametrize("kind", ["archive_link", "archive_hardlink", "folder_link", "approval_link"])
def test_linked_inputs_are_not_accepted(tmp_path, kind):
    case = build(tmp_path)
    try:
        if kind == "archive_hardlink":
            (tmp_path / "duplicate").hardlink_to(_archive(case))
        elif kind == "folder_link":
            alias = tmp_path / "folder"
            alias.symlink_to(case.archives, target_is_directory=True)
            case.archives = alias
        else:
            path = _archive(case) if kind == "archive_link" else case.approval
            other = path.rename(tmp_path / "other")
            path.symlink_to(other)
    except OSError:
        pytest.skip("File links unavailable")
    with pytest.raises(ValueError):
        _selection(case)


def _rehash(saved, bom):
    saved["zig_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["zig_counts"], saved["inventory_reasons"], saved.get("zig_build"))


@pytest.mark.parametrize("mode", ["aliases", "diamond", "missing", "nested_lazy", "raw"])
@pytest.mark.parametrize("key", sorted(zig_build._COUNTS))
def test_saved_counts_must_match_projection(tmp_path, mode, key):
    saved, bom = _saved(build(tmp_path, mode="diamond" if mode == "raw" else mode), raw=mode == "raw")
    saved["zig_counts"][key] += 1
    _rehash(saved, bom)
    with pytest.raises(ValueError):
        zig_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("key", sorted(zig_build._COUNTS))
def test_saved_counts_are_never_boolean(tmp_path, key):
    saved, bom = _saved(build(tmp_path, mode="direct"))
    saved["zig_counts"][key] = bool(saved["zig_counts"][key])
    _rehash(saved, bom)
    with pytest.raises(ValueError):
        zig_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("damage", [
    "schema", "no_approval", "wrong_manifest", "wrong_registry", "build", "receipt", "approval_extra",
    "version", "declared", "nested", "provider", "update", "case", "instances", "partial", "scope",
    "alias", "root", "duplicate_parent_alias", "duplicate_alias", "foreign", "bad_alias", "bad_bool",
    "cycle", "self", "missing_incoming", "syntax", "whitespace", "list", "shape", "reordered",
    "token", "registry", "commit", "archive", "same_archive", "component_name", "component_group",
    "ref", "metadata", "unused", "dropped", "direct", "missing_edge", "graph", "unknown_property",
])
def test_saved_identity_and_parent_checks_survive_outer_rehash(tmp_path, damage):
    case = build(tmp_path)
    saved, bom = _saved(case)
    receipt = saved["zig_build"]
    leaf, left, right = bom["components"]
    token, archive, incoming = leaf["properties"]
    links = json.loads(incoming["value"])
    if damage == "schema":
        receipt["schema"] = True
    elif damage == "no_approval":
        del saved["zig_build"]
    elif damage == "wrong_manifest":
        receipt["manifest_sha256"] = saved["input_sha256"] = "0" * 64
    elif damage == "wrong_registry":
        receipt["registry"] += "/"
    elif damage == "build":
        receipt["build_sha256"] = "a" * 64
    elif damage == "receipt":
        receipt["selection_sha256"] = "0" * 64
    elif damage == "approval_extra":
        receipt["extra"] = True
    elif damage == "version":
        receipt["zig_version"] = "0.15.1"
    elif damage == "declared":
        saved["manifest_sha256"] = saved["input_sha256"]
    elif damage == "nested":
        saved["manifest"] = "sub/build.zig.zon"
    elif damage == "provider":
        saved["provider"] = "purl"
    elif damage == "update":
        saved["update"] = "blocked"
    elif damage == "case":
        saved["manifest"] = "BUILD.ZIG.ZON"
    elif damage == "instances":
        saved["instances"] = True
    elif damage == "partial":
        saved["completeness"] = "complete"
    elif damage == "scope":
        pass
    elif damage == "alias":
        links[0][1] = "d" * 64
    elif damage == "root":
        links[0][0] = polyglot._ROOT
    elif damage == "duplicate_parent_alias":
        right["properties"][-1] = left["properties"][-1]
    elif damage == "duplicate_alias":
        links.append(links[0])
    elif damage == "foreign":
        links[1][0] = "depreach:zig:missing"
    elif damage == "bad_alias":
        links[0][1] = "private-alias"
    elif damage == "bad_bool":
        links[0][2] = 0
    elif damage == "cycle":
        left["properties"][-1]["value"] = zig_build._encode([[leaf["bom-ref"], "f" * 64, False]])
    elif damage == "self":
        links[0][0] = leaf["bom-ref"]
    elif damage == "missing_incoming":
        links.clear()
    elif damage == "syntax":
        incoming["value"] = "[] trailing"
    elif damage == "whitespace":
        incoming["value"] = json.dumps(links)
    elif damage == "list":
        incoming["value"] = links
    elif damage == "shape":
        links[0].append("extra")
    elif damage == "reordered":
        incoming["value"] = json.dumps(links[::-1], separators=(",", ":"))
    elif damage == "token":
        token["value"] = token["value"].replace("-1.0.0-", "-1.0.1-")
    elif damage == "registry":
        leaf["purl"] = "pkg:luarocks/demo@1.2-3"
    elif damage == "commit":
        leaf["purl"] = leaf["purl"][:-1] + "b"
    elif damage == "archive":
        archive["value"] = "f" * 64
    elif damage == "same_archive":
        archive["value"] = left["properties"][1]["value"]
    elif damage == "component_name":
        leaf["name"] = "foreign"
    elif damage == "component_group":
        leaf["group"] = "other"
    elif damage == "ref":
        leaf["bom-ref"] = "depreach:zig:unknown"
    elif damage == "metadata":
        bom["metadata"]["component"]["name"] = "other"
    elif damage == "unused":
        bom["components"].append(leaf)
    elif damage == "dropped":
        bom["components"].pop()
    elif damage == "direct":
        root = next(r for r in bom["dependencies"] if r["ref"] == polyglot._ROOT)
        root["dependsOn"].append(leaf["bom-ref"])
    elif damage == "missing_edge":
        bom["dependencies"].pop()
    elif damage == "graph":
        saved["zig_graph_sha256"] = "0" * 64
    elif damage == "unknown_property":
        leaf["properties"].append({"name": "untrusted", "value": "raw"})
    else:
        pytest.fail(damage)
    if damage in {"alias", "root", "duplicate_alias", "foreign", "bad_alias", "bad_bool", "self",
                  "missing_incoming", "shape"}:
        incoming["value"] = zig_build._encode(links)
    if damage != "graph":
        _rehash(saved, bom)
    with pytest.raises(ValueError):
        zig_build.validate_saved(saved, bom, damage != "scope")
