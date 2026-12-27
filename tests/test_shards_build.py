"""Exercise reviewed production edges, locked identities and Shards report replay."""
from hashlib import sha256
import json
import os

import pytest

from scripts import polyglot, shards_build, snapshot_graph
from tests.shards_fixtures import PURL, REGISTRY, build, declaration, locked, manifest, package, read, write


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _selection(case):
    return shards_build.Selection(case.lock, case.approval, case.root / "out")


def _saved(case, *, raw=False, include_dev=True):
    if raw:
        bom = polyglot.read_lock(case.lock, include_dev=include_dev)
        meta, receipt = bom.pop("depreach"), None
    else:
        selection = _selection(case)
        bom, meta, _, _ = selection.scan()
        receipt = selection.build
        assert receipt == dict(schema=1, lock_sha256=_digest(case.lock), manifest_sha256=_digest(case.manifest),
                               registry=REGISTRY, build_sha256=_digest(case.approval), shards_version="0.20.0",
                               production=True, overrides=False, selection_sha256=receipt["selection_sha256"])
    assert meta["input_sha256"] == _digest(case.lock) and meta["evidence"] == "lockfile"
    assert meta["installed_tree_verified"] is meta["source_artifacts_verified"] is False
    saved = {k: meta[k] for k in ("input_sha256", "shards_counts", "shards_graph_sha256", "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="src/shard.lock" if raw else "shard.lock",
                 manifest_sha256=None, update="not_requested", inventory_reasons=meta["reasons"])
    if receipt:
        saved["shards_build"] = receipt
    shards_build.validate_saved(saved, bom, include_dev)
    return saved, bom


def _refresh(case, packages=None):
    data = read(case.approval)
    data.update(manifest_sha256=_digest(case.manifest), lock_sha256=_digest(case.lock))
    if packages is not None:
        data["packages"] = packages
    write(case.approval, data)


def _modify(path, old, new):
    data = path.read_bytes()
    assert old.encode() in data
    path.write_bytes(data.replace(old.encode(), new.encode()))


@pytest.mark.parametrize("include_dev", [True, False])
@pytest.mark.parametrize("mode,count,local", [("diamond", 3, 0), ("local", 2, 1), ("branch", 1, 0)])
def test_raw_lock_never_supplies_a_root_or_commit(tmp_path, include_dev, mode, count, local):
    case = build(tmp_path, mode=mode)
    case.manifest.write_bytes(b"invalid: [")
    saved, bom = _saved(case, raw=True, include_dev=include_dev)
    assert saved["shards_counts"] == dict(locked=count, unapproved=count, approved=0, roots=0, edges=0,
                                          missing=0, local=local, development=0)
    assert saved["completeness"] == "unknown" and "shards_registry_unapproved" in saved["inventory_reasons"]
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) is (not include_dev)
    assert not bom["components"] and not bom["dependencies"]
    assert not any(key in json.dumps([saved, bom]) for key in ("private", "demo", "acme", "github", "a" * 40))


def test_empty_lock(tmp_path):
    case = build(tmp_path)
    case.lock.write_bytes(b"version: 2.0\nshards: {}\n")
    _refresh(case)
    assert not any(_saved(case, raw=True)[0]["shards_counts"].values())
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("mode", ["diamond", "direct", "tag", "branch", "commit", "missing", "local", "dev"])
def test_selected_production_closure(tmp_path, mode):
    case = build(tmp_path, mode=mode)
    saved, bom = _saved(case)
    omitted, shared = int(mode in ("local", "missing")), mode == "diamond"
    assert saved["shards_counts"] == dict(
        locked=len(case.rows) + omitted, unapproved=omitted, approved=len(case.rows), roots=1 + shared,
        edges=2 * shared, missing=omitted, local=int(mode == "local"), development=int(mode == "dev"))
    assert saved["completeness"] == "partial" and "shards_installation_unverified" in saved["inventory_reasons"]
    for reason, expected in (("local_dependency", mode == "local"), ("missing_dependency", omitted),
                             ("development_excluded", mode == "dev"), ("source_unapproved", mode == "missing")):
        assert ("shards_" + reason in saved["inventory_reasons"]) == expected
    assert not any(key in json.dumps([saved, bom]) for key in ("private", "secret-local", "topic-demo", "release-1"))
    packages = {p["purl"]: p for p in bom["components"]}
    assert set(packages) == {row["purl"] for row in case.rows.values()}
    if mode == "dev":
        assert PURL not in packages
        return
    item, row = packages[PURL], case.rows["demo"]
    assert shards_build.package(item).version == "a" * 40
    path = _selection(case).scan()[2].path(item["bom-ref"])
    assert path["status"] == "resolved" and len(path["steps"]) == 1 + shared
    assert len(path["steps"][-1]["alternate_parents"]) == int(shared)
    assert path["shards"] == dict(name="demo", version="1.0.0", selector=row["selector"]["kind"],
                                  selector_sha256=sha256(row["selector"]["value"].encode()).hexdigest(),
                                  manifest_sha256=sha256(row["manifest"].encode()).hexdigest(), root=not shared)


def test_absent_approval_omits_all_paths_to_shared_commit(tmp_path):
    case = build(tmp_path)
    _refresh(case, [case.rows["left"], case.rows["right"]])
    saved, bom = _saved(case)
    counts = saved["shards_counts"]
    assert counts["unapproved"] == 1 and counts["missing"] == 2 and counts["edges"] == 0
    assert "demo" not in json.dumps(bom)


@pytest.mark.parametrize("parent", ["root", "demo"])
@pytest.mark.parametrize("kind,value,commit,valid", [
    ("version", "~> 2.0", None, False), ("version", ">= 1.0.0, < 1.1.0", None, True),
    ("version", "*", "b", False), ("commit", "e" * 40, "b", False),
    ("commit", "b" * 40, None, False), ("commit", "b" * 40, "b", True),
    ("branch", "stable", None, False), ("branch", "stable", "b", True),
    ("tag", "release", None, False), ("tag", "release", "b", True),
])
def test_unapproved_dependency_still_requires_a_consistent_lock(tmp_path, parent, kind, value, commit, valid):
    case = build(tmp_path, mode="direct")
    extra = declaration("unapprovedkit", kind, value)
    if parent == "root":
        case.manifest.write_bytes(case.manifest.read_bytes() + extra.encode())
    else:
        case.rows["demo"]["manifest"] = manifest("demo", extra)
    suffix = "+git.commit." + commit * 40 if commit else ""
    case.lock.write_bytes(case.lock.read_bytes() + locked("unapprovedkit", suffix).encode())
    _refresh(case, list(case.rows.values()))
    if not valid:
        with pytest.raises(ValueError):
            _selection(case)
        return
    saved, bom = _saved(case)
    assert saved["shards_counts"]["missing"] == 1
    assert "unapprovedkit" not in json.dumps([saved, bom])


@pytest.mark.parametrize("requirement,valid", [("~> 1.0", True), ("~> 2.0", False)])
def test_local_constraint_checked_without_following_path(tmp_path, requirement, valid):
    case = build(tmp_path, mode="local")
    case.manifest.write_bytes(case.manifest.read_bytes() + f'    version: "{requirement}"\n'.encode())
    _refresh(case)
    if not valid:
        with pytest.raises(ValueError):
            _selection(case)
        return
    saved, bom = _saved(case)
    assert saved["shards_counts"]["local"] == 1 and "secret-local" not in json.dumps(bom)


def test_extra_lock_entry_is_not_a_direct_dependency(tmp_path):
    case = build(tmp_path, mode="direct")
    case.lock.write_bytes(case.lock.read_bytes() + locked("unrelated").encode())
    _refresh(case)
    saved, bom = _saved(case)
    assert saved["shards_counts"]["unapproved"] == 1 and saved["shards_counts"]["missing"] == 0
    assert "unrelated" not in json.dumps(bom)
    _refresh(case, [case.rows["demo"], package("unrelated", "b" * 40)])
    with pytest.raises(ValueError):
        _selection(case)


def test_approval_order_does_not_change_the_graph(tmp_path):
    case = build(tmp_path)
    before = _saved(case)
    _refresh(case, list(reversed(list(case.rows.values()))))
    after = _saved(case)
    assert before[1] == after[1]
    assert before[0]["shards_build"] != after[0]["shards_build"]


def test_shard_name_can_differ_from_repository_name(tmp_path):
    case = build(tmp_path, mode="direct")
    _modify(case.manifest, "acme/demo", "acme/other")
    _modify(case.lock, "acme/demo", "acme/other")
    case.rows["demo"]["purl"] = PURL.replace("/demo@", "/other@")
    _refresh(case, list(case.rows.values()))
    item, = _saved(case)[1]["components"]
    assert item["name"] == "other" and shards_build.details(item)["name"] == "demo"


def _second_ref(case, kind, value):
    plain = kind == "version"
    other = package("other", "b" * 40, selector="tag" if plain else kind, value="v" + value if plain else value)
    other["purl"] = PURL.replace("a" * 40, "b" * 40)
    extra = declaration("other", kind, value).replace("acme/other", "acme/demo")
    case.manifest.write_bytes(case.manifest.read_bytes() + extra.encode())
    suffix = "" if plain else "+git.commit." + "b" * 40
    lock = locked("other", suffix, source="git: https://github.com/acme/demo.git")
    case.lock.write_bytes(case.lock.read_bytes() + lock.encode())
    _refresh(case, [case.rows["demo"], other])
    return other


@pytest.mark.parametrize("mode,kind,value", [
    ("direct", "branch", "next"), ("direct", "branch", "v1.0.0"), ("branch", "tag", "topic-demo"),
    ("tag", "branch", "release-1"), ("tag", "tag", "release-2"), ("branch", "branch", "next"),
])
def test_distinct_refs_from_one_repository(tmp_path, mode, kind, value):
    case = build(tmp_path, mode=mode)
    other = _second_ref(case, kind, value)
    saved, bom = _saved(case)
    assert saved["shards_counts"]["roots"] == 2
    assert {row["purl"] for row in bom["components"]} == {PURL, other["purl"]}
    assert len({row["bom-ref"] for row in bom["components"]}) == 2


@pytest.mark.parametrize("mode,kind,value", [
    ("direct", "version", "1.0.0"), ("direct", "tag", "v1.0.0"),
    ("branch", "branch", "topic-demo"), ("tag", "tag", "release-1"),
])
def test_one_ref_cannot_bind_two_commits(tmp_path, mode, kind, value):
    case = build(tmp_path, mode=mode)
    _second_ref(case, kind, value)
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("mode,kind,value", [
    ("direct", "tag", "v1.0.0"), ("branch", "branch", "topic-demo"), ("tag", "tag", "release-1"),
])
def test_unapproved_lock_commit_cannot_contradict_approved_ref(tmp_path, mode, kind, value):
    case = build(tmp_path, mode=mode)
    _second_ref(case, kind, value)
    _refresh(case, [case.rows["demo"]])
    with pytest.raises(ValueError):
        _selection(case)


def test_saved_ref_conflict_survives_recomputed_selection_digest(tmp_path):
    case = build(tmp_path, mode="direct")
    _second_ref(case, "tag", "other-tag")
    saved, bom = _saved(case)
    first, second = bom["components"]
    props = {p["name"]: p for p in second["properties"]}
    digest = shards_build.details(first)["selector_sha256"]
    props["depreach:selector_sha256"]["value"] = digest
    props["depreach:incoming"]["value"] = json.dumps([[polyglot._ROOT, "tag", digest]], separators=(",", ":"))
    header = saved["shards_build"]
    header.pop("selection_sha256")
    payload = json.dumps([header, bom["components"], saved["shards_counts"]], sort_keys=True, separators=(",", ":"))
    header["selection_sha256"] = sha256(payload.encode()).hexdigest()
    _forged(saved, bom)


def test_local_source_disagreement_is_not_silently_dropped(tmp_path):
    case = build(tmp_path, mode="local")
    _modify(case.lock, "../secret-local", "../other-local")
    _refresh(case)
    with pytest.raises(ValueError):
        _selection(case)


def test_releases_and_commit_refs_are_distinct(tmp_path):
    cases = [build(tmp_path / mode, mode=mode) for mode in ("direct", "tag", "branch", "commit")]
    snapshots = [_saved(case) for case in cases]
    assert len({s["shards_build"]["selection_sha256"] for s, _ in snapshots}) == 4
    assert len({b["components"][0]["bom-ref"] for _, b in snapshots}) == 1


@pytest.mark.parametrize("value", ["", '    version: "*"\n', "    version: ~> 1.0\n", '    version: "!= 1.2.3"\n'])
def test_release_requires_protected_tag_even_for_open_requirements(tmp_path, value):
    case = build(tmp_path, mode="direct")
    _modify(case.manifest, '    version: "1.0.0"\n', value)
    _refresh(case)
    assert _saved(case)[0]["instances"] == 1
    case.rows["demo"]["selector"]["value"] = "v1.0.1"
    _refresh(case, list(case.rows.values()))
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("name", ["left", "right"])
@pytest.mark.parametrize("change", ["authority", "range", "kind", "missing", "mirror", "path", "self", "cycle"])
def test_every_parent_must_match(tmp_path, name, change):
    case = build(tmp_path)
    row = case.rows[name]
    if change == "authority":
        row["manifest"] = row["manifest"].replace("acme/demo", "other/demo")
    elif change == "range":
        row["manifest"] = manifest(name, declaration("demo", "version", ">= 1.1.0"))
    elif change == "kind":
        row["manifest"] = manifest(name, declaration("demo", "tag", "v1.0.0"))
    elif change == "missing":
        row["manifest"] = manifest(name, declaration("absent"))
    elif change == "mirror":
        row["manifest"] = row["manifest"].replace("github: acme/demo", "git: http://github.com/acme/demo.git")
    elif change == "path":
        row["manifest"] = manifest(name, "  demo:\n    path: ../demo\n")
    elif change == "self":
        row["manifest"] = manifest(name, declaration(name))
    else:
        case.rows["demo"]["manifest"] = manifest("demo", declaration(name))
    _refresh(case, list(case.rows.values()))
    with pytest.raises(ValueError, match="Invalid reviewed Shards selection"):
        _selection(case)


@pytest.mark.parametrize("kind", ["branch", "tag", "commit"])
@pytest.mark.parametrize("change", ["release", "selector", "ref", "source", "commit", "purl", "default"])
def test_ref_needs_its_own_peeling_evidence(tmp_path, kind, change):
    case = build(tmp_path, mode=kind)
    row = case.rows["demo"]
    if change == "release":
        _modify(case.lock, "+git.commit." + "a" * 40, "")
    elif change == "selector":
        row["selector"]["kind"] = "tag" if kind != "tag" else "branch"
    elif change == "ref":
        row["selector"]["value"] = "b" * 40
    elif change == "source":
        _modify(case.lock, "acme/demo", "acme/another")
    elif change == "commit":
        _modify(case.lock, "a" * 40, "b" * 40)
    elif change == "purl":
        row["purl"] = PURL.replace("a" * 40, "b" * 40)
    else:
        _modify(case.manifest, f'    {kind}: "{row["selector"]["value"]}"\n', "")
    _refresh(case, [row])
    with pytest.raises(ValueError):
        _selection(case)


def test_matching_commit_declarations_cannot_replace_the_locked_sha(tmp_path):
    case = build(tmp_path, mode="commit")
    row = case.rows["demo"]
    row["selector"]["value"] = "b" * 40
    _modify(case.manifest, "a" * 40, "b" * 40)
    _refresh(case, [row])
    with pytest.raises(ValueError):
        _selection(case)


def test_child_development_is_never_an_edge(tmp_path):
    case = build(tmp_path, mode="direct")
    case.rows["demo"]["manifest"] = manifest("demo", dev=declaration("private"))
    _refresh(case, list(case.rows.values()))
    saved, bom = _saved(case)
    assert saved["shards_counts"]["development"] == 0
    assert "private" not in json.dumps(bom)


@pytest.mark.parametrize("key,value", [
    ("schema", True), ("schema", 1.0), ("schema", 2), ("shards_version", "0.19.0"),
    ("overrides", True), ("overrides", 0), ("production", 1), ("production", False), ("extra", []),
    ("manifest_sha256", "0" * 64), ("lock_sha256", "0" * 64), ("packages", []), ("packages", {}),
    ("manifest_sha256", None), ("lock_sha256", None), ("overrides", None), ("production", None),
])
def test_approval_shape(tmp_path, key, value):
    case = build(tmp_path)
    data = read(case.approval)
    if value is None:
        del data[key]
    else:
        data[key] = value
    write(case.approval, data)
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("key,value", [
    ("name", []), ("name", "missing"), ("name", "left"), ("purl", None), ("purl", "pkg:luarocks/demo@1.0-1"),
    ("purl", PURL.upper()), ("purl", PURL + "?registry=alt"), ("manifest", None), ("manifest", "\ud800"),
    ("manifest", manifest("other")), ("manifest", "name: demo\nversion: 2.0.0\n"),
    ("selector", {"kind": "branch", "value": "v1.0.0"}), ("selector", {"kind": "tag", "value": "1.0.0"}),
    ("selector", {"kind": "commit", "value": "a" * 40}), ("selector", {"kind": "tag", "value": []}),
    ("selector", {"kind": {}, "value": "v1.0.0"}), ("selector", None), ("extra", "ignored"),
    ("selector", {"kind": "tag", "value": "v1.0.0", "extra": False}),
])
def test_approval_package_shape(tmp_path, key, value):
    case = build(tmp_path)
    case.rows["demo"][key] = value
    _refresh(case, list(case.rows.values()))
    with pytest.raises(ValueError):
        _selection(case)


def test_second_shard_name_cannot_claim_same_commit(tmp_path):
    case = build(tmp_path)
    _modify(case.manifest, "acme/left", "acme/right")
    _modify(case.lock, "acme/left", "acme/right")
    case.rows["left"]["purl"] = case.rows["right"]["purl"]
    _refresh(case, list(case.rows.values()))
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("name", ["lock", "manifest", "approval"])
@pytest.mark.parametrize("change", ["remove", "extend", "timestamp"])
def test_inputs_are_reconfirmed(tmp_path, name, change):
    case = build(tmp_path, mode="direct")
    selection = _selection(case)
    path = getattr(case, name)
    if change == "remove":
        path.unlink()
    elif change == "extend":
        path.write_bytes(path.read_bytes() + b"\n")
    else:
        state = path.stat()
        _modify(path, "demo", "diff")
        os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns))
    with pytest.raises(ValueError, match="Reviewed Shards inputs changed"):
        selection.scan()


@pytest.mark.parametrize("kind", ["file", "directory", "dangling"])
def test_override_invalidates_the_selection_at_every_gate(tmp_path, kind):
    case = build(tmp_path)
    selection = _selection(case)
    override = case.app / "shard.override.yml"
    if kind == "file":
        override.touch()
    elif kind == "directory":
        override.mkdir()
    else:
        try:
            override.symlink_to(case.app / "missing")
        except OSError:
            pytest.skip("File links unavailable")
    with pytest.raises(ValueError):
        _selection(case)
    with pytest.raises(ValueError):
        selection.scan()
    with pytest.raises(ValueError):
        selection.inputs.confirm()


@pytest.mark.parametrize("where", ["project", "report", "manifest", "lock", "renamed", "missing", "parent"])
def test_distinct_approval_location(tmp_path, where):
    case = build(tmp_path)
    out = case.root / "out"
    out.mkdir()
    if where in ("project", "report"):
        case.approval = write((case.app if where == "project" else out) / "copy.json", read(case.approval))
    elif where in ("manifest", "lock"):
        case.approval = getattr(case, where)
    elif where == "renamed":
        case.lock = case.lock.rename(case.app / "backup.lock")
    elif where == "missing":
        case.manifest.unlink()
    else:
        case.approval = case.app / ".." / case.approval.name
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("file", ["lock", "manifest", "approval"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_no_aliased_input(tmp_path, file, kind):
    case = build(tmp_path)
    path = getattr(case, file)
    target = path.rename(tmp_path / "linked")
    try:
        if kind == "symlink":
            path.symlink_to(target)
        else:
            path.hardlink_to(target)
    except OSError:
        pytest.skip("File links unavailable")
    with pytest.raises(ValueError):
        _selection(case)


@pytest.mark.parametrize("file,limit", [("lock", 1 << 20), ("manifest", 128 << 10), ("approval", 8 << 20)])
def test_bounded_input_reads(tmp_path, file, limit):
    case = build(tmp_path)
    path = getattr(case, file)
    path.write_bytes(path.read_bytes().ljust(limit + 1, b" "))
    if file != "approval":
        _refresh(case)
    with pytest.raises(ValueError):
        _selection(case)


def test_bound_all_parents_together(tmp_path, monkeypatch):
    case = build(tmp_path)
    monkeypatch.setattr(shards_build, "_MAX_LINKS", 4)
    saved, bom = _saved(case)
    monkeypatch.setattr(shards_build, "_MAX_LINKS", 3)
    with pytest.raises(ValueError):
        _selection(case)
    with pytest.raises(ValueError):
        shards_build.validate_saved(saved, bom, True)


def _forged(saved, bom):
    saved["shards_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["shards_counts"], saved["inventory_reasons"], saved.get("shards_build"))
    with pytest.raises(ValueError):
        shards_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("key", sorted(shards_build._COUNTS))
@pytest.mark.parametrize("value", [False, -1, 4, 4097, "0"])
def test_count_contradictions_survive_rehashed_outer_snapshot(tmp_path, key, value):
    saved, bom = _saved(build(tmp_path))
    saved["shards_counts"][key] = value
    _forged(saved, bom)


@pytest.mark.parametrize("field,value", [
    ("manifest_sha256", "0" * 64), ("lock_sha256", "0" * 64), ("build_sha256", "0" * 64),
    ("selection_sha256", "0" * 64), ("production", False), ("overrides", True), ("schema", True),
    ("registry", "https://github.com/"), ("shards_version", "0.21.0"), ("extra", 0),
])
def test_receipt_contradiction(tmp_path, field, value):
    saved, bom = _saved(build(tmp_path))
    saved["shards_build"][field] = value
    _forged(saved, bom)


@pytest.mark.parametrize("field,value", [
    ("provider", "zig"), ("manifest", "src/shard.lock"), ("manifest_sha256", "a" * 64),
    ("instances", True), ("update", "applied"), ("completeness", "complete"), ("inventory_reasons", []),
    ("shards_build", None), ("input_sha256", "a" * 64),
])
def test_unsupported_project_claims(tmp_path, field, value):
    saved, bom = _saved(build(tmp_path, mode="direct"))
    saved[field] = value
    _forged(saved, bom)


@pytest.mark.parametrize("change", [
    "incoming", "selector", "selector_sha256", "manifest_sha256", "shard", "shard_version", "resolution",
    "foreign", "bad_json", "new_parent", "unknown_parent", "duplicate_parent", "cycle", "self", "kind", "value",
    "edge", "order", "identity", "ref", "properties", "purl", "duplicate", "commit", "retype",
])
def test_rebuild_graph_from_saved_parent_evidence(tmp_path, change):
    saved, bom = _saved(build(tmp_path))
    item, left, right = bom["components"]
    props = {p["name"].split(":")[1]: p for p in item["properties"]}
    if change in props:
        props[change]["value"] = {
            "incoming": "[]", "selector": "branch", "selector_sha256": "f" * 64, "manifest_sha256": "a" * 64,
            "shard": "other", "shard_version": "1.0.1", "resolution": "ref"}[change]
    elif change == "foreign":
        props["shard"]["name"] = "depreach:name"
    elif change == "bad_json":
        props["incoming"]["value"] = "[NaN]"
    elif change == "edge":
        bom["dependencies"][0]["dependsOn"] = []
    elif change == "order":
        bom["components"].reverse()
    elif change == "identity":
        item["name"] = "other"
    elif change == "ref":
        item["bom-ref"] = left["bom-ref"]
    elif change == "properties":
        item["properties"].reverse()
    elif change == "purl":
        item["purl"] = left["purl"]
    elif change == "duplicate":
        bom["components"][1] = item
    elif change == "commit":
        item["version"] = "f" * 40
    elif change == "retype":
        item["type"] = "application"
    elif change == "cycle":
        left["properties"][-1]["value"] = json.dumps([[item["bom-ref"], "version", "1.0.0"]], separators=(",", ":"))
    else:
        entries = json.loads(props["incoming"]["value"])
        if change == "kind":
            entries[0][1] = "tag"
        elif change == "value":
            entries[0][2] = ">= 1.0.1"
        else:
            entries[0][0] = {"new_parent": polyglot._ROOT, "unknown_parent": "absent",
                             "duplicate_parent": entries[1][0], "self": item["bom-ref"]}[change]
        props["incoming"]["value"] = json.dumps(sorted(entries), separators=(",", ":"))
    _forged(saved, bom)


@pytest.mark.parametrize("claim", ["development", "missing", "roots"])
def test_raw_inventory_cannot_record_a_declared_edge(tmp_path, claim):
    saved, bom = _saved(build(tmp_path), raw=True)
    saved["shards_counts"][claim] = 1
    _forged(saved, bom)
