"""Verify exact Gleam project bindings and projections using authored offline inputs."""
from contextlib import contextmanager
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from scripts import gleam_build, polyglot, snapshot_graph


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _files(tmp_path, *, omit=(), extra=False):
    directory = tmp_path / "source"
    directory.mkdir()
    project = directory / "gleam.toml"
    lock = directory / "manifest.toml"
    approval = tmp_path / "approved.json"
    project.write_bytes(b'name = "app"\nversion = "1.0.0"\n[dependencies]\nleft = "~> 1.0"\n'
                        b'[dev_dependencies]\nright = ">= 1.2.0 and < 2.0.0"\n')
    packages, lines = [], ["packages = ["]
    for name in ("right", "leaf", "left"):
        digest = _digest(name.encode())
        children = [] if name == "leaf" else ["leaf"]
        if extra and name == "left":
            children.append("missing")
        lines.append('  { name = "' + name + '", version = "1.2.3", build_tools = ["gleam"], requirements = '
                     + json.dumps(children) + ', source = "hex", outer_checksum = "' + digest.upper() + '" },')
        if name not in omit:
            packages.append({"name": name, "version": "1.2.3", "outer_sha256": digest})
    lines.extend(["]", "[requirements]", 'left = { version = "~> 1.0" }',
                  'right = { version = ">= 1.2.0 and < 2.0.0" }', ""])
    lock.write_bytes("\r\n".join(lines).encode())
    receipt = {"schema": 1, "registry": "https://hex.pm", "manifest_sha256": _digest(lock.read_bytes()),
               "project_sha256": _digest(project.read_bytes()), "packages": packages}
    approval.write_bytes(json.dumps(receipt).encode())
    return SimpleNamespace(project=project, lock=lock, approval=approval, output=tmp_path / "out", receipt=receipt)


def _select(files):
    return gleam_build.Selection(files.lock, files.approval, files.output)


def _saved(inventory, build):
    saved = {"manifest": "manifest.toml", "provider": "gleam", "instances": inventory["gleam_counts"]["approved"],
             "input_sha256": inventory["input_sha256"], "manifest_sha256": inventory.get("manifest_sha256"),
             "gleam_counts": inventory["gleam_counts"], "gleam_graph_sha256": inventory["gleam_graph_sha256"],
             "completeness": inventory["completeness"], "inventory_reasons": inventory["reasons"],
             "update": "not_requested"}
    if build is not None:
        saved["gleam_build"] = build
    return saved


def _rehash(saved, bom):
    saved["gleam_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["gleam_counts"], saved["inventory_reasons"], saved.get("gleam_build"))


def test_two_scopes_link_to_one_reviewed_hex_release(tmp_path):
    files = _files(tmp_path)
    selected = _select(files)
    bom, inventory, paths, evidence = selected.scan()
    assert evidence is None and inventory["completeness"] == "partial"
    assert inventory["gleam_counts"] == {"entries": 3, "approved": 3, "other": 0, "edges": 2, "missing_edges": 0,
                                         "main_roots": 1, "dev_roots": 1, "missing_roots": 0, "unrooted": 0}
    leaf, left, right = bom["components"]
    assert [gleam_build.package(row).name for row in bom["components"]] == ["leaf", "left", "right"]
    assert selected.build == {
        "schema": 1, "registry": "https://hex.pm", "manifest_sha256": _digest(files.lock.read_bytes()),
        "project_sha256": _digest(files.project.read_bytes()), "build_sha256": _digest(files.approval.read_bytes()),
        "roots": {"main": [left["bom-ref"]], "dev": [right["bom-ref"]]},
    }
    assert inventory["manifest_sha256"] == selected.build["project_sha256"]
    assert gleam_build.details(leaf) == {"scope": "both", "outer_sha256": _digest(b"leaf")}
    assert gleam_build.details(left)["scope"] == "main" and gleam_build.details(right)["scope"] == "dev"
    path = paths.path(leaf["bom-ref"])
    assert path["status"] == "resolved" and path["steps"][-1]["alternate_parents"] == [right["bom-ref"]]
    gleam_build.validate_saved(_saved(inventory, selected.build), bom, True)


@pytest.mark.parametrize("omit,scope,missing,roots", [
    ((), "both", 1, 0), (("right",), "main", 1, 1),
    (("left",), "dev", 0, 1), (("left", "right"), "unknown", 0, 2), (("leaf",), None, 3, 0),
])
def test_partial_approval_never_reconstructs_unselected_paths(tmp_path, omit, scope, missing, roots):
    selected = _select(_files(tmp_path, omit=omit, extra=True))
    bom, inventory, paths, _ = selected.scan()
    counts = inventory["gleam_counts"]
    assert counts["missing_edges"] == missing and counts["missing_roots"] == roots
    assert counts["unrooted"] == int(scope == "unknown") and counts["other"] == len(omit)
    assert all(row["name"] not in omit for row in bom["components"])
    if scope:
        leaf = bom["components"][0]
        assert gleam_build.details(leaf)["scope"] == scope
        path = paths.path(leaf["bom-ref"])
        assert path["status"] == ("unknown" if scope == "unknown" else "resolved")
    gleam_build.validate_saved(_saved(inventory, selected.build), bom, True)


@pytest.mark.parametrize("dev", [True, False])
def test_unapproved_inventory_replays_counts_without_disclosing_names(tmp_path, dev):
    files = _files(tmp_path)
    raw = files.lock.read_bytes()
    bom, inventory, build = gleam_build.project(
        polyglot._Inventory("gleam", dev), polyglot.tomllib.loads(raw.decode()), raw)
    assert build is None and inventory["gleam_counts"]["other"] == 3 and not bom["components"]
    saved = _saved(inventory, build)
    saved["manifest"] = "nested/manifest.toml"
    assert "leaf" not in json.dumps([saved, bom])
    gleam_build.validate_saved(saved, bom, dev)
    saved["gleam_counts"]["missing_roots"] = 1
    _rehash(saved, bom)
    with pytest.raises(ValueError):
        gleam_build.validate_saved(saved, bom, dev)


@pytest.mark.parametrize("field,value", [
    ("schema", True), ("schema", 1.0), ("schema", 2), ("registry", "https://private.invalid"),
    ("manifest_sha256", "0" * 64), ("project_sha256", "0" * 64), ("extra", None),
    ("packages", []), ("packages", None), ("packages", {}), ("packages", [None] * 10_001),
], ids=["bool", "float", "schema", "private", "lock", "project", "extra", "empty", "null", "map", "limit"])
def test_approval_is_an_exact_independent_receipt(tmp_path, field, value):
    files = _files(tmp_path)
    files.approval.write_bytes(json.dumps({**files.receipt, field: value}).encode())
    with pytest.raises(ValueError):
        _select(files)


@pytest.mark.parametrize("field", ["approval", "lock", "project"])
@pytest.mark.parametrize("when", ["before", "after"])
def test_drift_rejected_before_use(tmp_path, field, when):
    files = _files(tmp_path)
    selected = _select(files)
    path = getattr(files, field)
    path.write_bytes(path.read_bytes() + (b"{}" if field == "approval" else b"\n"))
    with pytest.raises(ValueError):
        _select(files) if when == "before" else selected.scan()


@pytest.mark.parametrize("field", ["approval", "lock", "project"])
def test_same_size_edit_with_restored_mtime_cannot_reuse_selection(tmp_path, field):
    files = _files(tmp_path)
    selected = _select(files)
    path = getattr(files, field)
    stamp = path.stat()
    before = path.read_bytes()
    after = before.replace(b"left", b"west")
    assert before != after and len(before) == len(after)
    path.write_bytes(after)
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    with pytest.raises(ValueError):
        selected.scan()


@pytest.mark.parametrize("field", ["lock", "project"])
@pytest.mark.parametrize("case", ["missing", "alternate", "mixed", "recursion", "encoding", "duplicate"])
def test_ambiguous_or_malformed_project_files_rejected(tmp_path, field, case):
    files = _files(tmp_path)
    path = getattr(files, field)
    if case == "missing":
        path.unlink()
    elif case in ("alternate", "mixed"):
        other = path.with_name(path.name.capitalize())
        path.rename(path.with_suffix(".tmp")).rename(other)
        if case == "mixed":
            path.write_bytes(other.read_bytes())
    else:
        path.write_bytes({"recursion": b"x=" + b"[" * 5000, "encoding": b"\xff", "duplicate": b"x=1\nx=2"}[case])
    with pytest.raises(ValueError):
        _select(files)


@pytest.mark.parametrize("name", ["Manifest.toml", "gleaM.toml", "manifest.toml", "gleam.toml"])
def test_second_spelling_after_capture_rejected_even_on_windows(tmp_path, monkeypatch, name):
    selected = _select(_files(tmp_path))

    @contextmanager
    def entries(root):
        with os.scandir(root) as files:
            yield [*files, SimpleNamespace(name=name)]

    monkeypatch.setattr(gleam_build, "os", SimpleNamespace(scandir=entries))
    with pytest.raises(ValueError):
        selected.scan()


def test_windows_alias_must_never_select_a_julia_filename(tmp_path):
    files = _files(tmp_path)
    files.lock = files.lock.with_name("Manifest.toml")
    with pytest.raises(ValueError):
        _select(files)


@pytest.mark.parametrize("location", ["source", "out"])
def test_approval_must_be_external(tmp_path, location):
    files = _files(tmp_path)
    path = tmp_path / location / "receipt.json"
    path.parent.mkdir(exist_ok=True)
    files.approval = files.approval.rename(path)
    with pytest.raises(ValueError):
        _select(files)


@pytest.mark.parametrize("field", ["approval", "project", "lock"])
def test_multiple_hardlink_names_rejected(tmp_path, monkeypatch, field):
    files = _files(tmp_path)
    target = getattr(files, field)
    try:
        (tmp_path / "alias").hardlink_to(target)
    except OSError:
        # Some Windows runners prohibit link creation. Simulate the same file metadata there.
        original = type(target).lstat

        def linked(path):
            info = original(path)
            if path != target:
                return info
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=2)

        monkeypatch.setattr(type(target), "lstat", linked)
    with pytest.raises(ValueError):
        _select(files)


@pytest.fixture
def report(tmp_path):
    selected = _select(_files(tmp_path))
    return _saved(selected.inventory, selected.build), selected.bom


def _reject(saved, bom, *, include_dev=True):
    _rehash(saved, bom)
    with pytest.raises(ValueError):
        gleam_build.validate_saved(saved, bom, include_dev)


@pytest.mark.parametrize("section,changes", [
    ("project", {"manifest": "Manifest.toml"}), ("project", {"manifest": "app/manifest.toml"}),
    ("project", {"provider": "hex"}), ("project", {"update": "proposed"}),
    ("project", {"completeness": "complete"}), ("project", {"instances": 2}),
    ("project", {"instances": True}), ("project", {"inventory_reasons": []}),
    ("bom", {"version": True}), ("counts", {"private": 1}), ("counts", {"main_roots": True}),
    ("counts", {"other": -1, "entries": 2}), ("counts", {"entries": 10_001, "other": 9_998}),
    ("counts", {"missing_edges": 49_997}), ("counts", {"missing_roots": 9_999}),
    ("counts", {"approved": 1}), ("counts", {"edges": 1}), ("counts", {"missing_edges": 1}),
    ("counts", {"unrooted": 1}), ("counts", {"main_roots": 0}),
    ("build", {"project_sha256": "1" * 64}), ("build", {"manifest_sha256": "1" * 64}),
    ("build", {"build_sha256": "A" * 64}), ("build", {"registry": "hex"}),
    ("build", {"schema": True}), ("build", {"unreviewed": True}),
    ("roots", {"test": []}), ("roots", {"main": ["depreach:gleam:4"]}),
    ("leaf", {"name": "other"}), ("leaf", {"purl": "pkg:hex/leaf@1.2.3?repository_url=private"}),
    ("leaf", {"version": "1.2.4"}), ("leaf", {"version": "1.2.3-beta", "purl": "pkg:hex/leaf@1.2.3-beta"}),
    ("leaf", {"bom-ref": "depreach:hex:1"}), ("outer", {"extra": True}),
    ("outer", {"name": "depreach:inner_sha256"}), ("outer", {"value": _digest(b"left")}),
    ("outer", {"value": _digest(b"leaf").upper()}), ("scope", {"value": "dev"}),
])
def test_rehashed_report_requires_canonical_fields(report, section, changes):
    saved, bom = report
    build, leaf = saved["gleam_build"], bom["components"][0]
    outer, scope = leaf["properties"]
    sections = {"project": saved, "bom": bom, "counts": saved["gleam_counts"], "build": build,
                "roots": build["roots"], "leaf": leaf, "outer": outer, "scope": scope}
    sections[section].update(changes)
    _reject(saved, bom)


@pytest.mark.parametrize("issue", ["duplicate", "shared", "swapped", "empty"])
def test_root_roles_rechecked_after_rehash(report, issue):
    saved, bom = report
    roots = saved["gleam_build"]["roots"]
    if issue == "duplicate":
        roots["main"] *= 2
        saved["gleam_counts"]["main_roots"] += 1
    elif issue == "shared":
        roots["main"] = roots["dev"]
    elif issue == "swapped":
        roots["main"], roots["dev"] = roots["dev"], roots["main"]
    else:
        roots["main"] = []
        saved["gleam_counts"]["main_roots"] = 0
    _reject(saved, bom)


@pytest.mark.parametrize("issue", ["lost_edge", "cycle", "self", "unknown_child", "root_edge",
                                    "property_order", "component_order"])
def test_recompute_graph_and_scopes_even_when_link_count_matches(report, issue):
    saved, bom = report
    leaf, left, right = bom["components"]
    links = {e["ref"]: e["dependsOn"] for e in bom["dependencies"]}
    if issue == "lost_edge":
        bom["dependencies"] = [e for e in bom["dependencies"] if e["ref"] != left["bom-ref"]]
        saved["gleam_counts"]["edges"] -= 1
    elif issue == "cycle":
        links[left["bom-ref"]][0] = right["bom-ref"]
        links[right["bom-ref"]][0] = left["bom-ref"]
    elif issue == "self":
        links[left["bom-ref"]][0] = left["bom-ref"]
    elif issue == "unknown_child":
        links[right["bom-ref"]][0] = "depreach:gleam:4"
    elif issue == "root_edge":
        links[polyglot._ROOT].pop()
    elif issue == "property_order":
        leaf["properties"].reverse()
    else:
        bom["components"].reverse()
    _reject(saved, bom)


def test_no_approved_components_without_the_original_build(report):
    saved, bom = report
    saved.pop("gleam_build")
    _reject(saved, bom)


def test_approved_scope_cannot_be_replayed_as_filtered(report):
    _reject(*report, include_dev=False)


def test_replay_checks_original_graph_digest(report):
    saved, bom = report
    saved["gleam_graph_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        gleam_build.validate_saved(saved, bom, True)
