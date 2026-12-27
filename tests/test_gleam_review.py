"""Use authored BEAM instructions to separate owner transitions from installed package paths."""
from pathlib import Path

import pytest

from scripts import erlang_review, gleam_build
from tests.gleam_calls_example import prepare
from tests.gleam_fixtures import PURL, prepare as inventory
from tests.test_ci import read, write
from tests.test_ci_erlang_calls import _beam, _digest


def _review(tmp_path, *, graph="shared", edit=None):
    prepare(tmp_path)
    review = tmp_path / "review.json"
    doc = read(review)
    graph_dir = tmp_path / "graph"
    lock = Path(inventory(graph_dir, graph)[0]) / "manifest.toml"
    approval = graph_dir / "approval.json"
    doc["lock_sha256"] = _digest(lock)
    doc["gleam_build_sha256"] = _digest(approval)
    if edit:
        edit(doc)
    write(review, doc)
    output = tmp_path / "out"
    selection = gleam_build.Selection(lock, approval, output)
    return erlang_review.Review(lock, tmp_path / "modules", review, output, gleam=selection)


def _replace(tmp_path, item, function, **kwargs):
    path = tmp_path / "modules" / (item["module"] + ".beam")
    path.write_bytes(_beam(item["module"], function, **kwargs))
    item["sha256"] = _digest(path)


def _proof(review):
    _, inv, paths, _ = review.selection.scan()
    row = {"purl": PURL, "component_refs": [review.selection.aliases["codec"]], "cve": "TEST-1"}
    stats = review.attach(inv, [row], paths)
    assert stats["witness_sha256"] == erlang_review.witness_sha256([row], gleam=True)
    assert stats["lock_sha256"] == inv["input_sha256"]
    assert stats["gleam_build_sha256"] == review.selection.build["build_sha256"]
    return row["gleam_call_evidence"]


@pytest.mark.parametrize("module", [
    "app", "codec@decoder", "abc_0@v1@helper", "abc@" + "a" * 246,
])
def test_gleam_module_identity(module):
    assert erlang_review.valid_module(module, gleam=True)


@pytest.mark.parametrize("module", [
    "app@A", "A", "@app", "app@", "app@@gateway", "app@_private", "gateway@0", "client/decoder",
    "a.b", "../a", "erlang", "lpt2", "con", "aux", "a" * 251, None, 1, [], {},
])
def test_never_use_unapproved_path_or_erlang_identity(module):
    assert not erlang_review.valid_module(module, gleam=True)


@pytest.mark.parametrize("function", [
    "module_info", "behaviour_info", "a@run", "aB", "A", "a?", "do!", "_helper", "a" * 256, [], {}, 0, None,
])
def test_function_subset_excludes_generated_metadata_and_other_languages(function):
    with pytest.raises(ValueError):
        erlang_review.identity({"module": "gateway", "function": function, "arity": 0}, gleam=True)


@pytest.mark.parametrize("graph", ["unknown", "dev", "excluded", "private"])
def test_nonproduction_owner_or_unclosed_selection_rejected(tmp_path, graph):
    with pytest.raises(ValueError, match="Invalid reviewed build input"):
        _review(tmp_path, graph=graph)


def test_approved_javascript_project_cannot_reuse_erlang_review(tmp_path):
    def edit(doc):
        project = tmp_path / "graph" / "inventory" / "gleam.toml"
        project.write_bytes(b'target = "javascript"\n' + project.read_bytes())
        path = tmp_path / "graph" / "approval.json"
        receipt = read(path)
        receipt["project_sha256"] = _digest(project)
        doc["gleam_build_sha256"] = _digest(write(path, receipt))

    with pytest.raises(ValueError, match="Invalid reviewed build input"):
        _review(tmp_path, edit=edit)


def test_first_party_helpers_can_call_production_roots(tmp_path):
    def edit(doc):
        helper = {"app": None, "module": "app@helper"}
        _replace(tmp_path, doc["modules"][0], "main", remote=("app@helper", "forward"))
        _replace(tmp_path, helper, "forward", remote=("gateway", "pass"))
        doc["modules"].append(helper)

    proof = _proof(_review(tmp_path, edit=edit))
    assert proof["status"] == "reachable"
    witness, = proof["witnesses"]
    assert [s["module"] for s in witness["steps"]] == ["app", "app@helper", "gateway", "codec@decoder"]
    assert [s["component_ref"] for s in witness["steps"][:2]] == [None, None]


@pytest.mark.parametrize("graph,status", [("shared", "unknown"), ("main", "unknown"), ("direct", "reachable")])
def test_production_root_is_required_for_first_party_calls(tmp_path, graph, status):
    def edit(doc):
        _replace(tmp_path, doc["modules"][0], "main", remote=("codec@decoder", "read"))

    proof = _proof(_review(tmp_path, edit=edit, graph=graph))
    assert proof["status"] == status
    if status == "unknown":
        assert proof["reasons"] == ["unapproved_dependency_call"]
        assert proof["is_reachable"] is None and proof["witnesses"] == []
    else:
        witness, = proof["witnesses"]
        assert [step["module"] for step in witness["steps"]] == ["app", "codec@decoder"]


@pytest.mark.parametrize("owner", ["gateway", "codec", None])
def test_same_package_helpers_allowed_but_libraries_cannot_call_project(tmp_path, owner):
    def edit(doc):
        helper = {"app": owner, "module": "helper"}
        _replace(tmp_path, doc["modules"][1], "pass", remote=("helper", "forward"))
        _replace(tmp_path, helper, "forward", remote=("codec@decoder", "read"))
        doc["modules"].append(helper)

    review = _review(tmp_path, edit=edit)
    proof = _proof(review)
    if owner is None:
        assert proof["status"] == "unknown" and proof["reasons"] == ["unapproved_dependency_call"]
        assert ("helper", "forward", 0) not in review.previous
    else:
        assert proof["status"] == "reachable"
        witness, = proof["witnesses"]
        assert [s["component_ref"] for s in witness["steps"]] == [
            review.selection.aliases.get(app) for app in (None, "gateway", owner, "codec")]


def test_reverse_package_edge_is_unknown_even_if_both_are_roots(tmp_path):
    def edit(doc):
        helper = {"app": "codec", "module": "helper"}
        _replace(tmp_path, doc["modules"][0], "main", remote=("helper", "forward"))
        _replace(tmp_path, helper, "forward", remote=("gateway", "pass"))
        doc["modules"].append(helper)

    proof = _proof(_review(tmp_path, edit=edit, graph="direct"))
    assert proof["status"] == "unknown" and proof["reasons"] == ["unapproved_dependency_call"]


@pytest.mark.parametrize("function", ["pass@1", "module_info", "readData", "behaviour_info"])
def test_generated_helper_cannot_extend_a_reviewed_path(tmp_path, function):
    def edit(doc):
        _replace(tmp_path, doc["modules"][0], "main", remote=("gateway", function))
        _replace(tmp_path, doc["modules"][1], function, remote=("codec@decoder", "read"))

    proof = _proof(_review(tmp_path, edit=edit))
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert proof["reasons"] == ["generated_function"] and proof["witnesses"] == []


@pytest.mark.parametrize("damage", ["entry", "arity", "private", "dev", "target_owner", "backend",
                                    "compiler", "format", "schema", "otp", "target_module"])
def test_review_rejects_mismatched_entry_owner_and_compiler(tmp_path, damage):
    def edit(doc):
        entry = doc["modules"][0]
        if damage == "entry":
            doc["entry"]["function"] = "run"
            _replace(tmp_path, entry, "run")
        elif damage == "arity":
            doc["entry"]["arity"] = 2
            _replace(tmp_path, entry, "main", dynamic=True)
        elif damage == "private":
            _replace(tmp_path, entry, "main", exported=False)
        elif damage == "dev":
            doc["modules"][1]["app"] = "testkit"
        elif damage == "target_owner":
            doc["targets"][0]["app"] = "gateway"
        elif damage == "backend":
            doc["backend"] = "javascript"
        elif damage == "compiler":
            doc["gleam_version"] = "1.20.0"
        elif damage == "format":
            doc["format"] = "depreach.erlang.review"
        elif damage == "schema":
            doc["schema_version"] = True
        elif damage == "otp":
            doc["otp"] = 26
        else:
            doc["targets"][0]["module"] = "codec"

    with pytest.raises(ValueError, match="Invalid reviewed build input"):
        _review(tmp_path, edit=edit)


@pytest.mark.parametrize("name", ["modules/app.beam", "modules/codec@decoder.beam", "review.json",
                                  "graph/approval.json", "graph/inventory/gleam.toml",
                                  "graph/inventory/manifest.toml"])
def test_confirm_rechecks_every_approved_input_after_reading(tmp_path, name):
    review = _review(tmp_path)
    path = tmp_path / name
    raw = path.read_bytes()
    path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    with pytest.raises(ValueError):
        review.confirm()
