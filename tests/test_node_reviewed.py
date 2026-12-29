"""Synthetic, explicitly reviewed targets. No advisory or source is fetched."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import node_reviewed
from scripts.node_entrypoints import entrypoint_report
from scripts.node_reviewed import load_reviewed, reviewed_paths
from scripts.npm_paths import instance_ref
from tests.test_node_entrypoints import engine_for
from tests.test_node_resolution import Fixture, write


OUTER = "node_modules/outer"
INNER = OUTER + "/node_modules/inner"
OTHER = "node_modules/inner"
PURL = "pkg:npm/inner@1.2.3"
APP = "const outer = require('outer'); outer.start();"
FUNCTION = "function run(privateArgument){ return privateArgument; }"
MODULE = "/* π */ " + FUNCTION + " module.exports = {run};"


def digest(text):
    return sha256(text.encode()).hexdigest()


def target(name="run", purl=PURL, **changes):
    function = FUNCTION.replace("run", name)
    module = MODULE.replace("run", name)
    return {
        "advisory": "TEST-1", "purl": purl, "relative_file": "index.js", "qualified_name": name,
        "start_byte": module.encode().index(function.encode()),
        "source_sha256": digest(function), "module_source_sha256": digest(module), **changes,
    }


def catalog(*targets):
    return {
        "schema_version": 1,
        "review": {"basis": "Synthetic fixture source review", "references": ["https://example.invalid/fixture"]},
        "targets": list(targets) or [target()],
    }


def load(root, *targets):
    path = root / "targets.json"
    write(path, catalog(*targets))
    result = load_reviewed(path)
    assert result.sha256 == sha256(path.read_bytes()).hexdigest()
    return result


@pytest.fixture(autouse=True)
def forbid_external(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls or project execution")
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def scan(root, *, version="1.2.3", symbol="run", app=APP):
    fixture = Fixture(root)
    outer = "const inner = require('inner'); function start(){inner." + symbol + "()} module.exports = {start};"
    fixture.package(OUTER, name="outer", files={"index.js": outer})
    for location in (INNER, OTHER):
        fixture.package(location, name="inner", version=version, files={"index.js": MODULE.replace("run", symbol)})
    write(root / "main.cjs", app)
    engine = engine_for(fixture)
    report = entrypoint_report(engine, ["main.cjs"])
    inventory = {
        "tree_complete": True, "input_sha256": digest("inventory"),
        "instances": [{**item, "source_kind": "registry_tarball"} for item in fixture.instances],
    }
    # Test-only capture. Hash the bytes parsed by the regular engine independently
    # of its call records. The CLI additionally checks archive provenance.
    verified = {
        (instance, relative): sha256(engine.resolver.templates[engine.resolver.roots[instance]]
                                    ["contents"][relative]).hexdigest()
        for instance, relative in engine.modules
    }
    report.update(input_sha256=digest("engine"), inventory_sha256=inventory["input_sha256"],
                  _verified_modules=verified)
    finding = {
        "purl": f"pkg:npm/inner@{version}", "installed_version": version, "cve": "CVE-2099-0010",
        "aliases": ["TEST-1"], "component_refs": [instance_ref(INNER)],
        "reachability": {"status": "unsupported", "is_reachable": None},
    }
    return finding, inventory, report


def check(inputs, models, status):
    original = deepcopy(inputs)
    result = reviewed_paths(*inputs, models)
    assert inputs == original
    assert result["status"] == status and result["is_reachable"] is None
    assert result["runtime_proven"] is result["conditions_evaluated"] is False
    assert result["catalog_sha256"] == models.sha256
    if status != "reviewed_static_path":
        assert not result["witnesses"] and result["reasons"]
    serialized = json.dumps(result)
    assert all(value not in serialized for value in ("privateArgument", "example.invalid", "fixture source review"))
    return result


@pytest.mark.parametrize("change,expected", [
    ("advisory", "reviewed_advisory_absent"), ("version", "reviewed_version_unmatched"),
    ("source", "module_capture_mismatch"), ("capture", "verified_capture_unavailable"),
    ("references", "ambiguous_reviewed_reference"), ("limit", "ambiguous_reviewed_reference"), ("control", None),
])
def test_local_selection_reason_preserves_npm_witnesses(tmp_path, change, expected):
    inputs = scan(tmp_path)
    finding, _, report = inputs
    doc = catalog()
    if change == "advisory":
        finding["aliases"] = []
    elif change == "version":
        doc["targets"][0]["purl"] = "pkg:npm/inner@1.2.4"
    elif change == "source":
        doc["targets"][0]["source_sha256"] = "b" * 64
    elif change == "capture":
        report.pop("_verified_modules")
    elif change == "references":
        doc["review"]["references"].append("https://example.invalid/another")
    path = tmp_path / "targets.json"
    write(path, doc)
    models = load_reviewed(path)
    status = ("unsupported" if change in ("advisory", "version") else
              "unknown" if change in ("source", "capture") else "reviewed_static_path")
    finding["reviewed_static_evidence"] = check(inputs, models, status)
    if change == "limit":
        finding["references"] = ["https://example.invalid/fixture"] * 129
    assert "example.invalid" not in repr(models)
    original = deepcopy(finding)
    assert node_reviewed.selection_reason(finding, models) == expected and finding == original
    if status == "unsupported":
        assert finding["reviewed_static_evidence"]["reasons"] == ["no_reviewed_target_for_advisory_version"]


def test_alias_to_exact_nested_copy_and_no_changes_to_the_finding(tmp_path, monkeypatch):
    inputs = scan(tmp_path)
    models = load(tmp_path)
    monkeypatch.setattr(Path, "open", lambda *args, **kwargs: pytest.fail("No file reads after capture"))
    result = check(inputs, models, "reviewed_static_path")
    assert not result["reasons"]
    witness, = result["witnesses"]
    assert witness["advisory"] == "TEST-1" and witness["purl"] == PURL
    assert witness["component_ref"] == instance_ref(INNER)
    assert witness["entry"] == "main.cjs"
    first, last = witness["steps"]
    assert first["caller"]["instance_ref"] == instance_ref("")
    assert first["target"]["instance_ref"] == last["caller"]["instance_ref"] == instance_ref(OUTER)
    assert last["target"]["instance_ref"] == instance_ref(INNER)
    assert last["target"]["qualified_name"] == "run"
    assert last["target"]["source_sha256"] == digest(FUNCTION)
    assert last["target"]["module_source_sha256"] == digest(MODULE)
    last["target"]["qualified_name"] = "mutated"
    assert inputs[-1]["paths"][-1]["steps"][-1]["target"]["qualified_name"] == "run"


def test_identical_source_in_other_installation_cannot_substitute_for_selected_instance(tmp_path):
    finding, inventory, report = scan(tmp_path)
    models = load(tmp_path)
    finding["component_refs"] = [instance_ref(OTHER)]
    check((finding, inventory, report), models, "unknown")
    finding["component_refs"].append(instance_ref(INNER))
    result = check((finding, inventory, report), models, "reviewed_static_path")
    assert [w["component_ref"] for w in result["witnesses"]] == [instance_ref(INNER)]
    assert "reviewed_instance_path_unconfirmed" in result["reasons"]


def test_local_wrapper_is_an_application_step_and_keeps_capture_fingerprints(tmp_path):
    app = "const outer = require('outer'); function begin(){outer.start()} begin();"
    inputs = scan(tmp_path, app=app)
    result = check(inputs, load(tmp_path), "reviewed_static_path")
    assert result["input_sha256"] == digest("engine")
    assert result["inventory_sha256"] == digest("inventory")
    local, middle, leaf = result["witnesses"][0]["steps"]
    assert local["target"]["instance_ref"] == middle["caller"]["instance_ref"] == instance_ref("")
    assert local["target"]["purl"] is None
    assert leaf["target"]["instance_ref"] == instance_ref(INNER)


def test_both_target_instances_have_independent_paths_and_caps_remain_visible(tmp_path, monkeypatch):
    inputs = scan(tmp_path, app=APP + "const inner = require('inner'); inner.run();")
    inputs[0]["component_refs"].append(instance_ref(OTHER))
    models = load(tmp_path)
    full = check(inputs, models, "reviewed_static_path")
    assert {w["component_ref"]: len(w["steps"]) for w in full["witnesses"]} == {
        instance_ref(OTHER): 1, instance_ref(INNER): 2,
    }
    monkeypatch.setattr(node_reviewed, "MAX_WITNESSES", 1)
    partial = check(inputs, models, "reviewed_static_path")
    assert len(partial["witnesses"]) == 1
    assert {"reviewed_instance_path_unconfirmed", "reviewed_evidence_limit"} <= set(partial["reasons"])


def test_reviewer_supplies_each_renamed_version_instead_of_guessing(tmp_path):
    new_purl = "pkg:npm/inner@1.3.0"
    old = target()
    changed = target(name="runNew", purl=new_purl)
    inputs = scan(tmp_path, version="1.3.0", symbol="runNew")
    check(inputs, load(tmp_path, old), "unsupported")
    check(inputs, load(tmp_path, target(purl=new_purl)), "unknown")
    result = check(inputs, load(tmp_path, old, changed), "reviewed_static_path")
    assert result["witnesses"][0]["steps"][-1]["target"]["qualified_name"] == "runNew"


@pytest.mark.parametrize("field,value", [
    ("purl", "pkg:npm/outer@1.2.3"), ("advisory", "TEST-2"), ("purl", "pkg:npm/inner@1.2.4"),
    ("relative_file", "src/index.js"), ("qualified_name", "start"), ("source_sha256", "0" * 64),
    ("module_source_sha256", "a" * 64), ("start_byte", 7),
])
def test_every_target_coordinate_is_required(tmp_path, field, value):
    check(scan(tmp_path), load(tmp_path, target(**{field: value})),
          "unsupported" if field in {"advisory", "purl"} else "unknown")


@pytest.mark.parametrize("app", [
    "const outer = require('outer');", "const outer = require('outer'); function unused(){outer.start()}",
    "const outer = require('outer'); outer[method]();",
])
def test_no_static_witness_never_produces_a_negative_verdict(tmp_path, app):
    check(scan(tmp_path, app=app), load(tmp_path), "unknown")


def test_ambiguous_advisory_alias_rows_and_wrong_component_refs_are_not_joined(tmp_path):
    finding, inventory, report = inputs = scan(tmp_path)
    primary = target(advisory=finding["cve"])
    check(inputs, load(tmp_path, primary), "reviewed_static_path")
    result = check(inputs, load(tmp_path, target(), primary), "unknown")
    assert result["reasons"] == ["ambiguous_reviewed_advisory"]
    for bad in [None, [], [None], [instance_ref(OUTER)], [instance_ref(INNER)] * 2, ["npm-instance:missing"]]:
        finding["component_refs"] = bad
        check(inputs, load(tmp_path), "unknown")


@pytest.mark.parametrize("change", [
    lambda f, i, r: f.update(installed_version="0.9.9"),
    lambda f, i, r: f.update(aliases="TEST-1"),
    lambda f, i, r: i["instances"].append(i["instances"][1]),
    lambda f, i, r: i["instances"][0].update(purl="pkg:npm/other@1.0.0"),
    lambda f, i, r: i["instances"][0].update(source_kind="workspace"),
    lambda f, i, r: i["instances"][1].update(source_location=OTHER),
    lambda f, i, r: i["instances"][1].update(version="1.2.4"),
    lambda f, i, r: r.pop("_verified_modules"),
    lambda f, i, r: r["_verified_modules"].pop(("", "main.cjs")),
    lambda f, i, r: r["_verified_modules"].pop((OUTER, "index.js")),
    lambda f, i, r: r["_verified_modules"].pop((INNER, "index.js")),
    lambda f, i, r: r.update(inventory_sha256="b" * 64),
    lambda f, i, r: r.update(input_sha256=""),
    lambda f, i, r: r.update(resolved=["other.cjs"]),
    lambda f, i, r: r.update(requested=[]),
    lambda f, i, r: r.update(status="reachable"),
    lambda f, i, r: r.update(scope="untrusted"),
    lambda f, i, r: r.update(reasons="incomplete"),
    lambda f, i, r: r.update(truncated=0),
    lambda f, i, r: r.update(paths=[{}] * 101),
    lambda f, i, r: r["counts"].update(paths=False),
])
def test_instance_and_capture_gaps_never_bind(tmp_path, change):
    inputs = scan(tmp_path)
    change(*inputs)
    check(inputs, load(tmp_path), "unknown")


@pytest.mark.parametrize("position,who,field,value", [
    (0, "caller", "instance", OUTER), (0, "caller", "relative_file", "other.js"),
    (0, "caller", "symbol", "entry@0"), (0, "target", "instance", OTHER),
    (0, "target", "purl", PURL), (0, "target", "module_source_sha256", "a" * 64),
    (0, "target", "qualified_name", "run"), (0, "target", "end_byte", 1),
    (0, "target", "symbol", []), (1, "caller", "symbol", "different@42"),
    (1, "caller", "instance", OTHER), (1, "caller", "module_source_sha256", "a" * 64),
    (1, "target", "source_sha256", "b" * 64), (1, "target", "start_byte", False),
    (1, "target", "instance", OTHER), (1, "target", "extra", "privateArgument"),
    (1, None, "start_byte", 0), (1, None, "column", -1), (1, None, "line", True),
    (1, None, "invocation_semantics", "generator_creation"),
])
def test_no_broken_or_extra_step_evidence(tmp_path, position, who, field, value):
    inputs = scan(tmp_path)
    step = inputs[-1]["paths"][-1]["steps"][position]
    container = step[who] if who else step
    container[field] = value
    check(inputs, load(tmp_path), "unknown")


def test_duplicate_witness_is_ambiguous_and_omissions_are_explicit(tmp_path, monkeypatch):
    inputs = scan(tmp_path)
    report = inputs[-1]
    report["truncated"] = True
    models = load(tmp_path)
    result = check(inputs, models, "reviewed_static_path")
    assert "incomplete_static_analysis" in result["reasons"]
    report["paths"].append(deepcopy(report["paths"][-1]))
    report["counts"]["paths"] += 1
    assert "ambiguous_entrypoint_path" in check(inputs, models, "unknown")["reasons"]
    monkeypatch.setattr(node_reviewed, "MAX_EVIDENCE_BYTES", 1)
    assert "reviewed_evidence_limit" in check(inputs, models, "unknown")["reasons"]


@pytest.mark.parametrize("field,value", [
    ("advisory", ""), ("advisory", "../CVE-1"), ("advisory", "TEST-1\n"),
    ("purl", "pkg:pypi/inner@1.2.3"), ("purl", "pkg:npm/inner"), ("purl", "pkg:npm/inner@^1.0"),
    ("purl", "pkg:npm/inner@1.2.3?token=private"), ("purl", "pkg:npm/inner@1.2.3#internal"),
    ("purl", "pkg:npm/inner@1.2.3-beta.01"), ("purl", "pkg:npm/@scope/name@1.0.0"),
    ("relative_file", "../run.js"), ("relative_file", "./run.js"), ("relative_file", "C:/run.js"),
    ("relative_file", "node_modules/pkg/run.js"), ("relative_file", "https://example.invalid/run.js"),
    ("relative_file", "src\\run.cjs"), ("relative_file", "src/file.ts"), ("relative_file", "x%2frun.js"),
    ("qualified_name", "run()"), ("qualified_name", "run.*"), ("qualified_name", ["run"]),
    ("source_sha256", "A" * 64), ("source_sha256", None), ("module_source_sha256", "0" * 63),
    ("start_byte", True), ("start_byte", -1), ("start_byte", 2 ** 32), ("extra", True),
])
def test_reject_invalid_reviewed_annotation(tmp_path, field, value):
    with pytest.raises(ValueError):
        load(tmp_path, target(**{field: value}))


@pytest.mark.parametrize("review", [
    None, [], {}, {"basis": "source review"}, {"basis": "review", "references": []},
    {"basis": " ", "references": ["https://example.invalid"]},
    {"basis": "private", "references": ["https://user:token@example.invalid"]},
    {"basis": "check", "references": ["https://example.invalid:bad/path"]},
    {"basis": "check", "references": ["http://example.invalid"]},
    {"basis": "check", "references": ["file://local"]},
    {"basis": "check", "references": ["https://example.invalid"] * 2},
    {"basis": "check", "references": ["https://example.invalid"], "extra": 1},
    {"basis": "check", "references": ["https://example.invalid/" + "x" * 1024]},
    {"basis": "check", "references": [f"https://example.invalid/{n}" for n in range(9)]},
])
def test_provenance_schema_is_required_but_never_dereferenced(tmp_path, review):
    path = tmp_path / "input.json"
    write(path, {**catalog(), "review": review})
    with pytest.raises(ValueError):
        load_reviewed(path)


def test_catalog_is_bounded_strict_and_conflict_free(tmp_path, monkeypatch):
    path = tmp_path / "input.json"
    for data in [
        {**catalog(), "schema_version": True}, {**catalog(), "targets": []}, {**catalog(), "extra": 1},
        catalog(target(), target()), catalog(target(), target(source_sha256="a" * 64)),
        catalog(target(), target(module_source_sha256="a" * 64, start_byte=0)),
        '{"schema_version":1,"schema_version":1}', '{"key":NaN}', "[" * 2000 + "]" * 2000,
    ]:
        write(path, data)
        with pytest.raises(ValueError):
            load_reviewed(path)
    scoped = target(purl="pkg:npm/%40team/inner@1.2.3")
    assert len(load(tmp_path, target(), scoped).targets) == 2
    monkeypatch.setattr(node_reviewed, "MAX_TARGETS", 1)
    with pytest.raises(ValueError):
        load(tmp_path, target(), scoped)
    monkeypatch.setattr(node_reviewed, "MAX_BYTES", 12)
    with pytest.raises(ValueError):
        load(tmp_path)


def test_linked_catalog_rejected_before_open(tmp_path, monkeypatch):
    original = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda p: SimpleNamespace(st_mode=stat.S_IFLNK) if p == tmp_path else original(p))
    with pytest.raises(ValueError, match="Linked"):
        load_reviewed(tmp_path / "input.json")
