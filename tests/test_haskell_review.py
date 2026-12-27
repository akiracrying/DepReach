"""Bind authored Core calls to each reviewed Cabal installation without running GHC."""
from copy import deepcopy

import pytest

from scripts import cabal_build, haskell_review as review
from tests.haskell_fixtures import APP, PURL, approve, call, function, library, module, prepare, sha
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_PLAN = "inventory/cabal-plan.json"


def _review(root):
    path = root / _PLAN
    out = root / "out"
    selection = cabal_build.Selection(path, root / "cabal.json", out)
    return review.Review(path, root / "calls.json", root / "review.json", out, cabal=selection)


def _attach(check, *, aliases=(), purl=PURL, cve="TEST-1", refs=None):
    _, inventory, paths, _ = check.cabal.scan()
    if refs is None:
        refs = sorted(ref for ref, item in paths.components.items() if item["purl"] == purl)
    rows = [{"purl": purl, "cve": cve, "aliases": list(aliases), "component_refs": refs}]
    stats = check.attach(inventory, rows, paths)
    assert review.selection_sha256(stats) == stats["selection_sha256"]
    assert review.witness_sha256(rows) == stats["witness_sha256"]
    proof = rows[0]["haskell_call_evidence"]
    assert stats["counts"] == {proof["status"]: 1}
    assert stats["runtime_proven"] is proof["runtime_proven"] is False
    return stats, proof


def _change(root, filename, mutate):
    data = read(root / filename)
    mutate(data)
    write(root / filename, data)


def _set_main(root, body):
    _change(root, "calls.json", lambda c: c["modules"][0]["functions"][0].update(body=body))


def _plan(root, mutate):
    _change(root, _PLAN, lambda plan: mutate(plan["install-plan"]))


def _modules(root, mutate):
    _change(root, "calls.json", lambda capture: mutate(capture["modules"]))


def _targets(root, mutate):
    _change(root, "review.json", lambda catalog: mutate(catalog["targets"]))


def test_witness_edges_retain_component_module_and_source_identity(tmp_path):
    prepare(tmp_path)
    check = _review(tmp_path)
    stats, proof = _attach(check, cve="CVE-2099-0111", aliases=["TEST-1"])
    assert _attach(check, cve="CVE-2099-0111", aliases=["TEST-1"]) == (stats, proof)
    assert stats["plan_sha256"] == sha(tmp_path / _PLAN)
    for field, name in (("calls", "calls"), ("cabal_build", "cabal"), ("review", "review")):
        assert stats[field + "_sha256"] == sha(tmp_path / (name + ".json"))
    assert stats["scope"] == review.SCOPE and stats["visited"] == 3 and stats["unmatched_reviews"] == 0
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    witness, = proof["witnesses"]
    assert witness["advisory"] == "TEST-1"
    start, gateway, end = witness["steps"]
    assert stats["entry"] == start and start["unit_id"] == APP and start["component"] == "exe:demo"
    assert start["component_ref"] is None
    assert gateway["unit_id"] == "gateway" and gateway["name"] == "forward" and gateway["component"] == "lib"
    assert end["component_ref"] == witness["component_ref"] == check.refs["codec"]
    modules = {(m["unit_id"], m["module"]): m for m in stats["modules"]}
    for previous, step in zip((None, start, gateway), witness["steps"]):
        owner = modules[step["unit_id"], step["module"]]
        assert owner["source_fingerprint"] == step["source_fingerprint"]
        assert owner["visited_bindings"] == [review.binding(step, previous)]
    assert not proof["reasons"] and stats["status"] == "analyzed"


@pytest.mark.parametrize("case,expected", [
    ("unused", None), ("higher", "higher_order"), ("deferred", "deferred_argument"),
    ("partial", "argument_mismatch"), ("missing", "unresolved_call"),
])
def test_uninvoked_bindings_and_imprecise_calls_never_prove_a_path(tmp_path, case, expected):
    prepare(tmp_path, case)
    stats, proof = _attach(_review(tmp_path))
    assert proof["reasons"] == stats["reasons"] == ([expected] if expected else [])
    assert proof["status"] == ("unknown" if expected else "no_path_found")
    assert proof["is_reachable"] is (None if expected else False)
    assert stats["visited"] == 1 and not proof["witnesses"]


def test_unrelated_advisory_never_borrows_a_target(tmp_path):
    prepare(tmp_path, "unrelated")
    stats, proof = _attach(_review(tmp_path))
    assert proof["status"] == "unsupported" and proof["is_reachable"] is None
    assert not proof["calls_evaluated"] and proof["reasons"] == ["no_reviewed_haskell_target"]
    assert stats["unmatched_reviews"] == 1


@pytest.mark.parametrize("component", ["setup", "test:smoke", "bench:perf", "exe:other", "lib", "lib:internal"])
def test_other_component_cannot_supply_a_missing_direct_edge(tmp_path, component):
    prepare(tmp_path)

    def alternate(units):
        root = units[0]
        root.pop("component-name")
        root["components"] = {component: {"depends": ["codec"]}, "exe:demo": {"depends": root.pop("depends")}}

    _plan(tmp_path, alternate)
    _set_main(tmp_path, call("codec", "Codec", "bad"))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 1 and proof["status"] == "unknown"
    assert proof["reasons"] == ["unverified_dependency"]
    _set_main(tmp_path, call("gateway", "Gateway", "forward"))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 3 and proof["status"] == "reachable"


def test_selected_executable_can_be_beyond_the_shortest_path_display_limit(tmp_path):
    prepare(tmp_path)

    def many_executables(units):
        root = units[0]
        root.pop("component-name")
        root.pop("depends")
        root["components"] = {f"exe:app{i}": {"depends": ["gateway"]} for i in range(10)}
        root["components"]["exe:demo"] = {"depends": ["gateway"]}

    _plan(tmp_path, many_executables)
    approve(tmp_path)
    check = _review(tmp_path)
    _, _, paths, _ = check.cabal.scan()
    display, = paths.path(check.refs["gateway"])["steps"]
    assert display["omitted_cabal_edges"] == 3
    assert "exe:demo" not in {e["component"] for e in display["cabal_edges"]}
    _, proof = _attach(check)
    assert proof["status"] == "reachable"


@pytest.mark.parametrize("kind", ["setup", "test:demo", "bench:demo", "other_executable", "tool", "missing"])
def test_non_library_roots_and_disconnected_targets_are_not_reviewable(tmp_path, kind):
    prepare(tmp_path)

    def change(units):
        root = units[0]
        if kind == "missing":
            root["depends"] = ["base"]
        elif kind == "tool":
            root["exe-depends"], root["depends"] = ["gateway"], ["base"]
            units[1]["component-name"] = "exe:helper"
        elif kind == "other_executable":
            root["component-name"] = "exe:another"
        else:
            root["component-name"] = kind

    _plan(tmp_path, change)
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("selected", [True, False])
def test_aggregate_library_preserves_its_distinct_setup_dependencies(tmp_path, selected):
    prepare(tmp_path, "direct")
    _set_main(tmp_path, call("gateway", "Gateway", "forward"))

    def change(units):
        gateway = units[1]
        gateway.pop("component-name")
        gateway.pop("depends")
        gateway["components"] = {"lib": {"depends": ["codec"] if selected else []}, "setup": {"depends": ["codec"]}}
        units[2]["component-name"] = "lib:core"

    _plan(tmp_path, change)
    approve(tmp_path)
    _, proof = _attach(_review(tmp_path))
    if selected:
        assert [s["component"] for s in proof["witnesses"][0]["steps"]] == ["exe:demo", "lib", "lib:core"]
    else:
        assert proof["status"] == "unknown" and proof["reasons"] == ["unverified_dependency"]


@pytest.mark.parametrize("version,positive,expected", [
    ("1.2.4", False, "no_path_found"), ("1.2.4", True, "reachable"),
    ("1.2.3", False, "unknown"), ("1.2.3", True, "reachable"),
])
def test_same_module_source_and_name_keep_unit_version_and_owner(tmp_path, version, positive, expected):
    prepare(tmp_path)

    def second(units):
        units.append(library("codec-alt", "codec", version))
        units[1]["depends"].append("codec-alt")

    def calls(modules):
        modules.append(dict(modules[-1], unit_id="codec-alt"))
        if not positive:
            modules[1]["functions"][0]["body"]["unit_id"] = "codec-alt"

    _plan(tmp_path, second)
    _modules(tmp_path, calls)
    approve(tmp_path)
    check = _review(tmp_path)
    _, proof = _attach(check)
    assert proof["status"] == expected
    assert proof["reasons"] == (["unreviewed_instances"] if version == "1.2.3" else [])
    if positive:
        assert proof["witnesses"][0]["component_ref"] == check.refs["codec"]
    if version == "1.2.3":
        with pytest.raises(ValueError):
            _attach(check, refs=[check.refs["codec"]])
        _targets(tmp_path, lambda targets: targets.append(dict(targets[0], unit_id="codec-alt")))
        _, complete = _attach(_review(tmp_path))
        assert not complete["reasons"] and complete["status"] == "reachable"
        assert complete["witnesses"][0]["component_ref"] == check.refs["codec" if positive else "codec-alt"]
    else:
        _targets(tmp_path, lambda targets: targets[0].update(unit_id="codec-alt"))
        with pytest.raises(ValueError):
            _review(tmp_path)


@pytest.mark.parametrize("reason", ["control_flow", "unsupported_body", "unsupported_binding"])
def test_target_entry_is_distinct_from_its_own_body(tmp_path, reason):
    prepare(tmp_path)
    gap = {"kind": "gap", "reason": reason}
    _modules(tmp_path, lambda modules: modules[2]["functions"][0].update(body=gap))
    approve(tmp_path)
    if reason == "unsupported_binding":
        with pytest.raises(ValueError):
            _review(tmp_path)
    else:
        stats, proof = _attach(_review(tmp_path))
        assert proof["status"] == "reachable" and proof["reasons"] == [reason] and stats["visited"] == 3


def test_unknown_middle_binding_does_not_count_as_an_invocation(tmp_path):
    prepare(tmp_path)
    _modules(tmp_path, lambda modules: modules[1]["functions"][0].update(
        body={"kind": "gap", "reason": "unsupported_binding"}))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 1 and proof["reasons"] == ["unsupported_binding"]
    assert proof["status"] == "unknown"


@pytest.mark.parametrize("depth", [63, 64, 65, 66])
def test_depth_limit_stops_before_a_longer_path_without_claiming_absence(tmp_path, depth):
    prepare(tmp_path, "direct")

    def chain(modules):
        functions = modules[0]["functions"]
        for index in range(depth - 1):
            functions[-1]["body"] = call(APP, "Main", f"helper{index}")
            functions.append(function(f"helper{index}", call("codec", "Codec", "bad")))

    _modules(tmp_path, chain)
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == min(65, depth + 1)
    if depth <= 64:
        assert len(proof["witnesses"][0]["steps"]) == depth + 1 and not proof["reasons"]
    else:
        assert proof["reasons"] == ["call_depth_limit"] and proof["status"] == "unknown"


def test_same_unit_cross_module_call_and_recursion_stop_at_first_visit(tmp_path):
    prepare(tmp_path)
    _set_main(tmp_path, call(APP, "Internal.Helpers", "start'"))
    _modules(tmp_path, lambda modules: modules.append(module(
        APP, "Internal.Helpers", function("start'", call("gateway", "Gateway", "forward")))))
    _modules(tmp_path, lambda modules: modules[2]["functions"][0].update(body=call("codec", "Codec", "bad")))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 4 and [s["name"] for s in proof["witnesses"][0]["steps"]] == [
        "main", "start'", "forward", "bad"]


def test_first_eight_witnesses_are_bounded_and_excess_is_visible(tmp_path):
    prepare(tmp_path)

    def add_methods(modules):
        functions = modules[2]["functions"]
        for i in range(8):
            functions[-1]["body"] = call("codec", "Codec", f"next{i}")
            functions.append(function(f"next{i}", {"kind": "pure"}))

    _modules(tmp_path, add_methods)
    _targets(tmp_path, lambda rows: rows.extend(dict(rows[0], name=f"next{i}") for i in range(8)))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 11 and len(proof["witnesses"]) == 8
    assert proof["status"] == "reachable" and proof["reasons"] == ["call_witness_limit"]


def test_alias_cannot_select_multiple_review_groups(tmp_path):
    prepare(tmp_path)
    _targets(tmp_path, lambda rows: rows.append(dict(rows[0], advisory="TEST-2")))
    with pytest.raises(ValueError):
        _attach(_review(tmp_path), aliases=["TEST-2"])


@pytest.mark.parametrize("filename", [_PLAN, "cabal.json", "calls.json", "review.json"])
def test_replacement_after_capture_fails_confirmation(tmp_path, filename):
    prepare(tmp_path)
    check = _review(tmp_path)
    path = tmp_path / filename
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        check.confirm()


@pytest.mark.parametrize("filename", [_PLAN, "cabal.json", "calls.json"])
def test_updated_bytes_require_a_fresh_approval(tmp_path, filename):
    prepare(tmp_path)
    path = tmp_path / filename
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("fields", [
    {"name": "Bad"}, {"name": "bad\n"}, {"name": "bad."}, {"name": "bad" * 43},
    {"name": "bád"}, {"module": "Bad.Module"}, {"arity": 65}, {"arity": -1}, {"arity": True},
    {"body": None}, {"body": {}}, {"body": {"kind": "gap", "reason": "invented"}},
    {"body": {"kind": "pure", "reason": ""}}, {"body": {"kind": "gap", "reason": []}},
    {"body": call("codec", "Codec", "bad", False)}, {"body": call("codec", "Codec", "bad", 0)},
    {"body": call("codec", "Codec", "bad", 65)}, {"body": call("codec", "Codec", "bad\n")},
    {"body": call("codec", "Codec.", "bad")}, {"body": call("./codec", "Codec", "bad")},
])
def test_invalid_functions_are_rejected_even_in_dead_methods(tmp_path, fields):
    prepare(tmp_path)
    _modules(tmp_path, lambda modules: modules[1]["functions"][-1].update(fields))
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("fields", [
    {"unit_id": "../other"}, {"unit_id": "unselected"}, {"module": "main"}, {"module": "A..B"},
    {"module": "A" * 193}, {"source_fingerprint": "F" * 32}, {"source_fingerprint": "e" * 31},
    {"source_fingerprint": "a" * 32 + "\n"}, {"entry": 0}, {"entry": True}, {"functions": []},
    {"functions": True}, {"source_file": "Main.hs"},
])
def test_invalid_module_bindings_are_rejected(tmp_path, fields):
    prepare(tmp_path)
    _modules(tmp_path, lambda modules: modules[1].update(fields))
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("fields", [
    {"compiler_id": "ghc-9.10.2"}, {"os": "windows"}, {"arch": "aarch64"},
    {"schema_version": True}, {"format": "depreach.haskell.review"}, {"modules": []}, {"extra": 1},
])
def test_compiler_and_platform_must_match_the_build(tmp_path, fields):
    prepare(tmp_path)
    _change(tmp_path, "calls.json", lambda data: data.update(fields))
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("fields", [
    {"module": "Gateway"}, {"name": "other"}, {"unit_id": "gateway"}, {"arity": 0},
    {"arity": 2}, {"arity": True}, {"advisory": "bad alias"}, {"purl": "pkg:hackage/codec@1.2.3.0"},
])
def test_invalid_reviewed_targets_are_rejected(tmp_path, fields):
    prepare(tmp_path)
    _targets(tmp_path, lambda targets: targets[0].update(fields))
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("fields", [
    {"module": "Gateway"}, {"name": "other"}, {"unit_id": "gateway"}, {"arity": 1},
    {"arity": False}, {"component": "lib"}, {"component": "exe:other"}, {"component": "test:demo"},
])
def test_wrong_entry_component_or_arity_is_rejected(tmp_path, fields):
    prepare(tmp_path)
    _change(tmp_path, "review.json", lambda data: data["entry"].update(fields))
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("case", ["module", "entry", "symbol", "target", "oversize", "many_modules", "many_targets"])
def test_duplicate_declarations_limits_and_unconfirmed_entry_are_rejected(tmp_path, case):
    prepare(tmp_path)
    if case == "module":
        _modules(tmp_path, lambda modules: modules.append(deepcopy(modules[-1])))
    elif case == "entry":
        _modules(tmp_path, lambda modules: modules[0].update(entry=False))
    elif case == "symbol":
        _modules(tmp_path, lambda modules: modules[1]["functions"].append(function("forward", {"kind": "pure"}, 2)))
    elif case == "target":
        _targets(tmp_path, lambda targets: targets.append(deepcopy(targets[0])))
    elif case == "oversize":
        _modules(tmp_path, lambda modules: modules[1].update(
            functions=[function(f"f{i}", {"kind": "pure"}) for i in range(19999)]))
    elif case == "many_modules":
        _modules(tmp_path, lambda modules: modules.extend(
            module(APP, f"M{i}", function("helper", {"kind": "pure"})) for i in range(254)))
    else:
        _targets(tmp_path, lambda targets: targets.extend(
            dict(targets[0], advisory=f"TEST-{i + 2}") for i in range(256)))
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)
