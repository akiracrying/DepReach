"""Review authored OCaml calls without loading project code or compiler binaries."""
from copy import deepcopy

import pytest

from scripts import ocaml_review as review, opam_build
from tests.ocaml_fixtures import GATEWAY, PURL, approve, call, function, module, prepare, sha
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_SWITCH = "inventory/opam-switch.export"


def _review(root):
    path = root / _SWITCH
    out = root / "out"
    selection = opam_build.Selection(path, root / "opam.json", out)
    return review.Review(path, root / "calls.json", root / "review.json", out, opam=selection)


def _attach(check, *, aliases=(), purl=PURL, cve="TEST-1", refs=None):
    _, inventory, paths, _ = check.opam.scan()
    if refs is None:
        refs = [ref for ref, item in paths.components.items() if item["purl"] == purl]
    rows = [{"purl": purl, "cve": cve, "aliases": list(aliases), "component_refs": refs}]
    stats = check.attach(inventory, rows, paths)
    assert review.selection_sha256(stats) == stats["selection_sha256"]
    assert review.witness_sha256(rows) == stats["witness_sha256"]
    proof = rows[0]["ocaml_call_evidence"]
    assert stats["counts"] == {proof["status"]: 1}
    assert stats["runtime_proven"] is proof["runtime_proven"] is False
    return stats, proof


def _change(root, filename, mutate):
    data = read(root / filename)
    mutate(data)
    write(root / filename, data)


def _substitute(root, filename, before, after):
    path = root / filename
    text = path.read_text(encoding="utf-8")
    assert before in text
    path.write_text(text.replace(before, after), encoding="utf-8")


def _modules(root, mutate):
    _change(root, "calls.json", lambda capture: mutate(capture["modules"]))


def _main(root, body):
    _modules(root, lambda modules: modules[0]["functions"][-1].update(body=body))


@pytest.mark.parametrize("case", ["direct", "transitive"])
def test_witness_preserves_switch_owners_sources_and_incoming_sites(tmp_path, case):
    prepare(tmp_path, case)
    check = _review(tmp_path)
    stats, proof = _attach(check, cve="CVE-2099-0111", aliases=["TEST-1"])
    assert _attach(check, cve="CVE-2099-0111", aliases=["TEST-1"]) == (stats, proof)
    assert stats["switch_sha256"] == sha(tmp_path / _SWITCH)
    for field, name in (("calls", "calls"), ("opam_build", "opam"), ("review", "review")):
        assert stats[field + "_sha256"] == sha(tmp_path / (name + ".json"))
    assert stats["scope"] == review.SCOPE and stats["unmatched_reviews"] == 0
    assert stats["compiler"] == "pkg:opam/ocaml-base-compiler@5.4.1" and stats["ocaml_version"] == "5.4.1"
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    assert not proof["reasons"] and stats["status"] == "analyzed"
    witness, = proof["witnesses"]
    assert witness["advisory"] == "TEST-1"
    assert witness["component_ref"] == check.refs["Codec"]
    steps = witness["steps"]
    assert stats["entry"] == dict(steps[0], call_line=None)
    assert steps[0]["component_ref"] is None
    expected = [("Main", "@init", 0, 2, 2)]
    if case == "transitive":
        expected.append(("Gateway", "forward", 1, 1, 1))
    expected.append(("Codec", "bad", 1, 1, None))
    assert [(s["module"], s["name"], s["arity"], s["line"], s["call_line"]) for s in steps] == expected
    assert stats["visited"] == len(steps)
    assert [m["module"] for m in stats["modules"]] == ["Codec", "Gateway", "Main"]
    assert stats["visit_modules"] == ([2, 1, 0] if case == "transitive" else [2, 0])
    for index, previous, step in zip(stats["visit_modules"], [None, *steps], steps):
        owner = stats["modules"][index]
        for field in ("component_ref", "module", "source_digest", "interface_digest"):
            assert owner[field] == step[field]
        assert owner["visited_bindings"] == [review.binding(step, previous)]
        if previous:
            assert review.binding(step, dict(previous, call_line=11)) != owner["visited_bindings"][0]


@pytest.mark.parametrize("case,expected", [
    ("unused", None), ("higher", "higher_order"), ("deferred", "deferred_argument"),
    ("partial", "partial_application"), ("missing", "unresolved_call"),
])
def test_uninvoked_bindings_and_imprecise_calls_never_prove_a_path(tmp_path, case, expected):
    prepare(tmp_path, case)
    stats, proof = _attach(_review(tmp_path))
    assert proof["reasons"] == stats["reasons"] == ([expected] if expected else [])
    assert proof["status"] == ("unknown" if expected else "no_path_found")
    assert proof["is_reachable"] is (None if expected else False)
    assert stats["visited"] == 1 and not proof["witnesses"]


@pytest.mark.parametrize("case", ["unrelated", "transitive"])
def test_unreviewed_advisory_or_component_cannot_borrow_a_target(tmp_path, case):
    prepare(tmp_path, case)
    stats, proof = _attach(_review(tmp_path), purl=PURL if case == "unrelated" else GATEWAY)
    assert proof["status"] == "unsupported" and proof["is_reachable"] is None
    assert not proof["calls_evaluated"] and proof["reasons"] == ["no_reviewed_ocaml_target"]
    assert stats["unmatched_reviews"] == 1 and stats["status"] == "incomplete"


@pytest.mark.parametrize("outcome", ["pure", "call", "gap"])
def test_local_function_with_the_target_name_is_a_distinct_binding(tmp_path, outcome):
    prepare(tmp_path, "direct")
    body = {"pure": {"kind": "pure"}, "call": call("Codec", "bad"),
            "gap": {"kind": "gap", "reason": "control_flow"}}[outcome]
    _modules(tmp_path, lambda m: m[0]["functions"].insert(0, function("bad", body)))
    _main(tmp_path, call("Main", "bad", line=2))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visit_modules"][:2] == [2, 2]
    assert proof["status"] == {"pure": "no_path_found", "call": "reachable", "gap": "unknown"}[outcome]
    if outcome == "call":
        assert [s["module"] for s in proof["witnesses"][0]["steps"]] == ["Main", "Main", "Codec"]


@pytest.mark.parametrize("reason", ["control_flow", "unsupported_body", "unsupported_binding"])
def test_gaps_matter_only_on_visited_paths(tmp_path, reason):
    prepare(tmp_path)
    _modules(tmp_path, lambda m: m[1]["functions"][0].update(body={"kind": "gap", "reason": reason}))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert proof["status"] == "unknown" and proof["reasons"] == [reason]
    assert stats["visited"] == (1 if reason == "unsupported_binding" else 2)
    _main(tmp_path, {"kind": "pure"})
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert proof["status"] == "no_path_found" and not stats["reasons"]


@pytest.mark.parametrize("unit,name,reason", [
    ("Gateway", "pair", "argument_mismatch"), ("Gateway", "other", "unresolved_call"),
    ("Stdlib", "ignore", "unresolved_call"), ("Codec", "bad", "unverified_dependency"),
])
def test_a_resolved_name_needs_a_full_application_and_an_approved_edge(tmp_path, unit, name, reason):
    prepare(tmp_path)
    _main(tmp_path, call(unit, name, line=2))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 1 and proof["status"] == "unknown" and proof["reasons"] == [reason]


def test_two_switch_roots_do_not_imply_a_library_edge(tmp_path):
    prepare(tmp_path, "direct")
    _main(tmp_path, call("Gateway", "forward", line=2))
    approve(tmp_path)
    assert _attach(_review(tmp_path))[1]["status"] == "reachable"
    _change(tmp_path, "opam.json", lambda build: build.update(edges=[]))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 2 and proof["status"] == "unknown"
    assert proof["reasons"] == ["unverified_dependency"]


def test_same_package_sibling_modules_use_explicit_typed_calls(tmp_path):
    prepare(tmp_path)
    _modules(tmp_path, lambda m: m.append(module("Bridge", function("go", call("Codec", "bad")))))
    _change(tmp_path, "review.json", lambda r: r["owners"].append({"module": "Bridge", "purl": GATEWAY}))
    _modules(tmp_path, lambda m: m[1]["functions"][0].update(body=call("Bridge", "go")))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    _, gateway, bridge, _ = proof["witnesses"][0]["steps"]
    assert gateway["component_ref"] == bridge["component_ref"] and stats["visited"] == 4
    _modules(tmp_path, lambda m: m[-1]["functions"][0].update(body={"kind": "pure"}))
    approve(tmp_path)
    assert _attach(_review(tmp_path))[1]["status"] == "no_path_found"
    _modules(tmp_path, lambda m: m[-1]["functions"][0].update(body=call("Codec", "missing")))
    approve(tmp_path)
    assert _attach(_review(tmp_path))[1]["status"] == "unknown"


@pytest.mark.parametrize("compiler", ["ocaml-system", "ocaml-base-compiler"])
@pytest.mark.parametrize("version", ["5.4.0", "5.4.1"])
def test_compiler_identity_needs_the_selected_provider_and_version(tmp_path, compiler, version):
    prepare(tmp_path, version=version)
    for filename in (_SWITCH, "opam.json", "review.json"):
        _substitute(tmp_path, filename, "ocaml-base-compiler", compiler)
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert stats["compiler"] == f"pkg:opam/{compiler}@{version}" and proof["status"] == "reachable"
    _substitute(tmp_path, _SWITCH, f'compiler: [ "{compiler}.{version}" ]', "compiler: []")
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("case", ["disconnected", "compiler_bridge", "conflict", "unapproved_compiler",
                                  "pinned_owner", "pinned_compiler"])
def test_ineligible_selection_is_rejected_even_with_fresh_approvals(tmp_path, case):
    prepare(tmp_path)
    if case == "disconnected":
        _change(tmp_path, "opam.json", lambda b: b.update(edges=[]))
    elif case == "compiler_bridge":
        _change(tmp_path, "opam.json", lambda b: b.update(edges=[
            {"from": "gateway.2.0", "to": "ocaml-base-compiler.5.4.1"},
            {"from": "ocaml-base-compiler.5.4.1", "to": "codec.1.2.3"}]))
    elif case in ("conflict", "unapproved_compiler"):
        _substitute(tmp_path, _SWITCH, '"ocaml-base-compiler.5.4.1"',
                    '"ocaml-base-compiler.5.4.1" "ocaml-system.5.4.1"')
        if case == "conflict":
            _change(tmp_path, "opam.json", lambda b: b["packages"].append(
                {"name": "ocaml-system", "version": "5.4.1", "opam_sha256": "4" * 64}))
    else:
        pin = "codec" if case == "pinned_owner" else "ocaml-base-compiler"
        with (tmp_path / _SWITCH).open("a", encoding="utf-8") as stream:
            stream.write(f'pinned: [ "{pin}.dev" ]\n')
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


def test_approved_compiler_group_and_unrelated_omission_preserve_valid_calls(tmp_path):
    prepare(tmp_path)
    _substitute(tmp_path, _SWITCH, '"ocaml-base-compiler.5.4.1"',
                '"ocaml-base-compiler.5.4.1" "ocaml-options-vanilla.1"')
    _substitute(tmp_path, _SWITCH, 'installed: [', 'installed: [ "private.1"')
    _change(tmp_path, "opam.json", lambda b: b["packages"].append(
        {"name": "ocaml-options-vanilla", "version": "1", "opam_sha256": "4" * 64}))
    approve(tmp_path)
    check = _review(tmp_path)
    assert check.opam.inventory["opam_counts"]["other"] == 1
    assert _attach(check)[1]["status"] == "reachable"


@pytest.mark.parametrize("change", [
    {"module": "Main"}, {"module": "Other"}, {"name": "other"}, {"name": "Bad"}, {"arity": 2},
    {"arity": True}, {"advisory": "bad alias"}, {"purl": "pkg:opam/codec@1.2.3.0"}, {"purl": GATEWAY},
])
def test_target_requires_a_unique_binding_in_the_exact_approved_component(tmp_path, change):
    prepare(tmp_path)
    _change(tmp_path, "review.json", lambda doc: doc["targets"][0].update(change))
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(entry="Gateway"), lambda r: r.update(schema_version=True), lambda r: r.update(compiler=PURL),
    lambda r: r.update(compiler="pkg:opam/ocaml-base-compiler@5.4.0"), lambda r: r["owners"].pop(),
    lambda r: r["owners"][0].update(module="Codec"), lambda r: r["owners"][0].update(module="Other"),
    lambda r: r["owners"][0].update(module="Main"), lambda r: r["owners"][0].update(purl=r["compiler"]),
    lambda r: r["owners"][0].update(purl="pkg:opam/gateway@2.0.0"), lambda r: r.update(targets=[]),
    lambda r: r["targets"].append(r["targets"][0]), lambda r: r.update(targets=r["targets"] * 257),
])
def test_malformed_review_is_rejected(tmp_path, mutate):
    prepare(tmp_path)
    _change(tmp_path, "review.json", mutate)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("name", ["String", "Stdlib", "Stdlib__List", "CamlinternalFormat", "Obj", "Unix",
                                  "lower", "Other.Inner", "A" * 129])
def test_compiler_modules_and_invalid_names_cannot_acquire_a_library_owner(tmp_path, name):
    prepare(tmp_path)
    _modules(tmp_path, lambda m: m.append(module(name, function("extra", {"kind": "pure"}))))
    _change(tmp_path, "review.json", lambda r: r["owners"].append({"module": name, "purl": GATEWAY}))
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("mutate", [
    lambda m: m.reverse(), lambda m: m[0].update(entry=1), lambda m: m[1].update(entry=True),
    lambda m: m[1].update(source_digest="x" * 32), lambda m: m[1].update(interface_digest="1" * 32),
    lambda m: m[0]["functions"][0].update(name="entry"), lambda m: m[0]["functions"][0].update(arity=False),
    lambda m: m[0]["functions"].append(function("trailing", {"kind": "pure"}, line=3)),
    lambda m: m[1]["functions"][0].update(name="@init"), lambda m: m[1]["functions"][1].update(name="forward"),
    lambda m: m[1]["functions"][0].update(arity=0), lambda m: m[1]["functions"][0].update(arity=65),
    lambda m: m[1]["functions"][1].update(line=True), lambda m: m[1]["functions"][0].update(line=0),
    lambda m: m[1]["functions"][0]["body"].update(line=3), lambda m: m[1]["functions"][1]["body"].update(line=1),
    lambda m: m[1]["functions"][1]["body"].update(interface_digest="2" * 32),
    lambda m: m[0]["functions"][0]["body"].update(line=10_000_001),
    lambda m: m[0]["functions"][0]["body"].update(arguments=True),
    lambda m: m[1]["functions"][1]["body"].pop("interface_digest"),
    lambda m: m[2]["functions"][0].update(body={"kind": "gap", "reason": "unsupported_binding"}),
    lambda m: m[2]["functions"][0].update(body={"kind": "gap", "reason": "argument_mismatch"}),
    lambda m: m[2]["functions"][0].update(body={"kind": "pure", "source": "private"}),
    lambda m: m.append(m[0]), lambda m: m[1].update(functions=[]),
    lambda m: m[1].update(functions=[function(f"f{i}", {"kind": "pure"}) for i in range(19999)]),
])
def test_capture_schema_and_all_imports_are_checked_even_for_dead_code(tmp_path, mutate):
    prepare(tmp_path)
    _modules(tmp_path, mutate)
    approve(tmp_path)
    with pytest.raises(ValueError):
        _review(tmp_path)


@pytest.mark.parametrize("filename", [_SWITCH, "opam.json", "calls.json", "review.json"])
def test_inputs_are_rechecked_before_use_and_on_confirmation(tmp_path, filename):
    prepare(tmp_path)
    check = _review(tmp_path)
    with (tmp_path / filename).open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(ValueError):
        check.confirm()
    if filename != "review.json":
        with pytest.raises(ValueError):
            _review(tmp_path)


def test_same_alias_cannot_select_multiple_reviewed_targets_or_findings(tmp_path):
    prepare(tmp_path)
    check = _review(tmp_path)
    _, inventory, paths, _ = check.opam.scan()
    row = {"purl": PURL, "component_refs": [check.refs["Codec"]], "cve": "TEST-1"}
    with pytest.raises(ValueError):
        check.attach(inventory, [row, dict(row, cve="OTHER-1", aliases=["TEST-1"])], paths)
    _change(tmp_path, "review.json", lambda c: c["targets"].append(dict(c["targets"][0], advisory="OTHER-1")))
    with pytest.raises(ValueError):
        _attach(_review(tmp_path), aliases=["OTHER-1"])


def test_attachment_rechecks_inventory_edges_and_instance_identity(tmp_path):
    prepare(tmp_path)
    check = _review(tmp_path)
    _, inventory, paths, _ = check.opam.scan()
    with pytest.raises(ValueError):
        _attach(check, refs=[check.refs["Gateway"]])
    with pytest.raises(ValueError):
        check.attach(dict(inventory, input_sha256="b" * 64), [], paths)
    paths.parents[check.refs["Codec"]].clear()
    with pytest.raises(ValueError):
        check.attach(inventory, [], paths)


def _chain(root, count):
    functions = [function("bad", {"kind": "pure"})]
    previous = "bad"
    for index in range(count):
        name = f"helper{index}"
        functions.append(function(name, call("Codec", previous)))
        previous = name
    _main(root, call("Codec", previous, line=2))
    _modules(root, lambda m: m[2].update(functions=functions))
    approve(root)


@pytest.mark.parametrize("count", [63, 64])
def test_depth_limit_preserves_unknown_beyond_the_last_eligible_call(tmp_path, count):
    prepare(tmp_path, "direct")
    _chain(tmp_path, count)
    stats, proof = _attach(_review(tmp_path))
    assert stats["visited"] == 65
    if count == 63:
        assert proof["status"] == "reachable" and len(proof["witnesses"][0]["steps"]) == 65
    else:
        assert proof["status"] == "unknown" and proof["reasons"] == ["call_depth_limit"]


def test_a_reached_target_retains_later_gaps_and_bounded_witnesses(tmp_path):
    prepare(tmp_path, "direct")
    _chain(tmp_path, 8)
    _change(tmp_path, "review.json", lambda r: r["targets"].extend(
        dict(r["targets"][0], name=f"helper{i}") for i in range(8)))
    _modules(tmp_path, lambda m: m[2]["functions"][0].update(body={"kind": "gap", "reason": "control_flow"}))
    approve(tmp_path)
    stats, proof = _attach(_review(tmp_path))
    assert proof["status"] == "reachable" and stats["status"] == "incomplete"
    assert proof["reasons"] == ["call_witness_limit", "control_flow"] and len(proof["witnesses"]) == 8
    changed = deepcopy(stats)
    changed["entry"]["line"] += 1
    assert review.selection_sha256(changed) != stats["selection_sha256"]
