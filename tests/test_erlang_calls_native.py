"""Compile trusted OTP 27 fixtures and compare static evidence without running an application."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_rebar_native import _CODEC, _ERL, _check_privacy, _literal, _prepare as _inventory


pytestmark = pytest.mark.skipif(not _ERL.is_absolute(), reason="requires explicitly provisioned OTP 27")
_SOURCES = {
    "main": """-module(main).
-export([run/0, other/0, dynamic/1, indirect/1, missing/0, hidden/0, local/0, remote/0]).
-export([blocked/0, absent/0, recursive/0, mixed/1, nested/0, external/0]).
run() -> gateway:forward(secret_marker).
other() -> codec:encode(secret_marker, 9).
dynamic(M) -> M:encode(secret_marker).
indirect(F) -> F(secret_marker).
missing() -> absent:forward(secret_marker).
hidden() -> gateway:helper(secret_marker).
local() -> local_forward(prepare()).
remote() -> codec:encode(gateway:forward(secret_marker)).
prepare() -> codec:encode(secret_marker, 9).
local_forward(Value) -> codec:encode(Value).
blocked() -> gateway:helper(a), codec:encode(a).
absent() -> gateway:missing(a), codec:encode(a).
recursive() -> loop(), codec:encode(a).
loop() -> loop().
mixed(X) -> case X of a -> gateway:helper(a); _ -> ok end, codec:encode(a).
nested() -> crash(), codec:encode(a).
crash() -> erlang:exit(stop).
external() -> opaque:forward(a), codec:encode(a).
""",
    "gateway": """-module(gateway).
-export([forward/1]).
forward(Value) -> helper(Value).
helper(Value) -> codec:encode(Value).
""",
    "codec": """-module(codec).
-export([encode/1, encode/2]).
encode(Value) -> Value.
encode(Value, _) -> Value.
""",
}

# Compile and disassemble only the three authored files in a clean directory.
# The VM must never load the resulting application or dependencies.
_PROGRAM = """
"27" = erlang:system_info(otp_release),
lists:foreach(fun(Name) ->
    {ok, Mod, Data} = compile:file(Name ++ ".erl", [binary, deterministic, report_errors, report_warnings]),
    false = code:is_loaded(Mod),
    ok = file:write_file(Name ++ ".beam", Data),
    {beam_file, Mod, _Exports, _, _, Functions} = beam_disasm:file(Data),
    [io:format("~w~n", [{Mod, F, A, Op}]) || {function, F, A, _, Ops} <- Functions, Op <- Ops],
    false = code:is_loaded(Mod)
end, ["main", "gateway", "codec"]),
halt().
"""


def _compile(home):
    for name, body in _SOURCES.items():
        (home / (name + ".erl")).write_text(body, encoding="utf-8", newline="\n")
    env = {"HOME": str(home), "TMPDIR": str(home), "LANG": "C.UTF-8",
           "PATH": os.pathsep.join((str(_ERL.parent), "/usr/bin", "/bin"))}
    if os.name == "nt":
        env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], USERPROFILE=str(home), TEMP=str(home), TMP=str(home))
    result = subprocess.run([_ERL, "-noshell", "-noinput", "-eval", _PROGRAM],
                            cwd=home, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, timeout=60, check=True)
    return result.stdout.decode("utf-8")


@pytest.fixture(scope="module")
def modules(tmp_path_factory):
    home = tmp_path_factory.mktemp("erlang")
    instructions = set(_compile(home).splitlines())
    assert {
        "{main,run,0,{call_ext_only,1,{extfunc,gateway,forward,1}}}",
        "{gateway,forward,1,{call_only,1,{gateway,helper,1}}}",
        "{gateway,helper,1,{call_ext_only,1,{extfunc,codec,encode,1}}}",
        "{main,other,0,{call_ext_only,2,{extfunc,codec,encode,2}}}",
        "{main,dynamic,1,{apply_last,1,0}}",
        "{main,indirect,1,{call_fun,1}}",
        "{main,local,0,{call,0,{main,prepare,0}}}",
        "{main,local,0,{call_last,1,{main,local_forward,1},0}}",
        "{main,remote,0,{call_ext,1,{extfunc,gateway,forward,1}}}",
        "{main,remote,0,{call_ext_last,1,{extfunc,codec,encode,1},0}}",
    } <= instructions
    return {name: (home / (name + ".beam")).read_bytes() for name in _SOURCES}


def _opcode(raw, offset):
    # Offsets use the first instruction after the variable-length Code header.
    start = raw.index(b"Code") + 12
    start += int.from_bytes(raw[start - 4:start], "big")
    return raw[start + offset]


def test_native_local_and_external_calls_keep_their_distinct_sites(modules, offline):
    from scripts import beam_file

    raw = modules["main"]
    functions = beam_file.read(raw).functions
    local = functions["local", 0].calls
    remote = functions["remote", 0].calls
    assert [(c.opcode, c.module, c.function, c.arity) for c in (*local, *remote)] == [
        ("call", "main", "prepare", 0), ("call_last", "main", "local_forward", 1),
        ("call_ext", "gateway", "forward", 1), ("call_ext_last", "codec", "encode", 1),
    ]
    assert [_opcode(raw, c.offset) for c in (*local, *remote)] == [4, 5, 7, 8]


def _prepare(root, modules, entry="run", *, duplicate=False, reviewed=True):
    argv = _inventory(root, _literal())
    build = Path(argv[5])
    receipt = read(build)
    if not duplicate:
        receipt["public_packages"] = [p for p in receipt["public_packages"] if p["app"] in ("local_a", "local_d")]
        receipt["edges"] = [{"from": "local_d", "to": "local_a"}]
        write(build, receipt)
    beams = root / "beams"
    beams.mkdir()
    selected = []
    for name, app in (("main", None), ("gateway", "local_d"), ("codec", "local_a")):
        (beams / (name + ".beam")).write_bytes(modules[name])
        selected.append({"module": name, "app": app, "sha256": sha256(modules[name]).hexdigest()})
    review = write(root / "review.json", {
        "format": "depreach.erlang.review", "schema_version": 1, "otp": 27,
        "lock_sha256": receipt["lock_sha256"], "rebar_build_sha256": sha256(build.read_bytes()).hexdigest(),
        "entry": {"module": "main", "function": entry, "arity": int(entry in ("dynamic", "indirect", "mixed"))},
        "modules": selected,
        "targets": [{"app": "local_a", "purl": _CODEC, "advisory": "TEST-Hex" if reviewed else "TEST-Other",
                     "module": "codec", "function": "encode", "arity": 1}],
    })
    return [*argv[:-2], "--erlang-beams", str(beams), "--erlang-reviewed-targets", str(review),
            "-o", str(root / "out")]


def _scan(root, modules, entry="run", **options):
    argv = _prepare(root, modules, entry, **options)
    out = Path(argv[-1])
    code = ci.main(argv)
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    row, = read(out / "findings.json")
    assert row["purl"] == _CODEC and row["reachability"]["is_reachable"] is None
    proof = row["erlang_call_evidence"]
    assert proof["runtime_proven"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["erlang_call_evidence"] == proof
    _check_privacy(out)
    assert all(b"secret_marker" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    return proof, row, summary["projects"][0]["erlang_calls"]


@pytest.mark.parametrize("duplicate", [False, True])
def test_local_helper_and_external_tail_calls_reach_one_selected_alias(tmp_path, modules, duplicate, offline):
    proof, row, stats = _scan(tmp_path, modules, duplicate=duplicate)
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    assert ("unreviewed_instances" in proof["reasons"]) == duplicate
    assert len(row["component_refs"]) == 1 + duplicate
    path = next(p for p in row["dependency_paths"] if p["rebar_level"] == 1)
    assert path["status"] == "resolved"
    parent, leaf = (step["to"] for step in path["steps"])
    witness, = proof["witnesses"]
    assert witness["component_ref"] == leaf == path["component_ref"]
    assert witness["advisory"] == "TEST-Hex"
    steps = witness["steps"]
    assert [(s["module"], s["function"], s["arity"], s["component_ref"], s["opcode"]) for s in steps] == [
        ("main", "run", 0, None, "call_ext_only"),
        ("gateway", "forward", 1, parent, "call_only"),
        ("gateway", "helper", 1, parent, "call_ext_only"),
        ("codec", "encode", 1, leaf, None),
    ]
    assert [s["offset"] for s in steps] == [13, 10, 23, None]
    for step in steps:
        raw = modules[step["module"]]
        assert step["beam_sha256"] == sha256(raw).hexdigest()
        if step["opcode"]:
            assert _opcode(raw, step["offset"]) == {"call_only": 6, "call_ext_only": 78}[step["opcode"]]
    assert stats["scope"] == "erlang_beam_static_v1" and stats["otp"] == 27
    assert [m["module"] for m in stats["modules"]] == ["codec", "gateway", "main"]


def test_unreviewed_copy_makes_a_negative_inconclusive(tmp_path, modules, offline):
    proof, row, _ = _scan(tmp_path, modules, "other", duplicate=True)
    assert len(row["component_refs"]) == 2
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert proof["reasons"] == ["unreviewed_instances"] and not proof["witnesses"]


@pytest.mark.parametrize("entry,opcodes", [
    ("local", ["call_last", "call_ext_only", None]),
    ("remote", ["call_ext_last", None]),
])
def test_shortest_witness_preserves_the_final_call_site(tmp_path, modules, entry, opcodes, offline):
    proof, _, _ = _scan(tmp_path, modules, entry)
    assert proof["status"] == "reachable"
    witness, = proof["witnesses"]
    steps = witness["steps"]
    assert [step["opcode"] for step in steps] == opcodes
    assert steps[-1]["function"] == "encode" and steps[-1]["arity"] == 1


@pytest.mark.parametrize("entry,status,reason", [
    ("other", "no_path_found", None),
    ("dynamic", "unknown", "dynamic_apply"),
    ("indirect", "unknown", "dynamic_fun"),
    ("missing", "unknown", "unresolved_call"),
    ("hidden", "unknown", "unexported_call"),
    ("blocked", "unknown", "unexported_call"),
    ("absent", "unknown", "unresolved_call"),
    ("recursive", "no_path_found", None),
    ("nested", "unknown", "unresolved_call"),
    ("run", "unsupported", None),
])
def test_disconnected_entry_or_insufficient_evidence(tmp_path, modules, entry, status, reason, offline):
    proof, _, _ = _scan(tmp_path, modules, entry, reviewed=status != "unsupported")
    assert proof["status"] == status and not proof["witnesses"]
    assert proof["is_reachable"] is (False if status == "no_path_found" else None)
    if reason:
        assert reason in proof["reasons"]


@pytest.mark.parametrize("entry,reason", [("mixed", "unexported_call"), ("external", "unresolved_call")])
def test_another_branch_or_an_unknown_module_can_return(tmp_path, modules, entry, reason, offline):
    proof, _, _ = _scan(tmp_path, modules, entry)
    assert proof["status"] == "reachable" and proof["reasons"] == [reason]


@pytest.mark.parametrize("damage", ["hash", "renamed", "alias", "version", "build"])
def test_mismatched_review_rejected_before_lookup(tmp_path, modules, damage, offline, monkeypatch):
    argv = _prepare(tmp_path, modules, duplicate=True)
    path = tmp_path / "review.json"
    review = read(path)
    if damage in ("hash", "renamed"):
        (tmp_path / "beams/codec.beam").write_bytes(modules["gateway"])
        if damage == "renamed":
            review["modules"][2]["sha256"] = sha256(modules["gateway"]).hexdigest()
    elif damage == "alias":
        review["targets"][0]["app"] = "local_b"
    elif damage == "version":
        review["targets"][0]["purl"] = "pkg:hex/public_codec@1.0.0"
    else:
        review["rebar_build_sha256"] = "0" * 64
    write(path, review)

    def unexpected(*args, **kwargs):
        pytest.fail("No lookup for an inconsistent call review")

    monkeypatch.setattr(ci.Advisories, "lookup", unexpected)
    monkeypatch.setattr(ci.Advisories, "prefetch", unexpected)
    assert ci.main(argv) == 4
    summary = read(tmp_path / "out/summary.json")
    assert summary["errors"] and not summary["findings"]
    _check_privacy(tmp_path / "out")
