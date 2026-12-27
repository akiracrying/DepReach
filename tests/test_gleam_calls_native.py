"""Compare approved Gleam calls with OTP 27 disassembly of authored, unexecuted fixtures."""
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci
from tests.gleam_fixtures import PURL, digest, prepare as inventory
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_gleam_native import _GLEAM, _run
from tests.test_rebar_native import _ERL


pytestmark = pytest.mark.skipif(not (_GLEAM.is_absolute() and _ERL.is_absolute()),
                                reason="requires explicitly provisioned Gleam 1.19.2 and OTP 27")
_LEAF = "codec@decoder"
_SOURCES = {
    "codec": {"codec/decoder": "pub fn read(x: Int) { x }\npub fn spare(x: Int) { x }"},
    "gateway": {"gateway": """import codec/decoder
pub fn pass(x: Int) { decoder.read(x) }
pub fn invoke(x: Int, f: fn(Int) -> Int) { f(x) }""",
                "gateway/bridge": "import gateway\npub fn send(x: Int) { gateway.pass(x) }"},
    "private_service": {
        "app": "import gateway\npub fn main() { gateway.pass(4) }",
        "nested": "import gateway/bridge\npub fn main() { bridge.send(3) }",
        "aliased": "import gateway.{pass as run}\npub fn main() { run(42) }",
        "unused": "import gateway\npub fn spare() { gateway.pass(2) }\npub fn main() { 1 }",
        "indirect": "import gateway\npub fn main() { gateway.invoke(1, gateway.pass) }",
        "missing": '@external(erlang, "unknown_ffi", "go")\nfn call(x: Int) -> Int\npub fn main() { call(1) }',
        "shortcut": '@external(erlang, "codec@decoder", "read")\nfn call(x: Int) -> Int\npub fn main() { call(1) }',
    },
}

# Each module has at most one external tail call with small operands. Use
# the OTP import table and Code chunk to find that instruction independently.
_DISASSEMBLE = """
"27" = erlang:system_info(otp_release),
lists:foreach(fun(File) ->
    {ok, Data} = file:read_file(File),
    {beam_file, Mod, _, _, _, Functions} = beam_disasm:file(Data),
    false = code:is_loaded(Mod),
    {ok, {Mod, [{indexed_imports, Imports}, {"Code", Chunk}]}} = beam_lib:chunks(Data, [indexed_imports, "Code"]),
    <<Size:32, _:Size/binary, Body/binary>> = Chunk,
    [case Op of
        {call_ext_only,N,{extfunc,T,Name,N}} ->
            [Index] = [I-1 || {I,M,Fx,Ax} <- Imports, {M,Fx,Ax} =:= {T,Name,N}],
            true = N < 16 andalso Index < 16,
            [{Offset,3}] = binary:matches(Body, <<78,N:4,0:4,Index:4,0:4>>),
            io:format("~w|~w|~w|~w|~w|~w|~w~n", [Mod,F,A,T,Name,N,Offset]);
        {call_fun,1} -> io:format("~w|~w|~w|dynamic_fun~n", [Mod,F,A]);
        _ -> ok
    end || {function,F,A,_,Ops} <- Functions, F =/= module_info, Op <- Ops],
    false = code:is_loaded(Mod)
end, filelib:wildcard("*.beam")),
halt().
"""


@pytest.fixture(scope="module")
def compiled(tmp_path_factory):
    home = tmp_path_factory.mktemp("authored-gleam")
    lib = home / "lib"
    lib.mkdir()
    assert _run(home, "--version") == ["gleam 1.19.2"]
    for package, sources in _SOURCES.items():
        if package == "private_service":
            # Use the same authored project declaration as the approved graph.
            root = Path(inventory(home, "main")[0])
        else:
            root = home / package
            root.mkdir()
            spec = f'name = "{package}"\nversion = "1.2.3"\n[dependencies]\n'
            if package == "gateway":
                spec += 'codec = "1.2.3"\n'
            (root / "gleam.toml").write_bytes(spec.encode())
        for module, source in sources.items():
            file = root / "src" / (module + ".gleam")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(source + "\n", encoding="utf-8", newline="\n")
        _run(root, "compile-package", "--target", "erlang", "--package", root, "--out", lib / package,
             "--lib", lib, "--no-dev", "--no-beam")

    files = sorted(lib.rglob("*.erl"))
    names = {name.replace("/", "@") for group in _SOURCES.values() for name in group}
    assert len(files) == len(names) and {f.stem for f in files} == names
    env = {k: os.environ[k] for k in ("SystemDrive", "SystemRoot", "COMSPEC", "PATHEXT") if k in os.environ}
    env.update(dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMP", "TEMP", "TMPDIR"), str(home)))
    env.update(PATH=str(_ERL.parent) if os.name == "nt" else f"{_ERL.parent}:/usr/bin:/bin", LANG="C.UTF-8")
    erlc = _ERL.with_name("erlc" + _ERL.suffix)
    subprocess.run([erlc, "+deterministic", "-o", home, *files], cwd=home, env=env, stdin=subprocess.DEVNULL,
                   check=True, timeout=30)
    result = subprocess.run([_ERL, "-noshell", "-noinput", "-eval", _DISASSEMBLE], cwd=home, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30, check=True)
    lines = result.stdout.decode("utf-8").splitlines()
    lines.remove("gateway|invoke|2|dynamic_fun")
    calls = {}
    for line in lines:
        module, fn, arity, owner, target, size, offset = line.split("|")
        calls[module, fn, int(arity)] = ((owner, target, int(size)), int(offset))
    assert len(calls) == len(lines) == 9
    assert calls["unused", "spare", 0][0] == ("gateway", "pass", 1) and ("unused", "main", 0) not in calls
    assert calls["indirect", "main", 0][0] == ("gateway", "invoke", 2)
    assert calls["missing", "main", 0][0] == ("unknown_ffi", "go", 1)
    assert calls["shortcut", "main", 0][0] == (_LEAF, "read", 1)
    return {name: (home / (name + ".beam")).read_bytes() for name in names}, calls


def _prepare(root, modules, entry="app", *, case="main", omit=False, target="read", advisory="TEST-1"):
    args = inventory(root, case)
    folder = root / "modules"
    folder.mkdir()
    selected = []
    owners = {entry: None, _LEAF: "codec"}
    if not omit:
        owners["gateway"] = "gateway"
    if entry == "nested":
        owners["gateway@bridge"] = "gateway"
    for name, owner in owners.items():
        (folder / (name + ".beam")).write_bytes(modules[name])
        selected.append({"module": name, "app": owner, "sha256": digest(modules[name])})
    review = write(root / "review.json", {
        "format": "depreach.gleam.review", "schema_version": 1, "otp": 27,
        "gleam_version": "1.19.2", "backend": "erlang",
        "lock_sha256": digest((Path(args[0]) / "manifest.toml").read_bytes()),
        "gleam_build_sha256": digest((root / "approval.json").read_bytes()),
        "modules": selected, "entry": {"module": entry, "function": "main", "arity": 0},
        "targets": [{"app": "codec", "purl": PURL, "advisory": advisory,
                     "module": _LEAF, "function": target, "arity": 1}],
    })
    return [*args[:-2], "--gleam-beams", str(folder), "--gleam-reviewed-targets", str(review), *args[-2:]]


def _scan(root, modules, entry, **kwargs):
    args = _prepare(root, modules, entry, **kwargs)
    code = ci.main(args)
    out = Path(args[-1])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    project, = summary["projects"]
    stats = project["gleam_calls"]
    assert stats["scope"] == "gleam_beam_static_v1" and stats["otp"] == 27
    assert stats["backend"] == "erlang" and stats["gleam_version"] == "1.19.2"
    assert stats["gleam_build_sha256"] == digest((root / "approval.json").read_bytes())
    assert stats["lock_sha256"] == project["gleam_build"]["manifest_sha256"]
    row, = read(out / "findings.json")
    assert row["purl"] == PURL and row["reachability"]["status"] == "unsupported"
    proof = row["gleam_call_evidence"]
    assert proof["runtime_proven"] is stats["runtime_proven"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["gleam_call_evidence"] == proof
    assert all(b"private_service" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    return row, proof


@pytest.mark.parametrize("entry,case", [("app", "main"), ("app", "shared"), ("nested", "main"), ("aliased", "main")])
def test_gleam_path_matches_otp_tail_calls(tmp_path, compiled, entry, case, offline):
    modules, calls = compiled
    row, proof = _scan(tmp_path, modules, entry, case=case)
    assert proof["status"] == "reachable" and proof["is_reachable"] is True and not proof["reasons"]
    route, = row["dependency_paths"]
    parent, leaf = (step["to"] for step in route["steps"])
    owners = {entry: None, "gateway": parent, "gateway@bridge": parent, _LEAF: leaf}
    witness, = proof["witnesses"]
    assert witness["advisory"] == "TEST-1" and witness["component_ref"] == leaf
    assert len(witness["steps"]) == (4 if entry == "nested" else 3)
    key = entry, "main", 0
    for step in witness["steps"]:
        assert (step["module"], step["function"], step["arity"]) == key
        assert step["component_ref"] == owners[key[0]] and step["beam_sha256"] == digest(modules[key[0]])
        if key in calls:
            key, offset = calls[key]
            assert step["opcode"] == "call_ext_only" and step["offset"] == offset
        else:
            assert step["opcode"] is step["offset"] is None
    assert key == (_LEAF, "read", 1) and witness["steps"][-1]["module"] == _LEAF


@pytest.mark.parametrize("entry,kwargs,status,reason", [
    ("unused", {}, "no_path_found", None),
    ("app", {"target": "spare"}, "no_path_found", None),
    ("app", {"omit": True}, "unknown", "unresolved_call"),
    ("indirect", {}, "unknown", "dynamic_fun"),
    ("missing", {}, "unknown", "unresolved_call"),
    ("shortcut", {}, "unknown", "unapproved_dependency_call"),
    ("app", {"advisory": "TEST-Other"}, "unsupported", "no_reviewed_gleam_target"),
])
def test_compiled_gap_or_unused_function(tmp_path, compiled, entry, kwargs, status, reason, offline):
    _, proof = _scan(tmp_path, compiled[0], entry, **kwargs)
    assert proof["status"] == status and proof["is_reachable"] is (False if status == "no_path_found" else None)
    assert proof["reasons"] == ([reason] if reason else []) and not proof["witnesses"]


@pytest.mark.parametrize("damage", ["hash", "renamed", "owner", "arity", "version", "compiler", "backend", "build", "dev"])
def test_stale_beam_or_inconsistent_selection_aborts_before_lookup(tmp_path, compiled, damage, offline, monkeypatch):
    modules, _ = compiled
    args = _prepare(tmp_path, modules, case="dev" if damage == "dev" else "main")
    path = tmp_path / "review.json"
    review = read(path)
    target, = review["targets"]
    if damage in ("hash", "renamed"):
        (tmp_path / "modules/app.beam").write_bytes(modules["unused"])
        if damage == "renamed":
            review["modules"][0]["sha256"] = digest(modules["unused"])
    elif damage == "owner":
        target["app"] = "gateway"
    elif damage == "arity":
        target["arity"] = 0
    elif damage == "version":
        target["purl"] = "pkg:hex/codec@1.2.4"
    elif damage == "compiler":
        review["gleam_version"] = "1.18.0"
    elif damage == "backend":
        review["backend"] = "javascript"
    elif damage == "build":
        review["gleam_build_sha256"] = "0" * 64
    write(path, review)

    def unexpected(*args, **kwargs):
        pytest.fail("A failed review must not request advisories")

    monkeypatch.setattr(ci.Advisories, "lookup", unexpected)
    monkeypatch.setattr(ci.Advisories, "prefetch", unexpected)
    assert ci.main(args) == 4
    assert not (tmp_path / "out/findings.json").exists()
