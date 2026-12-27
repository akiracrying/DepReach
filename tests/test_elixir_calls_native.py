"""Compare static Elixir evidence with the compiler and OTP disassembler on authored code."""
from hashlib import sha256
from pathlib import Path

import pytest

from scripts import ci
from tests import test_hex_native as native
from tests.test_ci import read, write
from tests.test_ci_hex import _CODEC, _pin
from tests.test_ci_mix_build import _package, _prepare as _inventory, _sha
from tests.test_fleet import offline


pytestmark = native.pytestmark
_APP = "Elixir.Demo.App"
_PROTOCOL = "Elixir.Sample.Proto"
_BRIDGE = "Elixir.Sample.Bridge"
_LEAF = "Elixir.Sample.Codec"
_OWNERS = {_APP: None, _BRIDGE: "private_gateway", _LEAF: "local_codec", _PROTOCOL: None}

# Compile only these literal declarations. Never invoke a compiled fixture function.
_PROGRAM = r'''~c"27" = :erlang.system_info(:otp_release)
code = ~S"""
defmodule Sample.Codec do
  @compile {:autoload, false}
  def encode(value), do: value
  def encode(value, _opts), do: value
  def valid?(value), do: pack!(value)
  defp pack!(value), do: encode(value)
end

defmodule Sample.Bridge do
  @compile {:autoload, false}
  def forward(value), do: local(value)
  defp local(value), do: Sample.Codec.encode(value)
  def default(value, _flag \\ true), do: Sample.Codec.encode(value)
end

defprotocol Sample.Proto do
  @compile {:autoload, false}
  def dispatch(value)
end

defmodule Demo.App do
  @compile {:autoload, false}
  def start(value), do: first(value)
  defp first(value), do: Sample.Bridge.forward(value)
  def dispatch(value), do: Sample.Proto.dispatch(value)
  def other(value), do: Sample.Codec.encode(value, :secret_marker)
  def optional(value), do: Sample.Bridge.default(value)
  def suffix!(value), do: Sample.Codec.valid?(value)
  def dynamic(mod), do: apply(mod, :encode, [:secret_marker])
  def indirect(fun), do: fun.(:secret_marker)
  def protocol(value), do: String.Chars.to_string(value)
  def metadata(value), do: Sample.Codec.__info__(value)
end
"""
for {mod, data} <- Code.compile_string(code) do
  false = :code.is_loaded(mod)
  File.write!(Atom.to_string(mod) <> ".beam", data)
  {:beam_file, ^mod, _exports, _, _, functions} = :beam_disasm.file(data)
  {:ok, {^mod, [{:indexed_imports, imports}, {~c"Code", chunk}]}} =
    :beam_lib.chunks(data, [:indexed_imports, ~c"Code"])
  <<size::32, _::binary-size(size), body::binary>> = chunk
  File.write!(Atom.to_string(mod) <> ".code", body)
  for {:function, source, arity, _, ops} <- functions, mod != Sample.Proto,
      source not in [:module_info, :__info__], op <- ops do
    case op do
      {:call_ext_only, n, {:extfunc, target, name, n}} ->
        {index, _, _, _} = Enum.find(imports, fn {_, m, f, a} -> {m, f, a} == {target, name, n} end)
        IO.puts(Enum.join([mod, source, arity, :call_ext_only, target, name, n, index - 1], "|"))
      {:call_only, n, {^mod, name, n}} ->
        {:function, _, _, label, _} = Enum.find(functions, fn {:function, f, a, _, _} -> {f, a} == {name, n} end)
        IO.puts(Enum.join([mod, source, arity, :call_only, mod, name, n, label], "|"))
      {:apply_last, 1, 0} -> IO.puts("#{source}/#{arity}|dynamic_apply")
      {:call_fun, 1} -> IO.puts("#{source}/#{arity}|dynamic_fun")
      _ -> :ok
    end
  end
  false = :code.is_loaded(mod)
end
'''


def _sites(body, op, arity, index):
    # OTP gives import indices and entry labels. Recover offsets independently
    # from the compact operands of these small, authored tail calls.
    assert arity < 16 and index < 256
    opcode, tag = {"call_only": (6, 5), "call_ext_only": (78, 0)}[op]
    operand = [index << 4 | tag] if index < 16 else [8 | tag, index]
    encoded = bytes([opcode, arity << 4, *operand])
    return [i for i in range(len(body)) if body.startswith(encoded, i)]


@pytest.fixture(scope="module")
def compiled(tmp_path_factory):
    home = tmp_path_factory.mktemp("authored-elixir")
    instructions = native._elixir(home, _PROGRAM).splitlines()
    instructions.remove("dynamic/1|dynamic_apply")
    instructions.remove("indirect/1|dynamic_fun")
    modules = {name: (home / (name + ".beam")).read_bytes() for name in _OWNERS}
    calls, offsets = {}, {}
    for line in instructions:
        owner, caller, arity, op, target, name, size, index = line.split("|")
        source = owner, caller, int(arity)
        assert source not in calls
        key = owner, op, int(size), int(index)
        if key not in offsets:
            offsets[key] = _sites((home / (owner + ".code")).read_bytes(), op, int(size), int(index))
        assert offsets[key], line
        calls[source] = ((target, name, int(size)), op, offsets[key].pop(0))
    assert not any(offsets.values())
    assert calls[_APP, "other", 1][0] == (_LEAF, "encode", 2)
    assert calls[_APP, "protocol", 1][0] == ("Elixir.String.Chars", "to_string", 1)
    assert calls[_APP, "dispatch", 1][0] == (_PROTOCOL, "dispatch", 1)
    assert calls[_APP, "metadata", 1][0] == (_LEAF, "__info__", 1)
    return modules, calls


def _prepare(root, modules, entry="start", *, target="encode", duplicate=False, reviewed=True, missing=False):
    args = _inventory(root)
    build = root / "build.json"
    receipt = read(build)
    if duplicate:
        lock = root / "source/mix.lock"
        lock.write_text(lock.read_text(encoding="utf-8").replace(
            "%{", "%{" + _pin("extra_app", "public_codec") + ","), encoding="utf-8")
        receipt["lock_sha256"] = _sha(lock)
        receipt["public_packages"].append(_package("extra_app", "public_codec"))
        receipt["roots"].append("extra_app")
        write(build, receipt)
    folder = root / "modules"
    folder.mkdir()
    selected = []
    for name, app in _OWNERS.items():
        if (missing and name == _BRIDGE) or (entry != "dispatch" and name == _PROTOCOL):
            continue
        path = folder / (name + ".beam")
        path.write_bytes(modules[name])
        selected.append({"module": name, "app": app, "sha256": _sha(path)})
    review = write(root / "review.json", {
        "format": "depreach.elixir.review", "schema_version": 1, "otp": 27,
        "lock_sha256": receipt["lock_sha256"], "mix_build_sha256": _sha(build),
        "entry": {"module": _APP, "function": entry, "arity": 1},
        "modules": selected,
        "targets": [{"app": "local_codec", "purl": _CODEC, "advisory": "TEST-Hex" if reviewed else "TEST-Other",
                     "module": _LEAF, "function": target, "arity": 1}],
    })
    return [*args[:-2], "--elixir-beams", str(folder), "--elixir-reviewed-targets", str(review), *args[-2:]]


def _scan(root, modules, entry, **kwargs):
    args = _prepare(root, modules, entry, **kwargs)
    out = Path(args[-1])
    code = ci.main(args)
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    project, = summary["projects"]
    stats = project["elixir_calls"]
    assert stats["scope"] == "elixir_beam_static_v1" and stats["otp"] == 27
    assert stats["mix_build_sha256"] == project["mix_build"]["build_sha256"] == _sha(root / "build.json")
    assert stats["entry"] == {"module": _APP, "function": entry, "arity": 1}
    if entry == "dispatch":
        protocol, = [m for m in stats["modules"] if m["module"] == _PROTOCOL]
        assert protocol["component_ref"] is None and protocol["beam_sha256"] == sha256(modules[_PROTOCOL]).hexdigest()
    row, = read(out / "findings.json")
    assert row["purl"] == _CODEC
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    proof = row["elixir_call_evidence"]
    assert proof["runtime_proven"] is stats["runtime_proven"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["elixir_call_evidence"] == proof
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (
                b"local_codec", b"private_gateway", b"extra_app", b"secret_marker"))
    return row, proof


@pytest.mark.parametrize("entry,target,duplicate,route", [
    ("start", "encode", False, ["start", "first", "forward", "local", "encode"]),
    ("start", "encode", True, ["start", "first", "forward", "local", "encode"]),
    ("optional", "encode", False, ["optional", "default", "default", "encode"]),
    ("suffix!", "encode", False, ["suffix!", "valid?", "pack!", "encode"]),
    ("suffix!", "pack!", False, ["suffix!", "valid?", "pack!"]),
])
def test_reviewed_path_matches_native_tail_call_sites(tmp_path, compiled, entry, target, duplicate, route, offline):
    modules, calls = compiled
    row, proof = _scan(tmp_path, modules, entry, target=target, duplicate=duplicate)
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    assert proof["reasons"] == (["unreviewed_instances"] if duplicate else [])
    assert len(row["component_refs"]) == 1 + duplicate
    path, = [p for p in row["dependency_paths"] if len(p["steps"]) == 2]
    parent, leaf = (step["to"] for step in path["steps"])
    owners = {_APP: None, _BRIDGE: parent, _LEAF: leaf}
    witness, = proof["witnesses"]
    assert witness["advisory"] == "TEST-Hex" and witness["component_ref"] == leaf
    steps = witness["steps"]
    assert [s["function"] for s in steps] == route
    key = _APP, entry, 1
    for i, step in enumerate(steps):
        assert (step["module"], step["function"], step["arity"]) == key
        assert step["component_ref"] == owners[key[0]]
        assert step["beam_sha256"] == sha256(modules[key[0]]).hexdigest()
        if i + 1 < len(steps):
            key, op, offset = calls[key]
            assert (step["opcode"], step["offset"]) == (op, offset)
        else:
            assert step["opcode"] is step["offset"] is None
    assert key == (_LEAF, target, 1)


@pytest.mark.parametrize("entry,kwargs,status,reason", [
    ("other", {}, "no_path_found", None),
    ("other", {"duplicate": True}, "unknown", "unreviewed_instances"),
    ("dynamic", {}, "unknown", "dynamic_apply"),
    ("indirect", {}, "unknown", "dynamic_fun"),
    ("protocol", {}, "unknown", "unresolved_call"),
    ("dispatch", {}, "unknown", "protocol_dispatch"),
    ("metadata", {}, "unknown", "generated_function"),
    ("start", {"missing": True}, "unknown", "unresolved_call"),
    ("start", {"reviewed": False}, "unsupported", "no_reviewed_elixir_target"),
])
def test_disconnected_or_uncertain_calls(tmp_path, compiled, entry, kwargs, status, reason, offline):
    _, proof = _scan(tmp_path, compiled[0], entry, **kwargs)
    assert proof["status"] == status and proof["is_reachable"] is (False if status == "no_path_found" else None)
    assert proof["calls_evaluated"] is (status != "unsupported") and not proof["witnesses"]
    assert proof["reasons"] == ([reason] if reason else [])


@pytest.mark.parametrize("damage", ["entry", "target", "private", "hash", "renamed", "alias", "version", "otp", "build"])
def test_invalid_elixir_review_stops_before_lookup(tmp_path, compiled, damage, monkeypatch, offline):
    modules, _ = compiled
    args = _prepare(tmp_path, modules, duplicate=True)
    path = tmp_path / "review.json"
    review = read(path)
    if damage == "entry":
        review["entry"]["function"] = "__info__"
    elif damage == "target":
        review["targets"][0]["function"] = "__info__"
    elif damage == "private":
        review["entry"]["function"] = "first"
    elif damage in ("hash", "renamed"):
        binary = tmp_path / "modules" / (_LEAF + ".beam")
        if damage == "hash":
            binary.write_bytes(modules[_LEAF][:-1])
        else:
            binary.write_bytes(modules[_LEAF].replace(b"Elixir.Sample.Codec", b"Elixir.Sample.Other"))
            review["modules"][2]["sha256"] = _sha(binary)
    elif damage == "alias":
        review["targets"][0]["app"] = "extra_app"
    elif damage == "version":
        review["targets"][0]["purl"] = "pkg:hex/public_codec@1.2.4"
    elif damage == "otp":
        review["otp"] = 26
    else:
        review["mix_build_sha256"] = "0" * 64
    write(path, review)

    def unexpected(*args, **kwargs):
        pytest.fail("A failed review must not request advisories")

    monkeypatch.setattr(ci.Advisories, "lookup", unexpected)
    monkeypatch.setattr(ci.Advisories, "prefetch", unexpected)
    assert ci.main(args) == 4
    assert not (tmp_path / "out/findings.json").exists()
