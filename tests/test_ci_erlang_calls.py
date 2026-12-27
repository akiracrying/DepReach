"""Bind authored Erlang bytecode to a reviewed Rebar3 application selection."""
from hashlib import sha256
from pathlib import Path
import struct

import pytest

from scripts import ci, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_CODEC = "pkg:hex/public_codec@1.2.3"
_LOCK = """{"1.2.0",[
 {<<"hidden_codec">>,{pkg,<<"public_codec">>,<<"1.2.3">>},1},
 {<<"hidden_gateway">>,{pkg,<<"public_gateway">>,<<"2.0.0">>},0}
]}.
[{pkg_hash_ext,[
 {<<"hidden_gateway">>,<<"%s">>},
 {<<"hidden_codec">>,<<"%s">>}
]}].
""" % ("AB" * 32, "CD" * 32)


def _u32(*values):
    return struct.pack(">" + "I" * len(values), *values)


def _chunk(name, data):
    return name + _u32(len(data)) + data + bytes(-len(data) % 4)


def _beam(module, function, *, remote=None, dynamic=False, exported=True):
    """Minimal format 0 fixture with one function and at most one external import."""
    atoms = [module, function]
    imports = _u32(0)
    arity = 2 if dynamic else 0
    code = bytes([1, 16, 2, 18, 34, arity << 4, 1, 32])  # label 1, func_info, label 2
    if remote:
        atoms.extend(remote)
        imports = _u32(1, 3, 4, 0)
        code += bytes([78, 0, 0])  # call_ext_only 0, import 0
    elif dynamic:
        code += bytes([12, 0, 32, 113, 0, 0])  # allocate, apply_last/0
    else:
        code += bytes([64, 18, 3, 19])  # move module name to x0, return
    names = _u32(len(atoms)) + b"".join(bytes([len(a)]) + a.encode() for a in atoms)
    declaration = _u32(1, 2, arity, 2)
    chunks = (b"BEAM" + _chunk(b"AtU8", names)
              + _chunk(b"Code", _u32(16, 0, 171, 3, 1) + code + b"\x03")
              + _chunk(b"StrT", b"") + _chunk(b"ImpT", imports)
              + _chunk(b"ExpT", declaration if exported else _u32(0))
              + _chunk(b"LocT", _u32(0) if exported else declaration))
    return b"FOR1" + _u32(len(chunks)) + chunks


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path, *, mode="transitive"):
    source, beams = tmp_path / "source", tmp_path / "beams"
    source.mkdir()
    beams.mkdir()
    lock = source / "rebar.lock"
    lock.write_bytes(_LOCK.encode())
    build = write(tmp_path / "build.json", {
        "schema": 1, "lock_sha256": _digest(lock),
        "public_packages": [
            {"app": "hidden_gateway", "name": "public_gateway", "version": "2.0.0", "outer_sha256": "ab" * 32},
            {"app": "hidden_codec", "name": "public_codec", "version": "1.2.3", "outer_sha256": "cd" * 32},
        ], "edges": [{"from": "hidden_gateway", "to": "hidden_codec"}],
    })
    modules = []

    def add(module, app, name, **kwargs):
        path = beams / (module + ".beam")
        path.write_bytes(_beam(module, name, **kwargs))
        modules.append({"module": module, "app": app, "sha256": _digest(path)})

    add("main", None, "run", dynamic=mode == "dynamic",
        remote=None if mode in ("dynamic", "unused") else ("gateway", "forward"))
    add("gateway", "hidden_gateway", "forward", remote=("missing" if mode == "missing" else "codec", "encode"))
    add("codec", "hidden_codec", "encode", exported=mode != "private")
    review = write(tmp_path / "review.json", {
        "format": "depreach.erlang.review", "schema_version": 1, "otp": 27, "lock_sha256": _digest(lock),
        "rebar_build_sha256": _digest(build), "modules": modules,
        "entry": {"module": "main", "function": "run", "arity": 2 if mode == "dynamic" else 0},
        "targets": [{"app": "hidden_codec", "purl": _CODEC, "advisory": "TEST-Other" if mode == "other" else "TEST-Hex",
                     "module": "codec", "function": "encode", "arity": 0}],
    })
    snapshot = write(tmp_path / "osv.json", [record("Hex", "public_codec")])
    return [str(source), "--offline", "--advisories", str(snapshot), "--rebar-build", str(build),
            "--erlang-beams", str(beams), "--erlang-reviewed-targets", str(review),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("mode,status", [
    ("transitive", "reachable"), ("unused", "no_path_found"), ("dynamic", "unknown"), ("other", "unsupported"),
    ("missing", "unknown"), ("private", "unknown"),
])
def test_reviewed_application_path(tmp_path, mode, status):
    argv = _prepare(tmp_path, mode=mode)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    row, = read(out / "findings.json")
    assert row["reachability"]["is_reachable"] is None
    data = row["erlang_call_evidence"]
    assert data["status"] == status and data["runtime_proven"] is False
    assert data["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    route, = row["dependency_paths"]
    assert route["rebar_level"] == 1 and len(route["steps"]) == 2
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["erlang_call_evidence"] == data
    assert "Erlang static call review" in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Erlang static call review" in page
    assert all(b"hidden_" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    if status == "reachable":
        witness, = data["witnesses"]
        assert witness["component_ref"] == route["component_ref"]
        assert [(s["module"], s["function"], s["arity"], s["offset"]) for s in witness["steps"]] == [
            ("main", "run", 0, 8), ("gateway", "forward", 0, 8), ("codec", "encode", 0, None)]
        assert "codec:encode/0" in page and "call_ext_only" in page
    else:
        assert data["witnesses"] == []
    if status == "unknown":
        assert {"private": "unexported_call", "missing": "unresolved_call",
                "dynamic": "dynamic_apply"}[mode] in data["reasons"]


def test_recheck_only_reuses_inventory(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    fresh = tmp_path / "fresh"
    assert watch.main([argv[-1], "--offline", "--advisories", argv[3], "-o", str(fresh)]) == 0
    assert "erlang_calls" not in read(fresh / "summary.json")["projects"][0]
    row, = read(fresh / "findings.json")
    assert "erlang_call_evidence" not in row
    assert row["reachability"]["status"] == "unsupported"


@pytest.mark.parametrize("damage", [
    "graph", "missing", "extra", "otp", "lock", "schema", "name", "reserved", "file",
    "duplicate", "case", "unknown_app", "entry_owner", "entry_arity", "entry_name", "target_owner",
    "target_arity", "same_target", "target_package", "runtime", "wrong_module",
])
def test_invalid_approval_never_reaches_a_lookup(tmp_path, monkeypatch, damage):
    argv = _prepare(tmp_path)
    review, build = tmp_path / "review.json", tmp_path / "build.json"
    data = read(review)
    entry, target, modules = data["entry"], data["targets"][0], data["modules"]
    if damage == "graph":
        receipt = read(build)
        del receipt["edges"]
        data["rebar_build_sha256"] = _digest(write(build, receipt))
    elif damage == "missing":
        del data["entry"]
    elif damage == "extra":
        data["command"] = "private-canary"
    elif damage == "otp":
        data["otp"] = 27.0
    elif damage == "lock":
        data["lock_sha256"] = "a" * 64
    elif damage == "schema":
        data["schema_version"] = True
    elif damage == "name":
        modules[2]["module"] = "../codec"
    elif damage == "reserved":
        modules[2]["module"] = "con"
    elif damage == "file":
        modules[0]["file"] = "main.beam"
    elif damage == "duplicate":
        modules.append(dict(modules[0]))
    elif damage == "case":
        path = tmp_path / "beams" / "extra.beam"
        path.write_bytes(_beam("extra", "run"))
        for name in ("extra", "eXtra"):
            modules.append({"module": name, "app": None, "sha256": _digest(path)})
    elif damage == "unknown_app":
        modules[2]["app"] = "private-canary"
    elif damage == "entry_owner":
        modules[0]["app"] = "hidden_gateway"
    elif damage == "entry_arity":
        entry["arity"] = False
    elif damage == "entry_name":
        entry["function"] = "module_info"
    elif damage == "target_owner":
        target["app"] = "hidden_gateway"
    elif damage == "target_arity":
        target["arity"] = 1
    elif damage == "same_target":
        data["targets"].append(dict(target))
    elif damage == "target_package":
        target["purl"] = "pkg:hex/public_gateway@2.0.0"
    elif damage == "runtime":
        modules.append({"module": "erlang", "app": None, "sha256": "0" * 64})
    else:
        path = tmp_path / "beams/codec.beam"
        path.write_bytes(_beam("replacement", "encode"))
        modules[2]["sha256"] = _digest(path)
    write(review, data)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *_: pytest.fail("No unapproved lookup"))
    assert ci.main(argv) == 4
    result = read(tmp_path / "out/summary.json")
    assert result["errors"] and result["findings"] == 0
    assert not any(b"private-canary" in path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file())


@pytest.mark.parametrize("key", ["--rebar-build", "--erlang-beams", "--erlang-reviewed-targets"])
@pytest.mark.parametrize("mode", ["repeat", "missing"])
def test_complete_flag_set_required(tmp_path, key, mode):
    argv = _prepare(tmp_path)
    index = argv.index(key)
    if mode == "repeat":
        argv.extend(argv[index:index + 2])
    else:
        del argv[index:index + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("path", ["beams/codec.beam", "review.json", "build.json", "source/rebar.lock"])
def test_late_change_cannot_publish_stale_witness(tmp_path, monkeypatch, path):
    argv = _prepare(tmp_path)
    original = ci.Advisories.lookup

    def replace(provider, purl):
        (tmp_path / path).write_bytes(b"late change")
        return original(provider, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", replace)
    assert ci.main(argv) == 4
    assert not any("erlang_call_evidence" in row
                   for file in (tmp_path / "out").rglob("findings.json") for row in read(file))
