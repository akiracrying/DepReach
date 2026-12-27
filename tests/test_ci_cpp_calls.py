"""Portable Clang controls for a reviewed app, library and transitive target."""
from hashlib import sha256
import json
from pathlib import Path

import pytest

from scripts import ci, cpp_review, shadow_candidates, shadow_provider, watch
from tests.test_ci import read, write
from tests.test_cpp_calls_native import _prepare as _build
from tests.test_cpp_elf import elf
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


pytestmark = pytest.mark.usefixtures("offline")


def _unit(source, functions, **kwargs):
    ir = 'target triple = "x86_64-unknown-linux-gnu"\n' + source
    return ir.encode("ascii"), elf(functions, **kwargs), []


def _prepare(root, provider="conan", case="direct"):
    app = _unit("declare void @gateway()\ndefine void @start() {\n call void @gateway()\n ret void\n}\n",
                {"start": ["gateway"]})
    codec = _unit("define void @codec() {\n ret void\n}\ndefine void @other() {\n ret void\n}\n",
                  {"codec": [], "other": []})
    calls = ["other"] if case == "alternate" else ["codec"]
    prefix, parameters, local = "", "", []
    extra = {}
    if case == "indirect":
        prefix = "%callback = alloca ptr\n store ptr @codec, ptr %callback\n %fn = load ptr, ptr %callback\n call void %fn()\n"
        extra["undefined"] = ["codec"]
        calls = []
    elif case == "declaration":
        calls = []
    elif case == "unresolved":
        calls = ["external", "codec"]
    elif case == "signature":
        parameters = "i32"
    elif case == "recursion":
        calls = ["gateway", "codec"]
    elif case == "helper":
        local = ["helper"]
    elif case == "skipped_parent":
        app = _unit("declare void @codec()\ndefine void @start() {\n call void @codec()\n ret void\n}\n",
                    {"start": ["codec"]})
    bindings = {"gateway": local or calls}
    if local:
        bindings["helper"] = calls
    ir = f"declare void @codec({parameters})\ndeclare void @other()\ndeclare void @external()\n"
    for symbol, edges in bindings.items():
        link = "internal " if symbol in local else ""
        ir += f"define {link}void @{symbol}() {{\n " + prefix
        for target in edges:
            ir += f" call void @{target}({'i32 7' if parameters else ''})\n"
        ir += " ret void\n}\n"
    bridge = _unit(ir, bindings, local=local, **extra)
    compiled = {("c", "app"): app, ("c", "gateway"): bridge, ("c", "codec"): codec}
    return _build(root, compiled, provider, "c", "gateway", "codec", reviewed=case != "other")


def _scan(root, provider, case="direct"):
    argv = _prepare(root, provider, case)
    out = Path(argv[-1])
    assert ci.main(argv) == 1, read(out / "summary.json")
    return out


@pytest.mark.parametrize("provider", ["conan", "vcpkg"])
@pytest.mark.parametrize("case", ["direct", "helper", "alternate", "declaration", "indirect", "other",
                                  "recursion", "unresolved", "signature", "skipped_parent"])
def test_selected_cpp_path(tmp_path, provider, case):
    out = _scan(tmp_path, provider, case)
    reason = {"indirect": "cpp_indirect_call", "other": "no_reviewed_cpp_target",
              "unresolved": "cpp_unresolved_symbol", "signature": "cpp_signature_mismatch",
              "skipped_parent": "cpp_unverified_dependency", "recursion": "cpp_unverified_return"}.get(case)
    expected = "unsupported" if case == "other" else "unknown" if reason else (
        "reachable" if case in {"direct", "helper"} else "no_path_found")
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    proof = row["cpp_call_evidence"]
    assert proof["status"] == expected and proof["runtime_proven"] is False
    assert proof["reasons"] == ([reason] if reason else [])
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["cpp_call_evidence"] == proof and "codeFlows" not in result
    assert (out / "index.html").read_bytes().find(b"C and C++ static call review") >= 0
    assert "C and C++ static call review" in (out / "summary.md").read_text(encoding="utf-8")
    watch._load(out)
    code, candidates, omitted = shadow_candidates.collect(out, 8)
    assert code == 1
    if expected == "reachable":
        witness, = proof["witnesses"]
        assert [s["symbol"] for s in witness["steps"]] == [
            "start", "gateway", *(["helper"] if case == "helper" else []), "codec"]
        assert witness["component_ref"] == witness["steps"][-1]["component_ref"]
        assert len(candidates) == 1 and not omitted
        assert candidates[0]["features"]["language"] == "cpp"
        assert candidates[0]["features"]["duplicates"] is (provider == "conan")
    else:
        assert not proof["witnesses"] and not candidates and sum(omitted.values()) == 1


@pytest.mark.parametrize("provider", ["conan", "vcpkg"])
@pytest.mark.parametrize("damage", ["entry", "ref", "target", "extra", "name", "path", "schema", "receipt", "provider",
                                    "alias", "duplicate", "mismatched", "missing", "ir", "elf", "collision", "platform"])
def test_reject_cross_build_input_before_lookup(tmp_path, provider, damage, monkeypatch):
    argv = _prepare(tmp_path, provider)
    path, folder = tmp_path / "review.json", tmp_path / "objects"
    doc = read(path)
    unit = doc["objects"][2]
    if damage == "entry":
        doc["entry"].update(object="gateway", symbol="gateway")
    elif damage == "ref":
        unit["component_ref"] = None
    elif damage == "target":
        doc["targets"][0]["symbol"] = "start"
    elif damage == "extra":
        (folder / "extra.o").write_bytes(b"other object")
    elif damage == "name":
        unit["name"] = "nul"
    elif damage == "path":
        unit["name"] = "../codec"
    elif damage == "schema":
        doc["schema"] = True
    elif damage == "receipt":
        doc["build_sha256"] = "0" * 64
    elif damage == "provider":
        doc["provider"] = "other"
    elif damage == "alias":
        doc["targets"][0]["purl"] += "-1"
    elif damage == "duplicate":
        doc["targets"] *= 2
    elif damage == "missing":
        (folder / "codec.ll").unlink()
    elif damage in {"ir", "elf"}:
        unit["ir_sha256" if damage == "ir" else "object_sha256"] = "1" * 64
    elif damage == "platform":
        approval = Path(argv[7])
        receipt = read(approval)
        if provider == "conan":
            graph = Path(argv[5])
            export = read(graph)
            export["graph"]["nodes"]["2"]["settings"]["arch"] = "x86"
            receipt["graph_sha256"] = sha256(write(graph, export).read_bytes()).hexdigest()
        else:
            status = Path(argv[5])
            status.write_bytes(status.read_bytes().replace(b"Abi: " + b"a" * 64 + b"\n", b""))
            receipt["status_sha256"] = sha256(status.read_bytes()).hexdigest()
            receipt["public_ports"][0]["abi"] = None
        doc["build_sha256"] = sha256(write(approval, receipt).read_bytes()).hexdigest()
    else:
        if damage == "collision":
            raw, binary, _ = _unit("define void @codec() {\n ret void\n}\ndefine void @start() {\n ret void\n}\n",
                                   {"codec": [], "start": []})
            (folder / "codec.ll").write_bytes(raw)
            unit["ir_sha256"] = sha256(raw).hexdigest()
        else:
            binary = elf({"other": []})
        (folder / "codec.o").write_bytes(binary)
        unit["object_sha256"] = sha256(binary).hexdigest()
    write(path, doc)
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a, **k: pytest.fail("unexpected advisory lookup"))
    assert ci.main(argv) == 4
    assert not (tmp_path / "out/findings.json").exists()


@pytest.mark.parametrize("calls", [["codec", "gateway"], ["gateway", "gateway", "codec"],
                                   ["gateway", "codec", "codec"], ["gateway"]])
def test_call_order_and_frequency_must_agree_even_with_fresh_digests(tmp_path, calls):
    argv = _prepare(tmp_path, case="recursion")
    obj, path = tmp_path / "objects/gateway.o", tmp_path / "review.json"
    obj.write_bytes(elf({"gateway": calls}))
    review = read(path)
    review["objects"][1]["object_sha256"] = sha256(obj.read_bytes()).hexdigest()
    write(path, review)
    assert ci.main(argv) == 4


@pytest.mark.parametrize("field,value", [("arch", "armv8"), ("os", "Windows")])
def test_conan_consumer_cannot_contradict_approved_target(tmp_path, field, value):
    argv = _prepare(tmp_path)
    graph, approval, review = Path(argv[5]), Path(argv[7]), tmp_path / "review.json"
    export = read(graph)
    export["graph"]["nodes"]["0"]["settings"][field] = value
    receipt = dict(read(approval), graph_sha256=sha256(write(graph, export).read_bytes()).hexdigest())
    write(review, dict(read(review), build_sha256=sha256(write(approval, receipt).read_bytes()).hexdigest()))
    assert ci.main(argv) == 4


@pytest.mark.parametrize("provider", ["conan", "vcpkg"])
def test_cpp_preview_uses_opaque_ids_only(tmp_path, provider, monkeypatch, capsys):
    out = _scan(tmp_path, provider, "helper")
    result = _rank(out, monkeypatch, capsys, "preview")
    assert result["status"] == "preview" and result["requests"] == 0
    candidate, = result["candidates"]
    _packet(result["body"], [candidate])
    assert shadow_provider.valid_features(candidate["features"])
    for private in ("gateway", "codec", "helper", "TEST-", "conan:", "vcpkg:", "component_ref", "ir_sha256"):
        assert private not in json.dumps(result)


@pytest.mark.parametrize("change", ["offset", "size", "object", "local", "line", "call_line", "ir_sha256",
                                     "object_sha256", "component_ref", "symbol", "entry", "owner", "visited",
                                     "binding", "build", "digest", "reversed"])
def test_inconsistent_cpp_evidence_never_reaches_a_model(tmp_path, change, monkeypatch):
    out = _scan(tmp_path, "conan", "helper")
    summary, rows = read(out / "summary.json"), read(out / "findings.json")
    stats = summary["projects"][0]["cpp_calls"]
    witness = rows[0]["cpp_call_evidence"]["witnesses"][0]
    steps = witness["steps"]
    if change == "entry":
        stats["entry"]["symbol"] = "main"
    elif change == "owner":
        witness["component_ref"] = "conan:3"
    elif change == "binding":
        stats["objects"][1]["visited_bindings"][0] = "2" * 64
    elif change == "visited":
        stats["visited"] += 1
    elif change == "build":
        stats["build_selection_sha256"] = "4" * 64
    elif change == "reversed":
        steps.reverse()
    elif change == "digest":
        stats["selection_sha256"] = "5" * 64
    else:
        old = steps[1][change]
        steps[1][change] = old + 1 if type(old) is int else True if type(old) is bool else "other"
    stats["witness_sha256"] = cpp_review.digest([row["cpp_call_evidence"] for row in rows])
    if change != "digest":
        stats["selection_sha256"] = cpp_review.digest({k: v for k, v in stats.items() if k != "selection_sha256"})
    write(out / "summary.json", summary)
    _rewrite(out, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(out, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()



@pytest.mark.parametrize("damage", ["limit", "capacity", "last", "overlap", "shared", "closing"])
def test_impossible_layout_refused_even_when_rebound(tmp_path, damage):
    out = _scan(tmp_path, "vcpkg", "helper")
    summary, rows = read(out / "summary.json"), read(out / "findings.json")
    stats = summary["projects"][0]["cpp_calls"]
    proof = rows[0]["cpp_call_evidence"]
    units = {unit["name"]: unit for unit in stats["objects"]}
    steps = proof["witnesses"][0]["steps"]
    _, gateway, helper, codec = steps
    if damage == "limit":
        proof["reasons"] = stats["reasons"] = ["call_depth_limit"]
        stats["status"] = "incomplete"
    elif damage == "capacity":
        units["gateway"]["functions"] = 4096
    elif damage == "last":
        codec["line"] = units["codec"]["lines"] - 1
    elif damage == "shared":
        gateway["line"] = helper["line"]
    elif damage == "overlap":
        gateway["call_line"] = helper["line"]
    else:
        helper["call_line"] = units["gateway"]["lines"] - 1
    for unit in units.values():
        unit["visited_bindings"] = []
    for i, step in enumerate(steps):
        previous = steps[i - 1] if i else None
        units[step["object"]]["visited_bindings"].append(cpp_review.binding(step, previous))
    stats["witness_sha256"] = cpp_review.digest([proof])
    stats["selection_sha256"] = cpp_review.digest({k: v for k, v in stats.items() if k != "selection_sha256"})
    write(out / "summary.json", summary)
    _rewrite(out, rows)
    with pytest.raises(ValueError):
        shadow_candidates.collect(out, 8)
