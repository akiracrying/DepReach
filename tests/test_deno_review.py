"""Bind authored Deno calls to approved source bytes, then independently check the saved evidence."""
from copy import deepcopy
import json
import os

import pytest

from scripts import deno_build, deno_review as review, shadow_deno
from tests.deno_calls_example import CODEC, GATEWAY, PURL, ROOT, build, digest, read, seal, target, write
from tests.test_fleet import offline


pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")
pytestmark = pytest.mark.usefixtures("offline")


def _review(case):
    out = case.lock.parent.parent / "out"
    selection = deno_build.Selection(case.lock, case.approval, out)
    return review.Review(case.lock, case.sources, case.review, out, deno=selection)


def _row(check, *, aliases=(), purl=PURL, cve="TEST-1"):
    return {"purl": purl, "cve": cve, "aliases": list(aliases),
            "component_refs": sorted(ref for ref, item in check.paths.components.items() if item["purl"] == purl)}


def _save(check, rows):
    bom, inventory, paths, _ = check.deno.scan()
    stats = check.attach(inventory, rows, paths)
    assert review.selection_sha256(stats) == stats["selection_sha256"]
    assert review.witness_sha256(rows) == stats["witness_sha256"]
    project = {"deno_calls": stats, "deno_build": check.deno.build, "input_sha256": inventory["input_sha256"]}
    shadow_deno.validate(project, bom, rows)
    return project, bom, rows


def _attach(check, **kwargs):
    row = _row(check, **kwargs)
    project, _, _ = _save(check, [row])
    stats, proof = project["deno_calls"], row["deno_call_evidence"]
    assert stats["counts"] == {proof["status"]: 1}
    assert stats["runtime_proven"] is proof["runtime_proven"] is False
    return stats, proof


def _change(path, fn):
    data = read(path)
    fn(data)
    write(path, data)


def _entry(case, source):
    _change(case.sources, lambda data: data["entry"].update(source=source))
    seal(case)


@pytest.mark.parametrize("mode,status,reasons", [
    ("reachable", "reachable", []), ("direct", "reachable", []),
    ("dynamic", "unknown", ["dynamic_import"]), ("unused", "no_path_found", []),
    ("other", "unsupported", ["no_reviewed_deno_target"]), ("shortcut", "unknown", ["unverified_dependency"]),
    ("peer", "reachable", ["unreviewed_instances"]), ("peer_gap", "unknown", ["unreviewed_instances"]),
])
def test_review_and_replay_bind_exact_instances(tmp_path, mode, status, reasons):
    case = build(tmp_path, mode=mode)
    check = _review(case)
    stats, proof = _attach(check, cve="CVE-2000-0001", aliases=["TEST-1"])
    assert stats["scope"] == review.SCOPE == "deno_esm_static_v1"
    assert stats["sources_sha256"] == digest(case.sources)
    assert stats["review_sha256"] == digest(case.review)
    assert stats["deno_build_sha256"] == digest(case.approval)
    assert stats["lock_sha256"] == digest(case.lock)
    assert stats["unmatched_reviews"] == int(mode == "other")
    assert set(stats["parser_versions"]) == set(review.PARSERS)
    assert stats["visited"] == len(stats["visits"])
    assert proof["status"] == status and proof["reasons"] == reasons
    assert proof["calls_evaluated"] is (status != "unsupported")
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert stats["status"] == ("incomplete" if reasons else "analyzed")
    assert "_host@" not in json.dumps([stats, proof])
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["advisory"] == "TEST-1"
        steps = witness["steps"]
        assert [s["name"] for s in steps] == (["@init", "decode"] if mode == "direct" else ["@init", "send", "decode"])
        assert [s["call_line"] for s in steps] == [2] * (len(steps) - 1) + [None]
        assert [s["line"] for s in steps] == ([1, 1] if mode == "direct" else [1, 2, 1])
        assert witness["component_ref"] == steps[-1]["component_ref"]
        assert steps[-1]["deno_id"] == review.digest(CODEC + ("_host@1.0.0" if mode == "peer" else ""))
    else:
        assert not proof["witnesses"]


@pytest.mark.parametrize("file", ["main.ts", "src/main.mts", "main.js", "src/app.mjs"])
def test_utf8_crlf_and_hidden_local_symbols(tmp_path, file):
    case = build(tmp_path)
    source = ('// 雪\r\nimport { send as relay } from "' + ROOT + '";\r\n'
              'function privateDormant() { external(); }\r\nfunction run() {\r\n  relay("雪");\r\n}\r\nrun();\r\n')
    _change(case.sources, lambda data: data["entry"].update(source=source, file=file))
    seal(case)
    stats, proof = _attach(_review(case))
    assert "privateDormant" not in json.dumps([stats, proof])
    assert stats["entry"]["source_sha256"] == review.digest(source)
    assert stats["entry"]["file"] == file
    assert proof["status"] == "reachable" and not proof["reasons"]
    steps = proof["witnesses"][0]["steps"]
    assert [s["line"] for s in steps] == [1, 4, 2, 1]
    assert [s["call_line"] for s in steps] == [7, 5, 2, None]


@pytest.mark.parametrize("file", ["", "../index.js", "a//b.js", "/index.js", "C:/file.js", r"a\b.mjs",
                                  "./x.mjs", "a/../x.js", "CON.js", "COM1/index.js", "a./index.js", "node_modules/x.js",
                                  "src/NODE_MODULES/x.js", "lib/.hidden/file.js", "f#name.js", "lib/%2f.js",
                                  "file.tsx", "index.d.ts", "index.d.mts", "main.jsx", "INDEX.JS", "é.js", None,
                                  "a" * 129 + ".js", "a/" * 32 + "b.mjs", ("a" * 127 + "/") * 4 + "x.js"])
def test_canonical_file_names_only(file):
    assert not review.valid_file(file, entry=True)
    assert not review.valid_file(file, entry=False)


@pytest.mark.parametrize("change", ["lock", "approval", "sources", "review"])
def test_recheck_all_protected_files_even_if_mtime_restored(tmp_path, change):
    case = build(tmp_path)
    check = _review(case)
    path = getattr(case, change)
    state = path.stat()
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + b" ")
    os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns))
    with pytest.raises(ValueError):
        check.confirm()
    with pytest.raises(ValueError):
        _attach(check)


@pytest.mark.parametrize("change", [
    lambda d: d.update(schema=True),
    lambda d: d.update(deno_version="2.9.9"),
    lambda d: d.update(unknown="unsolicited"),
    lambda d: d.update(packages=[]),
    lambda d: d.update(packages=d["packages"] * 128),
    lambda d: d.update(entry=d["packages"][0]),
    lambda d: d["packages"].append(d["packages"][0]),
    lambda d: d["packages"][0].update(id=CODEC),
    lambda d: d["packages"][0].update(id="gateway@2.0.1"),
    lambda d: d["packages"][0].update(file="index.ts"),
    lambda d: d["packages"][0].update(extra=True),
    lambda d: d["packages"][0].update(source=None),
    lambda d: d["packages"][0].update(source=" " * (1 + (256 << 10))),
    lambda d: d["entry"].update(source="\ufeff"),
    lambda d: d["entry"].update(file="../outside.ts"),
    lambda d: d["entry"].update(source="\ud800"),
    lambda d: d["entry"].update(id="app"),
    lambda d: d["packages"].pop(),
    lambda d: d["packages"][-1].update(source="function decode() {}"),
])
def test_invalid_sources_even_with_fresh_digest(tmp_path, change):
    case = build(tmp_path)
    _change(case.sources, change)
    seal(case)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("change", [
    lambda d: d.update(schema=True),
    lambda d: d.update(deno_build_sha256="0" * 64),
    lambda d: d.update(sources_sha256="f" * 64),
    lambda d: d.update(targets=[]),
    lambda d: d.update(targets=d["targets"] * 257),
    lambda d: d.update(extra="unknown"),
    lambda d: d["targets"].append(d["targets"][0]),
    lambda d: d["targets"][0].update(advisory="other"),
    lambda d: d["targets"][0].update(name="undefined"),
    lambda d: d["targets"][0].update(name=[]),
    lambda d: d["targets"][0].update(file="INDEX.js"),
    lambda d: d["targets"][0].update(id=GATEWAY),
    lambda d: d["targets"][0].update(id=CODEC + "_host@1.0.0"),
    lambda d: d["targets"][0].update(purl="pkg:npm/codec@1.2.4"),
    lambda d: d["targets"][0].update(line=True),
    lambda d: d["targets"][0].update(line=2),
    lambda d: d["targets"][0].update(source_sha256="a" * 64),
    lambda d: d["targets"][0].pop("advisory"),
])
def test_targets_need_the_exact_reviewed_export(tmp_path, change):
    case = build(tmp_path)
    _change(case.review, change)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("mode", ["no_roots", "unselected", "private_export", "peer_source", "peer_file"])
def test_missing_or_conflicting_provenance(tmp_path, mode):
    case = build(tmp_path, mode="peer")
    if mode == "no_roots":
        _change(case.approval, lambda d: d.update(roots=[]))
    elif mode == "unselected":
        _change(case.approval, lambda d: d["packages"].pop())
    elif mode == "private_export":
        data = read(case.sources)
        for package_row in data["packages"][1:]:
            package_row["source"] = "function decode() {}"
        write(case.sources, data)
        _change(case.review, lambda d: d.update(targets=[target(data["packages"][1])]))
    elif mode == "peer_source":
        _change(case.sources, lambda d: d["packages"][-1].update(source="export function decode() {}"))
    else:
        _change(case.sources, lambda d: d["packages"][-1].update(file="sub/index.js"))
    seal(case)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("specifier", ["fs", "crypto", "test", "module", "gateway", "path", "process", "sqlite"])
def test_builtin_or_self_name_cannot_route_to_alias(tmp_path, specifier):
    case = build(tmp_path)
    _change(case.lock, lambda d: d["npm"][GATEWAY].update(dependencies=[specifier + "@npm:" + CODEC]))
    _change(case.sources, lambda d: d["packages"][0].update(
        source=f'import {{decode}} from "{specifier}";\nexport function send() {{decode();}}\n'))
    seal(case)
    stats, proof = _attach(_review(case))
    assert stats["visited"] == 1
    assert proof["status"] == "unknown" and proof["reasons"] == ["unverified_dependency"]


@pytest.mark.parametrize("specifier", ["codec", "Alias", "alias/sub.js", "npm:codec@1.2.3", "https://private.invalid/a"])
def test_package_import_must_use_exact_dependency_name(tmp_path, specifier):
    case = build(tmp_path)
    _change(case.sources, lambda d: d["packages"][0].update(
        source=f'import {{decode}} from "{specifier}";\nexport function send() {{decode();}}\n'))
    seal(case)
    stats, proof = _attach(_review(case))
    assert stats["visited"] == 1 and proof["status"] == "unknown"
    assert "private.invalid" not in json.dumps([stats, proof])


@pytest.mark.parametrize("mode", ["unused_bad_import", "missing_export", "missing_module", "different_version"])
def test_static_link_failure_prevents_even_an_earlier_witness(tmp_path, mode):
    case = build(tmp_path)
    data = read(case.sources)
    if mode == "unused_bad_import":
        data["entry"]["source"] += 'import { unused } from "npm:private@1";\n'
    elif mode == "missing_export":
        data["entry"]["source"] += f'import {{ unused }} from "{ROOT}";\n'
    elif mode == "missing_module":
        data["packages"].pop(0)
    else:
        data["entry"]["source"] = data["entry"]["source"].replace(ROOT, ROOT + "1")
    write(case.sources, data)
    seal(case)
    stats, proof = _attach(_review(case))
    assert stats["visited"] == 1
    assert proof["status"] == "unknown" and not proof["witnesses"]
    assert proof["reasons"] == (["missing_export"] if mode == "missing_export" else ["unverified_dependency"])


@pytest.mark.parametrize("first,reason", [
    ("function guard() { return 1; }", None),
    ("function guard() { guard(); }", "uncertain_continuation"),
    ("function guard() { external(); }", "dynamic_dispatch"),
    ("function guard() { import('other'); }", "dynamic_import"),
])
def test_later_call_requires_prior_continuation(tmp_path, first, reason):
    case = build(tmp_path)
    _entry(case, f'import {{send}} from "{ROOT}";\n{first}\nguard();\nsend();')
    _, proof = _attach(_review(case))
    if reason is None:
        assert proof["status"] == "reachable"
    else:
        assert proof["status"] == "unknown" and reason in proof["reasons"]


@pytest.mark.parametrize("n", [62, 63, 64, 65, 100])
def test_depth_limit_preserves_unknown(tmp_path, n):
    case = build(tmp_path, mode="direct")
    lines = [f'import {{decode}} from "npm:{CODEC}";', "f0();"]
    for i in range(n):
        callee = "decode" if i == n - 1 else f"f{i + 1}"
        lines.append(f"function f{i}() {{ {callee}(); }}")
    _entry(case, "\n".join(lines))
    stats, proof = _attach(_review(case))
    assert stats["visited"] == min(n + 2, 65)
    if n <= 63:
        assert proof["status"] == "reachable" and len(proof["witnesses"][0]["steps"]) == n + 2
    else:
        assert proof["status"] == "unknown" and proof["reasons"] == ["call_depth_limit"]


@pytest.mark.parametrize("n", [1, 8, 9, 256, 257])
def test_many_exports_bound_witnesses_and_targets(tmp_path, n):
    case = build(tmp_path, mode="direct")
    data = read(case.sources)
    codec, = data["packages"]
    names = [f"f{i}" for i in range(n)]
    codec["source"] = "\n".join(f"export function {name}() {{}}" for name in names)
    data["entry"]["source"] = f'import {{{", ".join(names)}}} from "npm:{CODEC}";\n' + "\n".join(
        name + "();" for name in names)
    write(case.sources, data)
    targets = [target(codec, name=name, line=i + 1) for i, name in enumerate(names)]
    _change(case.review, lambda d: d.update(targets=targets))
    seal(case)
    if n > 256:
        with pytest.raises(ValueError):
            _review(case)
        return
    stats, proof = _attach(_review(case))
    assert stats["visited"] == n + 1
    assert proof["status"] == "reachable"
    assert proof["reasons"] == (["call_witness_limit"] if n > 8 else [])
    assert [w["steps"][-1]["name"] for w in proof["witnesses"]] == names[:8]


def test_both_peer_instances_can_be_reviewed_independently(tmp_path):
    case = build(tmp_path, mode="peer_gap")
    data = read(case.sources)
    gateway, first, second = data["packages"]
    gateway["source"] = ('import { decode as decodeA } from "alias";\nimport { decode as decodeB } from "spare";\n'
                         'export function send() { decodeA(); decodeB(); }\n')
    write(case.sources, data)
    _change(case.review, lambda d: d.update(targets=[target(first), target(second)]))
    seal(case)
    _, proof = _attach(_review(case))
    assert proof["status"] == "reachable" and proof["reasons"] == []
    assert [w["steps"][-1]["deno_id"] for w in proof["witnesses"]] == [
        review.digest(item["id"]) for item in (first, second)]


def test_repeated_advisory_cannot_reuse_a_target_or_mix_aliases(tmp_path):
    case = build(tmp_path)
    check = _review(case)
    row = _row(check)
    with pytest.raises(ValueError):
        _save(check, [row, _row(check, cve="OTHER-1", aliases=["TEST-1"])])
    _change(case.review, lambda d: d["targets"].append(dict(d["targets"][0], advisory="OTHER-1")))
    with pytest.raises(ValueError):
        _attach(_review(case), aliases=["OTHER-1"])


@pytest.mark.parametrize("change", ["ref", "extra", "removed", "digest", "inventory", "path"])
def test_changed_paths_and_observed_instances_refused(tmp_path, change):
    check = _review(build(tmp_path, mode="peer"))
    _, inventory, paths, _ = check.deno.scan()
    row = _row(check)
    if change == "ref":
        row["component_refs"][0] = "unknown"
    elif change == "extra":
        row["component_refs"].append("another")
    elif change == "removed":
        row["component_refs"].pop()
    elif change == "digest":
        inventory["input_sha256"] = "0" * 64
    elif change == "inventory":
        inventory["provider"] = "npm"
    else:
        paths.parents.clear()
    with pytest.raises(ValueError):
        check.attach(inventory, [row], paths)


@pytest.fixture(scope="module")
def saved(tmp_path_factory):
    case = build(tmp_path_factory.mktemp("deno-saved"), mode="ranked")
    check = _review(case)
    return _save(check, [_row(check), _row(check, purl="pkg:npm/gateway@2.0.0", cve="TEST-2")])


def _forged(project, bom, rows):
    stats = project["deno_calls"]
    stats["witness_sha256"] = review.witness_sha256(rows)
    stats["selection_sha256"] = review.selection_sha256(stats)
    with pytest.raises(ValueError):
        shadow_deno.validate(project, bom, rows)


@pytest.mark.parametrize("change", [
    lambda s: s.update(deno_version="2.9.9"),
    lambda s: s.update(deno_build_sha256="b" * 64),
    lambda s: s.update(lock_sha256="c" * 64),
    lambda s: s.update(sources_sha256="bad"),
    lambda s: s.update(review_sha256="bad"),
    lambda s: s.update(visited=True),
    lambda s: s.update(visited=4),
    lambda s: s.update(unmatched_reviews=1),
    lambda s: s.update(counts={"reachable": 1}),
    lambda s: s.update(reasons=["call_depth_limit"]),
    lambda s: s.update(reasons=["missing_export"]),
    lambda s: s.update(reasons=["invented"]),
    lambda s: s.update(parser_versions={}),
    lambda s: s.update(scope="inventory_only"),
    lambda s: s.update(runtime_proven=True),
    lambda s: s.update(extra="other"),
    lambda s: s.update(targets=[]),
    lambda s: s["targets"].append(s["targets"][0]),
    lambda s: s["targets"][0].update(advisory_sha256="d" * 64),
    lambda s: s["targets"][0].update(name_sha256="a" * 64),
    lambda s: s["targets"][0].update(component_ref=None),
    lambda s: s["targets"][0].update(line=True),
    lambda s: s["modules"].append(s["modules"][1]),
    lambda s: s["modules"][1].update(deno_id=s["modules"][2]["deno_id"]),
    lambda s: s["modules"][2].update(file="index.ts"),
    lambda s: s["modules"][2].update(source_sha256="e" * 64),
    lambda s: s["modules"][1].update(functions=2),
    lambda s: s["modules"][1].update(lines=2),
    lambda s: s["entry"].update(call_line=1),
    lambda s: s["entry"].update(name="start"),
    lambda s: s["visits"].pop(),
    lambda s: s["visits"][1].update(exported=False),
    lambda s: s["visits"][1].update(parent=True),
    lambda s: s["visits"][2].update(site=1),
    lambda s: s["visits"][2].update(parent=0),
    lambda s: s["visits"][2].update(parent=2),
    lambda s: s["visits"][2].update(name_sha256=s["visits"][1]["name_sha256"]),
    lambda s: s["visits"][2].update(line=2),
    lambda s: s["visits"][-1].update(parent=0),
])
def test_rehashed_traversal_and_target_contradictions_refused(saved, change):
    project, bom, rows = deepcopy(saved)
    change(project["deno_calls"])
    _forged(project, bom, rows)


@pytest.mark.parametrize("change", [
    lambda row, proof, path: row.update(cve="OTHER-1"),
    lambda row, proof, path: row.update(purl="pkg:npm/codec@1.2.4"),
    lambda row, proof, path: row.update(component_refs=[]),
    lambda row, proof, path: proof.update(status="unknown", is_reachable=None, witnesses=[]),
    lambda row, proof, path: proof.update(runtime_proven=True),
    lambda row, proof, path: proof.update(calls_evaluated=False),
    lambda row, proof, path: proof.update(reasons=["unreviewed_instances"]),
    lambda row, proof, path: proof["witnesses"].append(path),
    lambda row, proof, path: path.update(advisory="OTHER-1"),
    lambda row, proof, path: path.update(component_ref=path["steps"][1]["component_ref"]),
    lambda row, proof, path: path["steps"].pop(0),
    lambda row, proof, path: path["steps"].pop(2),
    lambda row, proof, path: path["steps"][0].update(line=True),
    lambda row, proof, path: path["steps"][1].update(call_line=3),
    lambda row, proof, path: path["steps"][1].update(source_sha256="b" * 64),
    lambda row, proof, path: path["steps"][1].update(file="other.js"),
    lambda row, proof, path: path["steps"][1].update(name="first"),
    lambda row, proof, path: path["steps"][2].update(deno_id=path["steps"][-1]["deno_id"]),
    lambda row, proof, path: path["steps"][-1].update(call_line=1),
    lambda row, proof, path: path["steps"][-1].update(extra="field"),
])
def test_rehashed_witness_contradictions_refused(saved, change):
    project, bom, rows = deepcopy(saved)
    row = rows[0]
    proof = row["deno_call_evidence"]
    change(row, proof, proof["witnesses"][0])
    _forged(project, bom, rows)
