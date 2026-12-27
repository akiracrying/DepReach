"""Carry reviewed Deno call evidence through public offline scans and advisory refreshes."""
from hashlib import sha256

import pytest

from scripts import ci, ci_data, shadow_candidates, watch
from tests.deno_calls_example import build, digest, read, seal, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")


def _scan(example, out, *, code=1, extra=()):
    assert ci.main([*example.args, "--fail-on", "any", *extra, "-o", str(out)]) == code
    return read(out / "summary.json")


@pytest.mark.parametrize("binding", ["using test = null;", "abstract class test {}", "await test();",
                                     'import { send as test } from "npm:gateway@2.0.0";'])
def test_late_binding_cannot_create_a_ranked_witness(tmp_path, binding):
    example = build(tmp_path)
    sources = read(example.sources)
    sources["entry"]["source"] = ('import { send as test } from "npm:gateway@2.0.0";\n'
                                  f'function f() {{ return test(); {binding} }}\nf();\n')
    write(example.sources, sources)
    seal(example)
    saved = tmp_path / "out"
    if binding.startswith(("import", "await")):
        summary = _scan(example, saved, code=4)
        assert summary["errors"] and not summary["findings"]
        return
    _scan(example, saved)
    row, = read(saved / "findings.json")
    proof = row["deno_call_evidence"]
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert shadow_candidates.collect(saved, 8) == (1, [], {"unconfirmed_target": 1})


@pytest.mark.parametrize("case,status", [
    ("reachable", "reachable"), ("direct", "reachable"), ("unused", "no_path_found"), ("dynamic", "unknown"),
    ("shortcut", "unknown"), ("other", "unsupported"), ("peer", "reachable"), ("peer_gap", "unknown"),
])
def test_reviewed_deno_path(tmp_path, case, status):
    example = build(tmp_path, mode=case)
    out = tmp_path / "out"
    summary = _scan(example, out)
    project, = summary["projects"]
    assert project["provider"] == "deno" and summary["coverage"] == "partial"
    calls = project["deno_calls"]
    assert calls["scope"] == "deno_esm_static_v1" and calls["runtime_proven"] is False
    assert calls["deno_version"] == "2.9.10" and calls["counts"] == {status: 1}
    assert calls["lock_sha256"] == project["input_sha256"] == digest(example.lock)
    assert calls["deno_build_sha256"] == project["deno_build"]["build_sha256"] == digest(example.approval)
    assert calls["review_sha256"] == digest(example.review) and calls["sources_sha256"] == digest(example.sources)
    assert set(calls["parser_versions"]) == {"tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript"}
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert {k for k in row if k.endswith("_evidence")} == {"deno_call_evidence"}
    proof = row["deno_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["calls_evaluated"] is (status != "unsupported")
    routes = row["dependency_paths"]
    assert len(routes) == (2 if case.startswith("peer") else 1)
    assert all(r["status"] == "resolved" and len(r["steps"]) == (1 if case == "direct" else 2) for r in routes)
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["deno_call_evidence"] == proof
    assert "Deno static call review" in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Deno static call review" in page and "Deno 2.9.10" in page
    assert not any(b"return decode" in f.read_bytes() for f in out.rglob("*") if f.is_file())
    if status == "reachable":
        witness, = proof["witnesses"]
        chain = witness["steps"]
        target, = read(example.review)["targets"]
        assert chain[-1]["source_sha256"] == target["source_sha256"]
        assert chain[-1]["deno_id"] == sha256(target["id"].encode()).hexdigest()
        route, = [r for r in routes if r["component_ref"] == witness["component_ref"]]
        assert route["deno"]["deno_id"] == chain[-1]["deno_id"]
        assert [s["component_ref"] for s in chain[1:]] == [s["to"] for s in route["steps"]]
        assert [s["name"] for s in chain] == (["@init", "decode"] if case == "direct"
                                               else ["@init", "send", "decode"])
        assert [s["call_line"] for s in chain] == [2] * (len(chain) - 1) + [None]
        assert all(s["source_sha256"] in page for s in chain)
    else:
        assert proof["witnesses"] == []
    reason = {"peer": "unreviewed_instances", "peer_gap": "unreviewed_instances", "dynamic": "dynamic_import",
              "shortcut": "unverified_dependency", "other": "no_reviewed_deno_target"}.get(case)
    assert proof["reasons"] == ([reason] if reason else [])


@pytest.mark.parametrize("case", ["reachable", "unused", "other", "dynamic", "peer", "peer_gap"])
def test_refresh_preserves_deno_graph_without_replaying_calls(tmp_path, case):
    example = build(tmp_path, mode=case)
    saved, dest = tmp_path / "out", tmp_path / "again"
    previous, = _scan(example, saved)["projects"]
    assert watch.main([str(saved), *example.args[1:4], "--previous-advisories", str(example.db),
                       "-o", str(dest)]) == 0
    before, = read(saved / "findings.json")
    after, = read(dest / "findings.json")
    before.pop("deno_call_evidence")
    assert before == after
    assert not read(dest / "watch.json")["events"]
    current, = read(dest / "summary.json")["projects"]
    assert "deno_calls" not in current
    for key in ("deno_graph_sha256", "deno_build", "deno_counts"):
        assert previous[key] == current[key]
    assert watch._load(dest)[0]["findings"]


@pytest.mark.parametrize("flag", ["--deno-build", "--deno-sources", "--deno-reviewed-targets"])
@pytest.mark.parametrize("case", ["missing", "repeated"])
def test_require_dedicated_profile(tmp_path, flag, case):
    example = build(tmp_path)
    index = example.args.index(flag)
    if case == "missing":
        del example.args[index:index + 2]
    else:
        example.args += example.args[index:index + 2]
    with pytest.raises(SystemExit) as exc:
        _scan(example, tmp_path / "out")
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("flags", [["--apply"], ["--base-root", "."], ["--omit-dev"], ["--github-actions"],
                                   ["--node-version", "24.0.0"], ["--gleam-build", "other"],
                                   ["--shards-build", "other"], ["--npm-typescript", "node24-strip"]])
def test_other_profiles_cannot_supply_a_deno_review(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        _scan(build(tmp_path), tmp_path / "out", extra=flags)
    assert exc.value.code == 2


@pytest.mark.parametrize("change", ["target", "unapproved", "profile", "parent", "line", "symbol",
                                    "extension", "source", "digest", "foreign", "root", "duplicate"])
def test_contradictions_fail_before_advisory_access(tmp_path, change, monkeypatch):
    example = build(tmp_path)
    sources, review = read(example.sources), read(example.review)
    parent, leaf = sources["packages"]
    target, = review["targets"]
    if change == "target":
        target["id"] = parent["id"]
    elif change == "unapproved":
        leaf["id"] += "_host@1.2.3"
    elif change == "profile":
        sources["deno_version"] = "2.0.0"
    elif change == "parent":
        parent["file"] = "../index.js"
    elif change == "line":
        target["line"] = True
    elif change == "symbol":
        target["name"] = "missing"
    elif change == "extension":
        sources["entry"]["file"] = "main.tsx"
    elif change == "source":
        leaf["source"] += "\n"
    elif change == "digest":
        target["source_sha256"] = "0" * 64
    elif change == "foreign":
        review["untrusted"] = "secret-marker"
    elif change == "root":
        write(example.approval, dict(read(example.approval), roots=[]))
    else:
        review["targets"].append(target)
    write(example.sources, sources)
    write(example.review, review)
    seal(example)
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("Unexpected lookup"))
    summary = _scan(example, tmp_path / "out", code=4)
    assert summary["errors"] and not summary["findings"]
