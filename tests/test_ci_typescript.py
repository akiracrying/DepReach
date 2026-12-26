"""Verify original TypeScript bytes through a reviewed npm scan and anonymous replay."""
from hashlib import sha256
import json

import pytest

from scripts import ci, reach_explain, shadow_candidates, shadow_provider
from tests.test_ci import read, write
from tests.test_ci_node_evidence import project
from tests.test_shadow_candidates import _rewrite


_REQUIRE = "const dep = require('inner');"
_FORWARD = "function forward(value: string): void { dep.run(value); }"
_PROFILE = ["--npm-typescript", "node24-strip"]


def _args(root, entry="main.cts", *, output="report"):
    return [str(root), "--offline", "--advisories", str(root.parent / "advisories.json"),
            "--fail-on", "any", "-o", str(root.parent / output),
            "--npm-reviewed-targets", str(root.parent / "targets.json"),
            "--npm-archive-cache", str(root.parent / "trusted-cache"), "--npm-entry-file", entry]


def _scan(root, entry, source, *, profile=True, output="report"):
    (root / entry).write_bytes(source.encode())
    args = _args(root, entry, output=output)
    assert ci.main([*args, *(_PROFILE if profile else [])]) == 1
    out = root.parent / output
    row, = read(out / "findings.json")
    stats = read(out / "summary.json")["projects"][0]["static_evidence"]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    return out, row, stats


@pytest.mark.parametrize("entry", ["main.cts", "main.ts"])
def test_original_typescript_call_spans_and_opaque_candidates(project, entry):
    manifest = project / "package.json"
    write(manifest, dict(read(manifest), type="commonjs"))
    prefix = 'const msg: string = "π🙂privateSourceValue"; '
    source = f"{_REQUIRE}\r\n{_FORWARD}\r\n{prefix}forward(msg);\r\n"
    out, row, stats = _scan(project, entry, source)
    evidence = row["reviewed_static_evidence"]
    assert evidence["status"] == "reviewed_static_path", (stats, evidence)
    assert not evidence["runtime_proven"] and not evidence["conditions_evaluated"]
    assert stats["typescript_profile"] == evidence["typescript_profile"] == "node24-strip"
    assert stats["typescript_modules"] == 1
    witness, = evidence["witnesses"]
    assert witness["entry"] == entry and witness["component_ref"] == row["component_refs"][0]
    start, call = witness["steps"]
    assert [s["target"]["qualified_name"] for s in (start, call)] == ["forward", "run"]
    assert start["target"]["source_sha256"] == sha256(_FORWARD.encode()).hexdigest()
    assert start["line"] == 3 and start["column"] == len(prefix.encode())
    for step, text in ((start, "forward(msg)"), (call, "dep.run(value)")):
        assert step["caller"]["module_source_sha256"] == sha256(source.encode()).hexdigest()
        assert source.encode()[step["start_byte"]:step["end_byte"]] == text.encode()
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["reviewedStaticEvidence"] == evidence and "codeFlows" not in result
    assert "Node 24 type stripping" in (out / "index.html").read_text(encoding="utf-8")
    assert "Node 24 type stripping" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(b in path.read_bytes() for b in (b"privateSourceValue", b"privateArgument", b"_verified_"))
    code, packets, _ = reach_explain.packets(out, 1)
    assert code == 1 and len(packets) == 1 and "inner" not in json.dumps(packets)
    code, candidates, omitted = shadow_candidates.collect(out, 1)
    assert code == 1 and len(candidates) == 1 and not omitted
    flags = candidates[0]["features"]
    assert flags["language"] == "typescript" and flags["path_status"] == "witnessed"
    assert shadow_provider.valid_features(flags)
    assert not shadow_provider.valid_features(dict(flags, test_status="observed"))
    for token in ("inner", "forward", entry, "private"):
        assert token not in json.dumps(candidates)
    _, original, initial = _scan(project, entry, source, profile=False, output="disabled")
    assert initial["input_sha256"] != stats["input_sha256"] and "typescript_profile" not in initial
    assert not original.pop("reviewed_static_evidence")["witnesses"]
    row.pop("reviewed_static_evidence")
    assert original == row


def test_explicit_typescript_import_preserves_application_intermediate_module(project):
    (project / "bridge.cts").write_text(f"{_REQUIRE}\n{_FORWARD}\nmodule.exports = {{forward}};", encoding="utf-8")
    out, row, stats = _scan(project, "main.cts", "const b = require('./bridge.cts'); b.forward('text');")
    witness, = row["reviewed_static_evidence"]["witnesses"]
    assert stats["typescript_modules"] == 2
    assert [s["caller"]["relative_file"] for s in witness["steps"]] == ["main.cts", "bridge.cts"]
    assert len(shadow_candidates.collect(out, 1)[1]) == 1


@pytest.mark.parametrize("entry,source", [
    ("main.mts", "import type { run } from 'inner'; run();"),
    ("main.cts", _REQUIRE + "\n" + _FORWARD),
    ("main.cts", _REQUIRE + "\nfunction local(dep: any) { dep.run(); }"),
    ("main.cts", "enum Mode { Enabled } " + _REQUIRE + " dep.run();"),
    ("main.cts", "class Token { constructor(public key: string) {} } " + _REQUIRE + "dep.run();"),
    ("main.ts", _REQUIRE + " dep.run();"),
    ("main.cts", "const dep = require('./bridge'); dep.forward();"),
])
def test_typescript_unknown_is_not_a_negative_or_a_witness(project, entry, source):
    (project / "bridge.ts").write_text(f"{_REQUIRE} {_FORWARD}\nmodule.exports = {{forward}};", encoding="utf-8")
    out, row, stats = _scan(project, entry, source)
    evidence = row["reviewed_static_evidence"]
    assert evidence["status"] == "unknown" and not evidence["witnesses"] and evidence["is_reachable"] is None
    assert stats["typescript_profile"] == "node24-strip"
    assert reach_explain.packets(out, 1)[0] == 1


@pytest.mark.parametrize("entry", ["main.tsx", "main.d.ts", "main.d.cts", "main.js", "node_modules/private/main.ts",
                                   "main.D.ts", "main.D.mts", "main.D.cts", ".cts", "src/.ts"])
def test_typescript_entries_must_be_first_party_sources(project, entry):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(project, entry), *_PROFILE])
    assert exc.value.code == 2


@pytest.mark.parametrize("extra", [["--apply"], ["--base-root", "."], ["--node-version", "22.19.0"],
                                   ["--node-version", ""], ["--node-version", "24.00001.02"],
                                   ["--node-version", "24.999999999999999.0"],
                                   ["--node-version", "22.0.0", "--node-version", "24.0.0"],
                                   ["--npm-coverage", "external"], _PROFILE])
def test_explicit_typescript_profile_requires_one_dedicated_node24_review(project, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(project), *_PROFILE, *extra])
    assert exc.value.code == 2


@pytest.mark.parametrize("damage", ["profile", "package", "count", "entry", "runtime",
                                    "missing", "parser", "version", "extra_entry"])
def test_saved_typescript_profiles_cannot_be_relabelled(project, damage):
    out, row, stats = _scan(project, "main.cts", _REQUIRE + " dep.run();")
    evidence = row["reviewed_static_evidence"]
    if damage == "profile":
        del evidence["typescript_profile"]
    elif damage == "package":
        evidence["witnesses"][0]["steps"][-1]["target"]["relative_file"] = "module.cts"
    elif damage == "entry":
        evidence["witnesses"][0]["entry"] = "main.js"
    elif damage == "runtime":
        summary = read(out / "summary.json")
        write(out / "summary.json", dict(summary, node_version="22.20.0"))
    else:
        summary = read(out / "summary.json")
        review = summary["projects"][0]["static_evidence"]
        if damage == "missing":
            del review["parser_versions"]["tree-sitter-typescript"]
        elif damage == "parser":
            review["parser_versions"] = {"x": True}
        elif damage == "version":
            review["parser_versions"]["tree-sitter"] = True
        elif damage == "extra_entry":
            review["entries"].append("missing.cts")
        else:
            review["typescript_modules"] = 0
        write(out / "summary.json", summary)
    _rewrite(out, [row])
    with pytest.raises(ValueError):
        shadow_candidates.collect(out, 1)
