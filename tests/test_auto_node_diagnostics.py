"""Authored bounded CommonJS and ESM application observations."""
import pytest

from scripts import auto_evidence, auto_node
from tests.test_ci import write
from tests.test_ci_node_evidence import project
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def _mixed(root):
    write(root / "sub/package.json", {"name": "nested"})
    (root / "sub/hidden.cjs").write_bytes(b"require('demo').hidden()")
    write(root / "jsconfig.json", {"compilerOptions": {"paths": {"local": ["src"]}}})
    (root / "a.cjs").write_bytes(b"require('local').run();\n" * 257)
    (root / "z.cjs").write_bytes(b"require('demo').run()")


def test_capture_and_filter_boundary(tmp_path):
    _mixed(tmp_path)
    files, gaps, _, configs = auto_evidence._capture(tmp_path, auto_evidence._JS)
    assert set(files) == {"a.cjs", "z.cjs"}
    assert set(gaps) == {"custom_resolution_unchecked", "nested_project_skipped"}
    # Replay the original order to isolate pre-filter consumption of the call budget.
    issues = set()
    sites = [call for file in sorted(files) for call in auto_node._calls(file, files[file], issues)]
    assert len(sites) == 258 and sites[-1]["package"] == "demo"
    assert not auto_evidence._filter_aliases(sites[:256], configs, [])
    assert auto_evidence._filter_aliases(sites, configs, []) == [sites[-1]]


def test_imports_are_not_targets():
    from scripts import npm_call_diagnostics as diag

    item = diag._file("main.cjs", b"const a=require('demo');require(other);")
    assert item["verified_imports"] == item["unresolved_imports"] == 1
    assert item["calls"] == [] and item["direct"] == item["parent_only"] == item["reviewed_targets"] == 0
    assert not item["runtime_proven"]
    shadow = diag._file("main.cjs", b"function f(require){require('demo').run()}")
    assert shadow["verified_imports"] == 0 and not shadow["calls"]


@pytest.mark.parametrize("source,reason", [
    (b"\xff", "node_source_invalid"),
    (b"(" * 150 + b"require('demo')()" + b")" * 150, "node_syntax_limit"),
    (b"require('demo').run();" * 257, "node_call_limit"),
])
def test_local_limit(source, reason):
    from scripts import npm_call_diagnostics as diag

    item = diag._file("large.cjs", source)
    assert reason in item["gaps"]
    assert len(item["calls"]) == (256 if reason == "node_call_limit" else 0)
    clean = diag._file("clean.cjs", b"require('demo').run()")
    assert len(clean["calls"]) == 1 and not clean["gaps"]


def test_budget_order(tmp_path):
    from scripts import npm_call_diagnostics as diag

    _mixed(tmp_path)
    files, _, _, configs = auto_evidence._capture(tmp_path, auto_evidence._JS)
    calls, gaps = auto_node.analyze(files)
    assert len(calls) == 256 and gaps == ["node_call_limit"]
    assert [r["package"] for r in auto_evidence._filter_aliases(calls, configs, [])] == ["demo"]
    records = diag._observations(files)
    assert records == diag._observations(dict(reversed(list(files.items()))))
    assert len(records["a.cjs"]["calls"]) == 255 and records["a.cjs"]["gaps"] == ["node_call_limit"]
    assert len(records["z.cjs"]["calls"]) == 1


def _inputs(root, **kwargs):
    from scripts import npm_finding_review
    from tests.test_npm_finding_review import _scan

    return npm_finding_review._load(*_scan(root, **kwargs))[0][:3]


def test_commonjs_sibling(tmp_path):
    from scripts import npm_call_diagnostics as diag

    files = {"a.cjs": b"(" * 150 + b"require('demo')()" + b")" * 150,
             "b.cjs": b"require('demo').run()"}
    records, gaps = diag._join(files, *_inputs(tmp_path))
    assert gaps == ["node_syntax_limit"] and not records["a.cjs"]["direct"]
    assert records["b.cjs"]["direct_refs"] == ["npm-instance:node_modules/demo"]
    assert not records["b.cjs"]["reviewed_targets"]


@pytest.mark.parametrize("binding,expected", [
    ("const invoke = run;", 1), ("let invoke = run; invoke = other;", 0),
    ("const invoke = run; run = other;", 0),
])
def test_named_alias(tmp_path, binding, expected):
    from scripts import npm_call_diagnostics as diag

    source = "import {run} from 'demo'; " + binding + " invoke();"
    records, gaps = diag._join({"main.mjs": source.encode()}, *_inputs(tmp_path))
    result = records["main.mjs"]
    assert result["direct"] == expected
    assert result["verified_imports"] == 1
    assert ("node_call_unresolved" in gaps) == (expected == 0)
    assert not result["runtime_proven"]


def test_separate_resolution_scopes(tmp_path):
    from scripts import npm_call_diagnostics as diag

    source = b"import {run} from 'demo'; run()"
    files = {"app/main.mjs": source, "other/main.mjs": source}
    records, gaps = diag._join(files, *_inputs(tmp_path), configs={"other/tsconfig.json": b'{"extends":"external"}'})
    assert records["app/main.mjs"]["direct"] == 1
    assert records["other/main.mjs"]["direct"] == 0
    assert records["other/main.mjs"]["unresolved_imports"] == 1
    assert gaps == ["custom_resolution_unchecked"]


def test_actual_install_context(tmp_path):
    from scripts import npm_call_diagnostics as diag

    data = _inputs(tmp_path, version="1.0.0")
    call = b"require('demo').run()"
    records, _ = diag._join({"src/main.cjs": call}, *data)
    assert records["src/main.cjs"]["direct_refs"] == ["npm-instance:node_modules/demo"]
    # A nearer lock location contradicts the selected root route.
    data[1]["components"].append(dict(data[1]["components"][0], **{"bom-ref": "npm-instance:src/node_modules/demo"}))
    records, gaps = diag._join({"src/main.cjs": call}, *data)
    assert not records["src/main.cjs"]["direct"] and gaps


def test_parent_invocation_is_not_a_downstream_call(tmp_path):
    from scripts import npm_call_diagnostics as diag

    records, gaps = diag._join({"main.cjs": b"require('wrapper').run()"}, *_inputs(tmp_path))
    row = records["main.cjs"]
    assert row["parent_only"] == 1 and not gaps
    assert row["downstream_refs"] == ["npm-instance:node_modules/wrapper/node_modules/demo"]
    assert row["direct"] == row["reviewed_targets"] == 0


def test_guidance_privacy():
    from scripts import npm_call_diagnostics as diag

    text = diag.render({"gaps": [*diag._GUIDE, "secret-path"], "files": ["private-source"]})
    assert "secret" not in text and "private" not in text
    assert all(message in text for message in diag._GUIDE.values())
    assert len(text) < 2048


def test_cli_pins(tmp_path, capsys):
    import json
    from scripts import npm_call_diagnostics as diag
    from tests.test_npm_finding_review import _scan

    out, pin = _scan(tmp_path)
    root = tmp_path / "checkout"
    file = root / "private.cjs"
    file.write_bytes(b"require('demo').run('secret')")
    args = [str(out), "--summary-sha256", pin, "--root", str(root)]
    capsys.readouterr()
    assert diag.main(args + ["--snapshot"]) == 0
    args += ["--source-sha256", capsys.readouterr().out.strip(), "--json"]
    assert diag.main(args) == 0
    text = capsys.readouterr().out
    assert "secret" not in text and "private" not in text
    assert json.loads(text)["counts"]["direct"] == 1
    assert diag.main(args + ["--project", "2"]) == 4
    file.write_bytes(b"require('other').run()")
    assert diag.main(args) == 4


def test_saved_entry_binding(project):
    from hashlib import sha256
    from scripts import npm_call_diagnostics as diag
    from tests.test_ci_node_evidence import run

    _, out = run(project)
    pin = sha256((out / "summary.json").read_bytes()).hexdigest()
    result = diag.diagnose(out, pin, project, 1, diag._capture(project)[-1])
    assert result["counts"]["reviewed_targets"] == 1
    (project / "main.cjs").write_bytes(b"require('inner').other()")
    stale = diag.diagnose(out, pin, project, 1, diag._capture(project)[-1])
    assert stale["counts"]["reviewed_targets"] == 0 and "review_source_mismatch" in stale["gaps"]


def _service(root):
    from tests.test_npm_finding_review import _scan

    out, pin = _scan(root)
    checkout = root / "checkout"
    (checkout / "main.cjs").write_bytes(b"require('demo').run()")
    (checkout / "parent.cjs").write_bytes(b"require('wrapper').run()")
    (checkout / "dynamic.cjs").write_bytes(b"require(variable)")
    (checkout / "bundle.cjs").write_bytes(b"require('demo').run();" * 3000)
    for n in range(156):
        (checkout / f"part{n:03}.cjs").write_bytes(b"// independent authored application module\n")
    return out, pin, checkout


def test_service_counts(tmp_path, capsys):
    import json
    from scripts import npm_call_diagnostics as diag

    out, pin, root = _service(tmp_path)
    capsys.readouterr()
    args = [str(out), "--summary-sha256", pin, "--root", str(root)]
    assert diag.main(args + ["--snapshot"]) == 0
    assert diag.main(args + ["--source-sha256", capsys.readouterr().out.strip(), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["counts"] == dict(discovered=160, examined=128, unsupported_format=0,
                                    captured=128, parsed=128, skipped=32, verified_imports=2,
                                    unresolved_imports=1, direct=1, parent_only=1, reviewed_targets=0)
    assert result["status"] == "partial" and "source_limit" in result["gaps"]


@pytest.mark.parametrize("case", ["alias", "lock", "ambiguous"])
def test_no_credit(tmp_path, case):
    from scripts import npm_call_diagnostics as diag
    from tests.test_npm_finding_review import _scan

    out, pin = _scan(tmp_path)
    root = tmp_path / "checkout"
    folder = root / "src"
    folder.mkdir()
    source = b"import {run as f} from 'demo'; f();"
    if case == "alias":
        source = b"import {run as f} from 'demo'; f = replacement; f();"
    if case == "lock":
        write(folder / "package-lock.json", {})
    if case == "ambiguous":
        write(folder / "jsconfig.json", {"compilerOptions": {"paths": {"demo": ["local"]}}})
    (folder / "main.mjs").write_bytes(source)
    result = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1])
    counts = result["counts"]
    assert result["status"] == "partial" and result["gaps"]
    assert counts["direct"] == counts["parent_only"] == counts["reviewed_targets"] == 0
    assert counts["captured"] == int(case != "lock")


def test_repeatable_read_only(tmp_path, monkeypatch, capsys):
    from scripts import npm_call_diagnostics as diag
    from tests.test_ci import read

    out, pin, root = _service(tmp_path)
    capsys.readouterr()

    def forbidden(*args, **kwargs):
        pytest.fail("No package execution")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("os.system", forbidden)

    def contents():
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    before = contents()
    verdict = read(out / "summary.json")["exit_code"]
    args = [str(out), "--summary-sha256", pin, "--root", str(root),
            "--source-sha256", diag._capture(root)[-1], "--json"]
    assert diag.main(args) == 0
    first = capsys.readouterr().out
    assert diag.main(args) == 0 and capsys.readouterr().out == first
    assert contents() == before and read(out / "summary.json")["exit_code"] == verdict


def test_budget_comparison(tmp_path, monkeypatch):
    from scripts import auto_links

    project, bom, rows = _inputs(tmp_path)
    index = auto_links.prepare(bom, project)
    direct = {"z.cjs": b"require('demo').run()"}
    parent = {"b.cjs": b"require('wrapper').run()"}
    cases = [
        (direct, "package_call"),
        (parent, "parent_call"),
        ({**direct, "a.cjs": b"require('local').run();" * 257}, "package_call"),
        ({"bad.cjs": b"require(variable)"}, "unknown"),
        ({"bad.mjs": b"import {run} from 'demo'; run = other; run()"}, "unknown"),
        ({"deep.cjs": b"(" * 150 + b"require('demo')()" + b")" * 150}, "unsupported"),
    ]
    for old in (True, False):
        with monkeypatch.context() as context:
            if old:
                context.setattr(auto_node, "source_order", sorted)
            totals = dict(denominator=len(cases), wrong=0, abstained=0, unsupported=0, skipped=0, matched=0)
            for files, expected in cases:
                calls, gaps = auto_node.analyze(files)
                calls = auto_evidence._filter_aliases(calls, {"jsconfig.json": b'{"compilerOptions":{"paths":{"local":["x"]}}}'}, [])
                hits = {(ref, kind) for row in rows for ref in row["component_refs"]
                        if (kind := auto_links.link(row, ref, index, calls)[0]) != "unknown"}
                if hits:
                    totals["matched"] += 1
                    totals["wrong"] += len(hits) != 1 or next(iter(hits))[1] != expected
                elif "node_syntax_limit" in gaps:
                    totals["unsupported"] += 1
                else:
                    totals["abstained"] += 1
            assert totals == dict(denominator=6, wrong=0, abstained=3 if old else 2,
                                  unsupported=1, skipped=0, matched=2 if old else 3)


def test_documented_diagnostic(tmp_path, monkeypatch, capsys):
    import json
    from pathlib import Path
    import shlex
    from scripts import npm_call_diagnostics as diag

    doc = (Path(__file__).resolve().parents[1] / "docs/NPM_CALL_DIAGNOSTICS.md").read_text(encoding="utf8")
    commands = [shlex.split(line)[3:] for line in doc.splitlines()
                if line.startswith("python -m scripts.npm_call_diagnostics ") and "--profile" not in line]
    _, pin, _ = _service(tmp_path)
    monkeypatch.chdir(tmp_path)
    capsys.readouterr()
    values = {"$SUMMARY_SHA": pin}
    for cmd in commands:
        assert diag.main([values.get(k, k) for k in cmd]) == 0
        output = capsys.readouterr().out
        if "--snapshot" in cmd:
            values["$SOURCE_SHA"] = output.strip()
    result = json.loads(output)
    assert result["counts"]["direct"] == result["counts"]["parent_only"] == 1
    assert result["status"] == "partial"


@pytest.mark.parametrize("change", ["", "a.d.run=()=>1;", "const b={a}; b.a.d.run=other;"])
def test_object_method_change(tmp_path, change):
    from scripts import npm_call_diagnostics as diag
    from tests.test_npm_finding_review import _scan

    out, pin = _scan(tmp_path)
    root = tmp_path / "checkout"
    (root / "main.cjs").write_bytes(("const d=require('demo'); const a={d}; " + change + " d.run()").encode())
    result = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1])
    assert result["counts"]["direct"] == int(not change)
    assert ("node_call_unresolved" in result["gaps"]) == bool(change)


@pytest.mark.parametrize("wrapper,change,expected", [
    ("Object.freeze({d})", "", 1),
    ("Object.freeze({d}).d", "", 1),
    ("{z:Object.freeze({d})}", "a.z.d.run=()=>1;", 0),
    ("{z:Object.freeze({d})}", "", 1),
    ("Object.freeze({d}).d", "a.run=()=>1;", 0),
    ("Object.freeze({d})['d']", "a.run=()=>1;", 0),
    ("Object.freeze({})", "(Object.freeze({d}).d).run=()=>1;", 0),
    ("Object.freeze({})", "Object.assign(Object.freeze({d}).d,{run:()=>1});", 0),
    ("Object.freeze({})", "Object.assign((Object.freeze({d}).d),{run:()=>1});", 0),
    # One opaque wrapper cannot prove that its two fields are independent.
    ("Object.freeze({d,other:{}})", "a.other.x=42;", 0),
    ("Object.freeze({d})", "const b=Object.create(null); b.x=42;", 1),
    ("Object.freeze({d})", "const y={}; const z=Object.freeze({y}); z.y.foo=1;", 1),
    ("Object.freeze(true ? {d} : {})", "a.d.run=()=>1;", 0),
    ("Object.freeze((0,{d}))", "a.d.run=()=>1;", 0),
    ("Object.freeze({get d(){return d;}})", "a.d.run=()=>1;", 0),
    ("Object.freeze({})", "Object.freeze({d}).d.run=()=>1;", 0),
    ("(Object.freeze({d}))", "a.d.run=other;", 0),
    ("Object.freeze({})", "const {d:q}=Object.freeze({d}); q.run=other;", 0),
    ("Object.freeze({d})", "a.d.run=()=>1;", 0),
    ("Object.freeze({d,get x(){return 1}})", "a.d.run=other;", 0),
    ("Object.freeze((/* wrapper */ {d}))", "const b=a; b.d.run=other;", 0),
    ("Object.seal({item:d})", "a.item.run=other;", 0),
    ("Object.freeze({d})", "const b={a}; b.a.d.run=other;", 0),
    ("Object.freeze({d})", "const b={}; b.other=1;", 1),
])
def test_wrapped_object_method_change(tmp_path, wrapper, change, expected):
    from scripts import npm_call_diagnostics as diag
    from tests.test_npm_finding_review import _scan

    out, pin = _scan(tmp_path)
    root = tmp_path / "checkout"
    source = f"const d=require('demo'); const a={wrapper}; {change} d.run()"
    (root / "main.cjs").write_bytes(source.encode())
    result = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1])
    assert result["counts"]["direct"] == expected
    assert "node_call_unresolved" in result["gaps"]
