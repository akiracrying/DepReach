"""Bounded local npm diagnostics on explicitly typed, authored application files."""
import hashlib
import json

import pytest

from scripts import ci, npm_call_diagnostics as diag
from tests.test_ci import advisory, read, write
from tests.test_ci_risk import _project
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def _service(root, *, kind="commonjs", files=None, advisories=None):
    checkout = root / "checkout"
    _project(checkout, nested=True)
    package = checkout / "package.json"
    if kind is not None:
        write(package, dict(read(package), type=kind))
    for name, body in (files or {"main.js": "const d = require('demo'); function run(x){return d.run(x)}"}).items():
        source = checkout / name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(body.encode())
    db = write(root / "db.json", advisories or [advisory("npm")])
    out = root / "report"
    assert ci.main([str(checkout), "--offline", "--advisories", str(db), "--fail-on", "never", "-o", str(out)]) == 0
    return out, hashlib.sha256((out / "summary.json").read_bytes()).hexdigest(), checkout


def _inspect(data, profile="default"):
    out, pin, root = data
    stamp = diag.diagnose(out, pin, root, 1, None, profile=profile)
    return diag.diagnose(out, pin, root, 1, stamp["source_sha256"], profile=profile)


@pytest.mark.parametrize("kind,expected", [("commonjs", 1), ("module", 0)])
def test_pinned_scope(tmp_path, kind, expected):
    result = _inspect(_service(tmp_path, kind=kind))
    counts = result["counts"]
    assert result["profile"] == "default"
    assert counts["discovered"] == counts["captured"] == counts["examined"] == 1
    assert counts["direct"] == expected and counts["unsupported_format"] == 1 - expected


def test_automatic_capture(tmp_path):
    data = _service(tmp_path)
    out, pin, root = data
    result = _inspect(data, "expanded")
    assert result["counts"]["direct"] == 1
    files, _, _, configs = diag.auto_evidence._capture(root, diag.auto_evidence._JS)
    assert result["source_sha256"] == diag._automatic_digest(files, configs)
    with pytest.raises(ValueError):
        diag.diagnose(out, pin, root, 1, diag._capture(root)[-1], profile="expanded")


def test_first_loss(tmp_path):
    result = _inspect(_service(tmp_path, files={"a.js": "const d = require('demo');",
                                                "b.js": "require('demo').run()",
                                                "c.js": "require(name)", "d.ts": "const x=1;"}))
    assert {row["first_loss"] for row in result["files"]} == {
        "no_static_call", "target_mapping", "import_resolution", "format"}
    assert "require(" not in json.dumps(result)


def test_lock_bindings(tmp_path):
    result = _inspect(_service(tmp_path, files={"src/main.js": "require('demo');require('other').run();"}))
    item, = result["files"]
    assert item["lock_bindings"] == 1 and item["needs_scope"] == 1
    assert "binding_scope_missing" in result["gaps"] and not item["direct"]


@pytest.mark.parametrize("specifier,expected", [("demo/codec", 1), ("demo/../other", 0), ("demo/node_modules/x", 0)])
def test_subpath_with_nested_project(tmp_path, specifier, expected):
    data = _service(tmp_path, files={"src/main.js": f"const api=require('{specifier}');api.decode(1)",
                                     "sub/other.js": "require('demo').run()"})
    write(data[2] / "sub/package.json", {"name": "nested"})
    report = _inspect(data)
    row, = report["files"]
    assert row["direct"] == row["subpath_bindings"] == expected
    assert row["reviewed_targets"] == 0 and "nested_project_skipped" in report["gaps"]


@pytest.mark.parametrize("body,expected", [
    ("const {run: invoke} = require('demo'); function process(x){return invoke(x)}", 1),
    ("let {run: invoke} = require('demo'); invoke = other; invoke(1)", 0),
    ("const {run: invoke} = require('demo'); function local(invoke){invoke(1)}", 0),
])
def test_destructured_call(tmp_path, body, expected):
    report = _inspect(_service(tmp_path, files={"src/main.js": body}))
    row, = report["files"]
    assert row["direct"] == expected and row["lock_bindings"] == 1
    assert ("node_call_unresolved" in row["gaps"]) == (not expected)
    assert not row["reviewed_targets"]


def test_separate_project_contexts(tmp_path):
    root = tmp_path / "services"
    root.mkdir()
    for name, version in (("a", "1.0.0"), ("b", "1.1.0")):
        service = root / name
        _project(service, version=version)
        (service / "main.cjs").write_bytes(b"require('demo').run()")
        # Keep the second consumer on a separate nested copy.
        from tests.test_ci_risk import _installed
        path = service / "package-lock.json"
        data = read(path)
        data["packages"]["node_modules/wrapper/node_modules/demo"] = _installed("demo", "1.0.0")
        write(path, data)
    out = tmp_path / "report"
    db = write(tmp_path / "db.json", [advisory("npm")])
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--fail-on", "never", "-o", str(out)]) == 0
    pin = hashlib.sha256((out / "summary.json").read_bytes()).hexdigest()
    identities = set()
    for number, name in enumerate(("a", "b"), 1):
        folder = root / name
        source = diag._capture(folder)[-1]
        result = diag.diagnose(out, pin, folder, number, source)
        assert result["counts"]["direct"] == 1
        identities.add((result["project_id"], result["files"][0]["direct_refs"][0]))
        with pytest.raises((ValueError, diag.auto_evidence._Gap)):
            diag.diagnose(out, pin, folder, 3 - number, source)
    assert len(identities) == 2


def test_rank_distinct_copies(tmp_path):
    data = _service(tmp_path, files={"main.js": "require('wrapper').run()"})
    result = _inspect(data)
    assert result["ranking"]["without_direct_hint"] == 2
    assert result["ranking"]["parent_only"] == 1
    assert "parent" in result["ranking"]["next_steps"][0]
    row = {"component_refs": ["one", "two"]}
    ranked = diag._rank([row, row], {}, set(diag._GUIDE))
    assert ranked["without_direct_hint"] == 2 and len(ranked["next_steps"]) == 3


def test_selected_table(tmp_path, capsys):
    out, pin, root = _service(tmp_path, files={"src/main.js": "require('demo').run();require('wrapper').run()"})
    source = diag._capture(root)[-1]
    capsys.readouterr()
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", source, "--installation"]
    assert diag.main(args + ["node_modules/wrapper/node_modules/demo", "--json"]) == 0
    text = capsys.readouterr().out
    result = json.loads(text)
    assert result["summary_sha256"] == pin and result["source_sha256"] == source
    assert result["counts"]["direct"] == 0 and result["counts"]["parent_only"] == 1
    assert result["files"][0]["downstream_refs"] == [result["installation_id"]]
    assert "main.js" not in text and "node_modules" not in text
    assert diag.main(args + ["node_modules/other"]) == 4


def test_text_groups(tmp_path):
    result = _inspect(_service(tmp_path, files={"private.js": "require('demo').run()",
                                                "private2.js": "require('demo').run()",
                                                "third.js": "require(name)"}))
    text = diag.render(result)
    assert text.count("target_mapping = 2 (example ") == 1
    assert "import_resolution = 1 (example " in text
    assert "private" not in text and "require(" not in text and str(tmp_path) not in text


def _large_service(root):
    files = {f"worker{i:03}.js": "const {run}=require('demo');\n"
             f"exports.worker{i} = function(value) {{ return run(value + {i}); }};" for i in range(155)}
    files.update({"main.js": "const d=require('demo'); d.run(1);",
                  "parent.js": "require('wrapper').run(1);",
                  "dynamic.js": "require(variable);",
                  "types.ts": "const text: string = 'unsupported';",
                  "bundle.js": "require('demo').run(1);\n" * 6000})
    return _service(root, files=files)


def test_large_profile_effect(tmp_path):
    data = _large_service(tmp_path)
    small = _inspect(data)
    large = _inspect(data, "expanded")
    for result, captured, parsed, direct in ((small, 128, 128, 125), (large, 160, 159, 156)):
        counts = result["counts"]
        assert counts["discovered"] == 160
        assert counts["captured"] == counts["examined"] == captured
        assert counts["parsed"] == parsed and counts["direct"] == direct
        assert counts["unsupported_format"] == counts["parent_only"] == counts["unresolved_imports"] == 1
        assert counts["skipped"] == 160 - captured and counts["reviewed_targets"] == 0
        assert sum(group["count"] for group in result["groups"].values()) == 160
    assert "node_syntax_limit" not in small["gaps"] and "node_syntax_limit" in large["gaps"]
    assert large["groups"]["parser"]["count"] == 1 and large["files_unlisted"] == 32
    assert large["status"] == small["status"] == "partial"


def test_changed_package_type_and_unapproved_scope(tmp_path, capsys):
    out, pin, root = _service(tmp_path)
    source = diag._capture(root)[-1]
    args = [str(out), "--summary-sha256", pin, "--source-sha256", source, "--root", str(root), "--json"]
    capsys.readouterr()
    assert diag.main(args) == 0
    assert json.loads(capsys.readouterr().out)["counts"]["direct"] == 1
    package = root / "package.json"
    write(package, dict(read(package), type="module"))
    assert diag.main(args) == 4
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "unknown" and "files" not in result


def test_commonjs_controls(tmp_path):
    files = {"direct.js": "require('demo').run()",
             "subpath.js": "require('demo/codec').run()",
             "invalid.js": "require('demo/../bad').run()",
             "dynamic.js": "require(name).run()",
             "shadow.js": "function f(require){require('demo').run()}",
             "unsupported.jsx": "const d=require('demo');d.run()"}
    result = _inspect(_service(tmp_path, files=files))
    items = {r["file_id"]: r for r in result["files"]}
    wrong = []
    for name in files:
        observed = items[hashlib.sha256(name.encode()).hexdigest()]
        if observed["direct"] != int(name in {"direct.js", "subpath.js"}):
            wrong.append(name)
    assert len(items) == 6 and not wrong
    assert result["counts"]["unsupported_format"] == 1
    assert result["counts"]["skipped"] == 0
    assert sum(not row["direct"] and row["first_loss"] != "format" for row in items.values()) == 3


def test_documented_expanded_commands(tmp_path, capsys, monkeypatch):
    from pathlib import Path
    import shlex

    doc = (Path(__file__).resolve().parents[1] / "docs/NPM_CALL_DIAGNOSTICS.md").read_text(encoding="utf8")
    commands = [shlex.split(line)[3:] for line in doc.splitlines()
                if line.startswith("python -m scripts.npm_call_diagnostics ") and "--profile expanded" in line]
    assert len(commands) == 2 and "export DEPREACH_CALLS_PROFILE=expanded" in doc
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
    assert result["profile"] == "expanded" and result["counts"]["direct"] == 1
    assert result["installation_id"] and result["summary_sha256"] == pin


@pytest.mark.parametrize("body", [
    "const a=[d];a[0].run=other;",
    "const b={...{},d};b.d.run=()=>1;",
    "const a={d};const b={...{},a};b.a.d.run=other;",
    "const b={...{},alias:d};b.alias.run=other;",
    "const a={d};const b={...a};b.d.run=()=>1;",
    "const a={d};const b={};b.a=a;b.a.d.run=other;",
    "const a={d};const b=[a];b[0].d.run=other;",
    "const a={};a.item=d;a.item.run=other;",
    "const a={d};a.d.run=()=>1;",
])
def test_nested_writes(tmp_path, body):
    result = _inspect(_service(tmp_path, files={"main.js": "const d=require('demo');" + body + "d.run();"}))
    assert result["counts"]["direct"] == 0
    assert "node_call_unresolved" in result["gaps"]


def test_cli_original_digest(tmp_path, capsys):
    from scripts import sca_brief

    out, pin, root = _service(tmp_path)
    assert sca_brief.main([str(out), "--calls-root", str(root), "--calls-revision", "a" * 40]) == 0
    brief = read(out / "sca-brief.json")
    source = brief["application_calls"]["projects"][0]["snapshot_sha256"]
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", source, "--json"]
    capsys.readouterr()
    assert diag.main(args + ["--installation", "node_modules/wrapper/node_modules/demo"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["source_sha256"] == source and report["selection_reason"] == "no_matching_source_call"
    assert diag.main(args + ["--installation", "node_modules/demo"]) == 0
    assert json.loads(capsys.readouterr().out)["counts"]["direct"] == 1
    (root / "main.js").write_bytes(b"require('demo').other()")
    assert diag.main(args) == 4


def test_separate_denominators(tmp_path):
    result = _inspect(_service(tmp_path, files={"one.js": "require('demo').run()",
                                                "two.js": "require('demo').run()"}))
    assert result["counts"]["direct"] == 2
    text = diag.render(result)
    assert "capture 2/2 files" in text and "parse 2/2 modules" in text
    assert "attribution 1/2 affected installations" in text
    assert "verified 0/0 saved targets" in text


def test_implicit_commonjs_scope(tmp_path):
    data = _service(tmp_path, kind=None, files={"src/main.js": "const d=require('demo'); d.run()",
                                                "module.js": "export const d=require('demo').run()",
                                                "child/owned.js": "require('demo').run()"})
    write(data[2] / "child/package.json", {"type": "module"})
    result = _inspect(data)
    assert result["counts"]["direct"] == 1 and result["counts"]["unsupported_format"] == 1
    assert result["counts"]["captured"] == 2 and "nested_project_skipped" in result["gaps"]


@pytest.mark.parametrize("change", ["", "rebound", "conditional", "ambiguous"])
def test_wrapper_entry(tmp_path, change):
    entry = "const invoke = require('./wrapper.js');\ninvoke(1);"
    wrapper = "const api = require('demo');\nmodule.exports = function(x){return api.run(x)};"
    if change == "rebound":
        entry = entry.replace("const", "let").replace("invoke(1)", "invoke=other;invoke(1)")
    if change == "conditional":
        wrapper = wrapper.replace("return api", "if(x) return api")
    if change == "ambiguous":
        entry = entry.replace("./wrapper.js", "./wrapper")
    out, pin, root = _service(tmp_path, files={"entry.js": entry, "wrapper.js": wrapper})
    result = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1], entry="entry.js")
    assert result["wrapper_observed"] == (not change)
    assert ("wrapper_unresolved" in result["gaps"]) == bool(change)
    assert not result["counts"]["reviewed_targets"]


def test_chain_locations(tmp_path):
    out, pin, root = _service(tmp_path, files={
        "entry.js": "const w=require('./wrapper.js');\nw(7)",
        "wrapper.js": "const d=require('demo');\nmodule.exports=function(x){\nreturn d.run(x)}",
    })
    result = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1], entry="entry.js")
    a, b = result["wrapper_chain"]
    assert (a["kind"], a["line"], b["kind"], b["line"]) == ("local_call", 2, "package_call", 3)
    assert a["file_id"] != b["file_id"] and a["source_sha256"] != b["source_sha256"]
    assert "reviewed advisory target" in diag.render(result) and "entry.js" not in str(result)
    other = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1], entry="entry.js",
                          installation="node_modules/wrapper/node_modules/demo")
    assert not other["wrapper_chain"]
    for index, slot in enumerate(("node_modules/demo", "node_modules/wrapper/node_modules/demo")):
        path = tmp_path / f"slot{index}.html"
        assert diag.main([str(out), "--summary-sha256", pin, "--root", str(root), "--entry", "entry.js",
                          "--installation", slot, "--source-sha256", result["source_sha256"], "--html", str(path)]) == 0
        html = path.read_text(encoding="utf8")
        assert "Selected dependency path" in html and "Next matching finding" in html
        if index:
            assert "node_modules/wrapper → node_modules/wrapper/node_modules/demo" in html
            assert "Trace the missing call" in html
        else:
            assert "Map the package call" in html
        assert ('data-usage="package"' in html) == (index == 0)
        assert ("Local call · line 2" in html and "Package call · line 3" in html) == (index == 0)
        if index:
            assert "Analysis is incomplete." in html
            assert html.index("Evidence and analysis limits") < html.index("wrapper_unresolved")
        assert ("Missing step · direct call" in html) == (index == 1)
        assert ("Missing step · reviewed advisory target" in html) == (index == 0)


def test_import_breakdown(tmp_path):
    result = _inspect(_service(tmp_path, files={"main.js": """
        require('node:fs'); require('os'); require('./helper'); require('#custom');
        require(dynamic); require('demo').run();
    """}))
    assert result["import_categories"] == dict(builtin=2, excluded=1, alternate=1, unresolved=1)
    assert result["counts"]["verified_imports"] == result["counts"]["direct"] == 1
    assert "Imports builtin = 2" in diag.render(result)


def test_missing_parent_edge(tmp_path):
    from tests.test_npm_finding_review import _scan

    out, pin = _scan(tmp_path, edit=lambda p: p["node_modules/wrapper"].pop("dependencies"))
    root = tmp_path / "checkout"
    (root / "main.cjs").write_bytes(b"require('wrapper').run()")
    result = diag.diagnose(out, pin, root, 1, diag._capture(root)[-1],
                           installation="node_modules/wrapper/node_modules/demo")
    assert result["edge_gap"] == dict(reason="missing_incoming_edge", component_id=result["installation_id"],
                                      hops_from_copy=0)
    assert result["counts"]["parent_only"] == 0
    cycle = {"dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": ["a"]}]}
    assert diag._edge_gap(cycle, "a")["reason"] == "unresolved_chain"


def test_operator_summary(tmp_path, capsys):
    data = _service(tmp_path, files={"confidential.js": "require('demo').run('private')"})
    out, pin, root = data
    stamp = _inspect(data)["source_sha256"]
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", stamp]
    capsys.readouterr()
    assert diag.main(args + ["--json"]) == 0
    full = capsys.readouterr().out.rstrip("\r\n")
    assert diag.main(args + ["--operator-summary"]) == 0
    text = capsys.readouterr().out
    brief = json.loads(text)
    assert brief["diagnostics_sha256"] == hashlib.sha256(full.encode()).hexdigest()
    assert (brief["summary_sha256"], brief["source_sha256"]) == (pin, stamp)
    assert brief["progress"] == json.loads(full)["progress"]
    assert not brief["runtime_proven"] and len(text) < 4096
    assert all(key not in text for key in ('"files":', "confidential", "private", "require("))
    (root / "confidential.js").write_bytes(b"")
    assert diag.main(args + ["--operator-summary"]) == 4
    assert "progress" not in json.loads(capsys.readouterr().out)


def test_duplicate_advisories_at_call_limit(tmp_path):
    files = {"main.js": "const d = require('demo');\n" + "d.run();\n" * 257}
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    single = _inspect(_service(tmp_path / "one", files=files))
    records = [advisory("npm"), dict(advisory("npm"), id="TEST-2", aliases=[])]
    data = _service(tmp_path / "two", files=files, advisories=records)
    repeated = _inspect(data)
    assert repeated == _inspect(data)
    assert single["summary_sha256"] != repeated["summary_sha256"]
    for key in ("counts", "progress", "groups", "ranking", "files", "gaps"):
        assert single[key] == repeated[key]
    assert repeated["status"] == "partial" and "node_call_limit" in repeated["gaps"]
    assert repeated["files"][0]["first_loss"] == "call_budget"
    assert repeated["counts"]["direct"] == 1
    assert repeated["files"][0]["call_sites"] == 256


def test_pinned_html(tmp_path):
    data = _service(tmp_path)
    out, pin, root = data
    stamp = _inspect(data)["source_sha256"]
    original = (out / "index.html").read_bytes()
    target = tmp_path / "combined.html"
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", stamp, "--html"]
    assert diag.main(args + [str(target)]) == 0
    page = target.read_text(encoding="utf8")
    assert "Direct package calls 1" in page and "Reviewed targets 0" in page
    assert "Evidence and analysis limits" in page and stamp in page
    assert "Source files captured 1 of 1" in page and "require(" not in page
    assert diag.main(args + [str(target)]) == 4
    assert diag.main(args + [str(out / "other.html")]) == 4
    (root / "main.js").write_bytes(b"")
    assert diag.main(args + [str(tmp_path / "changed.html")]) == 4
    assert not (tmp_path / "changed.html").exists()
    assert original == (out / "index.html").read_bytes()


def test_html_comparison(tmp_path):
    data = _service(tmp_path)
    out, pin, root = data
    stamp = _inspect(data)["source_sha256"]
    path = tmp_path / "compare.html"
    second = tmp_path / "second"
    second.mkdir()
    after, after_pin, _ = _service(second)
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", stamp,
            "--installation", "node_modules/demo", "--advisory", read(out / "findings.json")[0]["cve"],
            "--after", str(after), "--html", str(path), "--after-sha256"]
    assert diag.main(args + ["0" * 64]) == 4 and not path.exists()
    assert diag.main(args + [after_pin]) == 0
    assert "Selected version unchanged and still affected" in path.read_text(encoding="utf8")


def test_html_rechecks_risk_bytes_before_writing(tmp_path, monkeypatch):
    from scripts import ci_html

    data = _service(tmp_path)
    out, pin, root = data
    stamp = _inspect(data)["source_sha256"]
    path = tmp_path / "combined.html"
    write_report = ci_html.write_report

    def change(*args, **kwargs):
        (out / "project-0001/open-risks.json").write_bytes(b"[]")
        return write_report(*args, **kwargs)

    monkeypatch.setattr(ci_html, "write_report", change)
    assert diag.main([str(out), "--summary-sha256", pin, "--root", str(root),
                      "--source-sha256", stamp, "--html", str(path)]) == 4
    assert not path.exists()


def test_html_directory(tmp_path):
    data = _service(tmp_path)
    out, pin, root = data
    stamp = _inspect(data)["source_sha256"]
    path = tmp_path / "final"
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", stamp, "--html-dir"]
    assert diag.main(args + [str(root / "bad")]) == 4
    assert diag.main(args + [str(path)]) == 0
    assert list(path.iterdir()) == [path / "index.html"]
    page = (path / "index.html").read_bytes()
    assert b"Application usage" in page and b'class="finding"' in page
    assert diag.main(args + [str(path)]) == 4 and (path / "index.html").read_bytes() == page


def test_html_revision(tmp_path):
    from scripts import sca_brief

    out, pin, root = _service(tmp_path)
    revision = "a" * 40
    assert sca_brief.main([str(out), "--calls-root", str(root), "--calls-revision", revision]) == 0
    brief = out / "sca-brief.json"
    stamp = read(brief)["application_calls"]["projects"][0]["snapshot_sha256"]
    path = tmp_path / "revision.html"
    args = [str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", stamp,
            "--html", str(path), "--brief-sha256", hashlib.sha256(brief.read_bytes()).hexdigest(), "--revision"]
    assert diag.main(args + ["b" * 40]) == 4 and not path.exists()
    assert diag.main(args + [revision]) == 0
    assert f"Workflow revision <code>{revision}</code>" in path.read_text(encoding="utf8")


@pytest.mark.parametrize("target", ["node_modules/demo", "node_modules/wrapper/node_modules/demo"])
def test_html_parent(tmp_path, target):
    data = _service(tmp_path, files={"parent.js": "require('wrapper').run(1)"})
    out, pin, root = data
    stamp = _inspect(data)["source_sha256"]
    path = tmp_path / "parent.html"
    assert diag.main([str(out), "--summary-sha256", pin, "--root", str(root), "--source-sha256", stamp,
                      "--installation", target, "--html", str(path)]) == 0
    page = path.read_text(encoding="utf8")
    nested = "wrapper" in target
    assert ("Observed a call to the parent <code>node_modules/wrapper</code>" in page) == nested
    assert ("Parent call source" in page) == nested
    assert "Reviewed targets 0" in page and "parent.js" not in page
