"""Verify automatic evidence against real offline CI artifacts."""
from hashlib import sha256
import json
import os

import pytest

from scripts import action_explain, auto_evidence, dependency_explain, sca_brief
from tests.test_ci import advisory, npm, read, repo, run, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _brief(monkeypatch, root, out, revision="a" * 40):
    original = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    with monkeypatch.context() as context:
        context.setenv("DEPREACH_CALLS_ROOT", str(root))
        context.setenv("DEPREACH_CALLS_REVISION", revision)
        assert sca_brief.main([str(out)]) == 0
    assert all(p.read_bytes() == data for p, data in original.items())
    return read(out / "sca-brief.json")


def _require_node_grammars():
    # The parser loads both grammars even for a single JavaScript source.
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_javascript")
    pytest.importorskip("tree_sitter_typescript")


@pytest.mark.parametrize("missing", ["tree_sitter_javascript", "tree_sitter_typescript"])
def test_missing_node_grammar_keeps_python_evidence(repo, monkeypatch, missing):
    import sys
    from scripts import javascript_syntax

    npm(repo / "web")
    (repo / "app.py").write_bytes(b"import demo\ndemo.run()\n")
    (repo / "web/app.js").write_bytes(b"require('parent').send()")
    code, out, _ = run(repo, "--fail-on", "high")
    monkeypatch.setitem(sys.modules, missing, None)
    monkeypatch.setattr(javascript_syntax, "_language", javascript_syntax._language.__wrapped__)
    data = _brief(monkeypatch, repo, out)
    assert data["scan_exit_code"] == code == 1
    assert data["application_calls"]["projects"][1]["gaps"] == ["node_parser_unavailable"]
    py, js = data["entries"]
    assert py["application"]["kind"] == "package_call"
    assert js["application"] == {"kind": "unknown", "sites": []}


def test_automatic_mixed_checkout_keeps_parent_and_package_separate(repo, monkeypatch):
    _require_node_grammars()
    npm(repo / "web")
    data = b"import demo as local\nlocal.example('private-string')\n"
    (repo / "private&name.py").write_bytes(data)
    (repo / "web" / "entry.js").write_text("import {run} from 'parent'; run()")
    (repo / "web" / "feature").mkdir()
    write(repo / "web" / "feature" / "package.json", {})
    (repo / "web" / "feature" / "entry.js").write_text("import {nested} from 'parent'; nested()")
    code, out, _ = run(repo, "--fail-on", "high")
    assert code == 1
    result = _brief(monkeypatch, repo, out)
    assert result["scan_exit_code"] == 1
    assert result["counts"]["package_call"] == result["counts"]["parent_call"] == 1
    assert result["counts"]["critical_with_path"] == 0
    py, js = result["entries"]
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in (py, js))
    site, = py["application"]["sites"]
    assert site == {"package": "demo", "symbol": "demo.example", "line": 2, "file": "private&name.py",
                    "source_sha256": sha256(data).hexdigest()}
    assert js["application"]["kind"] == "parent_call"
    parent, = js["application"]["sites"]
    assert parent["symbol"] == "parent.run"
    assert result["application_calls"]["workflow_revision"] == "a" * 40
    assert "nested_project_skipped" in result["application_calls"]["projects"][1]["gaps"]
    public = (out / "sca-brief.md").read_text(encoding="utf-8")
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    assert "private&amp;name.py:2" in page and "private&name.py" not in page
    assert "private-string" not in page + json.dumps(result)
    assert "private" not in public and "demo.example" not in public


@pytest.mark.parametrize("case", ["changed", "link", "limit", "collision", "revision", "race", "moved"])
def test_gaps_preserve_inventory_and_call_uncertainty(repo, monkeypatch, case):
    file = repo / "app.py"
    file.write_bytes(b"import demo\ndemo.run()\n")
    _, out, _ = run(repo)
    expected = "inputs_changed"
    if case == "changed":
        (repo / "requirements.txt").write_bytes(b"demo==2.0\n")
    if case == "link":
        expected = "unsafe_file"
        try:
            os.link(file, repo.parent / "other.py")
        except PermissionError:
            pytest.skip("This filesystem cannot create hard links")
    if case == "limit":
        expected = "file_limit"
        file.write_bytes(b"x" * (auto_evidence._MAX_SOURCE + 1))
    if case == "collision":
        expected = "ambiguous_python_inputs"
        (repo / "requirements-dev.txt").write_text("demo==2.0")
    if case == "revision":
        expected = "revision_unavailable"
    if case == "moved":
        (repo / "requirements.in").write_bytes(b"demo\n")
    if case == "race":
        from scripts import auto_python
        original = auto_python.analyze

        def edit(files):
            st = file.stat()
            file.write_bytes(file.read_bytes().replace(b"demo.run", b"demo.new"))
            os.utime(file, ns=(st.st_atime_ns, st.st_mtime_ns))
            return original(files)

        monkeypatch.setattr(auto_python, "analyze", edit)
    brief = _brief(monkeypatch, repo, out, "bad" if case == "revision" else "0" * 39 + "1")
    assert brief["application_calls"]["projects"][0]["gaps"] == [expected]
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    check = {
        "inputs_changed": "Rescan a fresh checkout",
        "unsafe_file": "Check for redirected paths",
        "file_limit": "Inspect oversized inputs",
        "ambiguous_python_inputs": "Identify the requirements file",
        "revision_unavailable": "Verify the checkout and its full commit SHA",
    }[expected]
    assert expected in page and check in page and "Next checks" in page
    assert brief["entries"][0]["application"] == {"kind": "unknown", "sites": []}


def test_project_links_follow_each_copy_after_prioritization(repo, monkeypatch):
    worker = repo / "worker"
    worker.mkdir()
    (worker / "requirements.txt").write_bytes((repo / "requirements.txt").read_bytes())
    (worker / "entry.py").write_bytes(b"import demo as alias\nalias.send()\n")
    code, out, _ = run(repo, "--fail-on", "high")
    brief = _brief(monkeypatch, repo, out)
    assert brief["scan_exit_code"] == code == 1
    first, second = brief["entries"]
    assert first["purl"] == second["purl"]
    assert [first["project_index"], second["project_index"]] == [2, 1]
    assert first["application"]["sites"][0]["symbol"] == "demo.send"
    assert second["application"] == {"kind": "unknown", "sites": []}

    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    _, called, missing = page.split("<article>")
    assert 'href="#2"' in called and "worker/requirements.txt" in called
    assert 'href="#1"' in missing.split("</article>")[0]
    assert '<li id="2"><code>worker/requirements.txt</code> · 1 file · No additional gaps' in page
    assert '<li id="1"><code>requirements.txt</code> · 0 files · no_application_sources' in page


@pytest.mark.parametrize("config", ["tsconfig.json", "jsconfig.json"])
def test_local_path_alias_does_not_count_as_package_use(tmp_path, monkeypatch, config):
    _require_node_grammars()
    from tests.test_auto_links import _npm

    root = tmp_path / "source"
    root.mkdir()
    (root / "entry.js").write_bytes(
        b"import {run} from 'leaf'; import {send} from 'parent'; run(); send();")
    (root / "local.js").write_bytes(b"export function run() { throw 'private'; }")
    write(root / config, {"compilerOptions": {"paths": {"leaf": ["./local.js"]}}})
    _npm(tmp_path)
    out = tmp_path / "out"
    data = _brief(monkeypatch, root, out)
    assert data["counts"]["package_call"] == 0
    assert data["counts"]["parent_call"] == 1
    parent, direct = data["entries"]
    assert direct["application"] == {"kind": "unknown", "sites": []}
    assert parent["application"]["sites"][0]["symbol"] == "parent.send"
    project, = data["application_calls"]["projects"]
    assert project["gaps"] == ["custom_resolution_unchecked", "node_path_alias"]
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    assert "leaf.run" not in page and "parent.send" in page and "private" not in page
    assert "Check which module the matching paths rule selects" in page


@pytest.mark.parametrize("key,blocked", [
    ("@team/leaf/*", True), ("@team/*/codec.js", True), ("@team/leaf/codec.js", True),
    ("@team/leaf", False), ("@team/leaf/codec.ts", False), ("other/*", False),
])
def test_subpath_aliases_only_hide_matching_import_spellings(tmp_path, monkeypatch, key, blocked):
    _require_node_grammars()
    from tests.test_auto_links import _npm

    root = tmp_path / "source"
    root.mkdir()
    (root / "app.js").write_bytes(
        b"import {run} from '@team/leaf/codec.js'; import {send} from '@team/leaf'; run(); send();")
    (root / "local.js").write_bytes(b"export function run() {}")
    write(root / "tsconfig.json", {"compilerOptions": {"paths": {key: ["./local.js"]}}})
    _npm(tmp_path, name="@team/leaf")
    data = _brief(monkeypatch, root, tmp_path / "out")
    symbols = {site["symbol"] for item in data["entries"] for site in item["application"]["sites"]}
    assert ("@team/leaf/codec.js.run" in symbols) is (not blocked)
    assert ("@team/leaf.send" in symbols) is (key != "@team/leaf")


@pytest.mark.parametrize("raw", [
    b'{', b'{"compilerOptions":{},"compilerOptions":{}}', b'{"extends":"../../private.json"}',
    b'{"compilerOptions":{"paths":{"leaf":"./local"}}}', b'{"compilerOptions":{"paths":{"**":["x"]}}}',
])
def test_opaque_config_abstains_only_in_its_directory(tmp_path, monkeypatch, raw):
    _require_node_grammars()
    from tests.test_auto_links import _npm

    root = tmp_path / "source"
    sub = root / "sub"
    sub.mkdir(parents=True)
    (root / "app.js").write_bytes(b"require('parent').send()")
    (sub / "app.js").write_bytes(b"require('leaf').run()")
    (sub / "jsconfig.json").write_bytes(raw)
    nested = sub / "service"
    nested.mkdir()
    write(nested / "package.json", {})
    write(nested / "tsconfig.json", {})
    (nested / "app.js").write_bytes(b"require('leaf').ignored()")
    _npm(tmp_path)
    original = auto_evidence._read

    def checked(path, limit):
        assert path.resolve().is_relative_to(root) and nested not in path.parents
        return original(path, limit)

    monkeypatch.setattr(auto_evidence, "_read", checked)
    data = _brief(monkeypatch, root, tmp_path / "out")
    project, = data["application_calls"]["projects"]
    assert project["gaps"] == ["custom_resolution_unchecked", "nested_project_skipped", "node_config_unresolved"]
    assert data["counts"]["package_call"] == 0 and data["counts"]["parent_call"] == 1
    assert "private.json" not in json.dumps(data)


@pytest.mark.parametrize("case,expected", [
    ("changed", "inputs_changed"), ("file", "file_limit"), ("files", "source_limit"),
    ("bytes", "source_limit"), ("walk", "directory_limit"), ("rules", "node_config_unresolved"),
])
def test_config_capture_is_bounded_and_rechecked(tmp_path, monkeypatch, case, expected):
    _require_node_grammars()
    from scripts import auto_node
    from tests.test_auto_links import _npm

    root = tmp_path / "source"
    root.mkdir()
    source = root / "app.js"
    source.write_bytes(b"require('leaf').run()")
    config = write(root / "tsconfig.json", {"compilerOptions": {"paths": {"other": ["./local.js"]}}})
    _npm(tmp_path)
    if case == "changed":
        analyze = auto_node.analyze

        def edit(files):
            result = analyze(files)
            config.write_bytes(config.read_bytes().replace(b"other", b"third"))
            return result

        monkeypatch.setattr(auto_node, "analyze", edit)
    elif case == "file":
        config.write_bytes(b" " * (auto_evidence._MAX_SOURCE + 1))
    elif case == "rules":
        monkeypatch.setattr(auto_evidence, "_MAX_ALIASES", 0)
    elif case == "walk":
        monkeypatch.setattr(auto_evidence, "_MAX_ENTRIES", 3)
    elif case == "files":
        monkeypatch.setattr(auto_evidence, "_MAX_FILES", 1)
    else:
        monkeypatch.setattr(auto_evidence, "_MAX_TOTAL", source.stat().st_size + config.stat().st_size - 1)
    data = _brief(monkeypatch, root, tmp_path / "out")
    assert expected in data["application_calls"]["projects"][0]["gaps"]
    assert all(item["application"] == {"kind": "unknown", "sites": []} for item in data["entries"])


@pytest.mark.parametrize("alias", ["inner", "unrelated"])
def test_ci_brief_consumers_keep_aliases_separate_from_reviewed_paths(tmp_path, monkeypatch, capsys, alias):
    _require_node_grammars()
    import shutil
    import subprocess

    from scripts.npm_paths import instance_ref
    from tests.test_action import BRIEF
    from tests.test_ci_evidence_bundle import _cli
    from tests.test_ci_node_coverage import _checkout, _DIRECT, _NESTED
    from tests.test_ci_setup import GL, preview
    from tests.test_node_reviewed import INNER, OTHER

    case = _checkout(tmp_path)
    (case.root / "main.cjs").write_text(_NESTED, encoding="utf-8")
    sub = case.root / "other"
    sub.mkdir()
    (sub / "app.cjs").write_text(_DIRECT, encoding="utf-8")
    (sub / "local.js").write_bytes(b"export function run() {}")
    write(sub / "jsconfig.json", {"compilerOptions": {"paths": {alias: ["./local.js"]}}})
    record, = read(case.db)
    record["database_specific"] = {"severity": "CRITICAL"}
    record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(case.db, [record])
    control = {"purl": "pkg:npm/inner@1.2.3", "advisory": record["id"], "upstream": "no_fix_available",
               "owner": "private-team", "review_by": "2099-01-01", "measures": ["Restrict access."],
               "reference": "https://example.invalid/assessment"}
    policy = write(tmp_path / "policy.json", {"schema_version": 1, "mitigations": [control]})
    gitlab = tmp_path / "gitlab"
    assert _cli(monkeypatch, case.root, case.db, gitlab, "--fail-on", "critical", "--mitigations", str(policy),
                "--npm-reviewed-targets", str(case.review), "--npm-archive-cache", str(case.cache),
                "--npm-entry-file", "main.cjs") == 1
    github = shutil.copytree(gitlab, tmp_path / "report")
    capsys.readouterr()
    workflow, _ = preview(case.root, capsys, *GL, "--sca", "--application-calls")
    script, = workflow["depreach-sca"]["script"]
    assert 'DEPREACH_CALLS_ROOT="$CI_PROJECT_DIR" DEPREACH_CALLS_REVISION="${CI_COMMIT_SHA-}"' in script
    assert '-I -B -m scripts.sca_brief "$report"' in script
    data = _brief(monkeypatch, case.root, gitlab)

    # Exercise the composite step without an external runner or subprocess.
    def invoke(command, cwd, env, **kwargs):
        assert command[1:] == ["-I", "-B", "-m", "scripts.sca_brief", github]
        with monkeypatch.context() as context:
            context.setattr(os, "environ", dict(env))
            assert sca_brief.main([str(github)]) == 0
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setenv("SCAN_OPTIONS", json.dumps({"work": str(tmp_path), "env": {}}))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    monkeypatch.setenv("GITHUB_WORKSPACE", str(case.root))
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    with monkeypatch.context() as step:
        step.setattr(subprocess, "run", invoke)
        exec(compile(BRIEF["run"], "action.yml", "exec"), {})
    for name in ("sca-brief.json", "sca-brief.html", "sca-brief.md"):
        assert (github / name).read_bytes() == (gitlab / name).read_bytes()
    assert data["scan_exit_code"] == 1 and data["policy_triggered"]
    by_ref = {e["component_ref"]: e for e in data["entries"]}
    nested, direct = by_ref[instance_ref(INNER)], by_ref[instance_ref(OTHER)]
    assert nested["status"] == "reviewed_static_path" and nested["application"]["kind"] == "parent_call"
    assert direct["status"] == "unknown"
    assert direct["application"]["kind"] == ("unknown" if alias == "inner" else "package_call")
    assert all(e["is_reachable"] is None and not e["runtime_proven"] for e in by_ref.values())
    assert data["counts"]["critical_with_path"] == 1 and data["counts"]["inconclusive"] == 1
    assert all(e["fix_status"] == "no_fix_available" and e["action"] == "contain" for e in by_ref.values())
    assert sca_brief.next_step(data) == sca_brief.NEXT_STEPS["contain"]
    page = (github / "sca-brief.html").read_text(encoding="utf-8")
    assert "outer.start" in page and "temporary restriction" in page
    assert page.count('href="#control-review"') == 2 and page.count('id="control-review"') == 1
    assert "affected feature" in page and "reversible control" in page and "keep the risk open" in page
    assert "baseline behavior" in page and "normal use" in page and "Repeat both checks" in page
    assert "Roll back on regression" in page and "owner to confirm" in page
    assert "UTC review date" in page and "Rescan every affected copy" in page
    assert "Restrict access." not in page and "example.invalid" not in page
    assert "control-review" not in json.dumps(data)
    assert ("node_path_alias" in page) is (alias == "inner")
    assert ("inner.run" in page) is (alias != "inner")
    assert "private-team" not in page and "privateSourceValue" not in page

    monkeypatch.setenv("DEPREACH_AI_MODE", "preview")
    monkeypatch.setenv("DEPREACH_AI_SCOPE", "auto")
    monkeypatch.setenv("DEPREACH_AI_PROVIDER", "openai")
    monkeypatch.setenv("DEPREACH_REVIEW_PRIORITY", "[[1, 1]]")
    assert action_explain.main([str(github)]) == 0
    request = read(github / "ai-review.json")
    assert request["dry_run"] and request["entries"] and request["scan_exit_code"] == 1
    summary = (tmp_path / "summary").read_text(encoding="utf-8")
    assert "temporary restriction" in summary
    for private in ("main.cjs", "other/app.cjs", "local.js", "outer.start", "inner.run",
                    "private-team", "privateSourceValue", "jsconfig.json"):
        assert private not in summary + json.dumps(request)


def test_sibling_aliases_and_capture_hashes_stay_with_their_manifest(tmp_path, monkeypatch):
    _require_node_grammars()
    import shutil

    root = tmp_path / "checkout"
    for service, key in (("orders", "parent"), ("payments", "absent")):
        folder = root / service
        npm(folder)
        (folder / "main.ts").write_bytes(b"import {send} from 'parent'; send()")
        (folder / "local.ts").write_bytes(b"export function send() {}")
        write(folder / "tsconfig.json", {"compilerOptions": {"paths": {key: ["./local.ts"]}}})
    write(tmp_path / "db.json", [advisory("npm", "leaf")])
    code, saved, _ = run(root, "--fail-on", "high")
    assert code == 1

    def capture(name):
        out = shutil.copytree(saved, tmp_path / name)
        data = _brief(monkeypatch, root, out)
        projects = {p["project_index"]: p for p in data["application_calls"]["projects"]}
        assert data["scan_exit_code"] == code and len(projects) == len(data["entries"]) == 2
        assert len({p["input_sha256"] for p in projects.values()}) == 1
        assert len({(e["component_ref"], e["purl"]) for e in data["entries"]}) == 1
        return {projects[e["project_index"]]["manifest"]: (projects[e["project_index"]], e["application"])
                for e in data["entries"]}

    first = capture("first")
    orders, payments = "orders/package-lock.json", "payments/package-lock.json"
    blocked, missing = first[orders]
    clear, parent = first[payments]
    assert blocked["snapshot_sha256"] != clear["snapshot_sha256"]
    assert "node_path_alias" in blocked["gaps"] and "node_path_alias" not in clear["gaps"]
    assert missing == {"kind": "unknown", "sites": []}
    assert parent["kind"] == "parent_call" and parent["sites"][0]["symbol"] == "parent.send"

    # Change only configuration bytes. Neither size nor timestamp identifies the new scope.
    path = root / "payments/tsconfig.json"
    stat = path.stat()
    path.write_bytes(path.read_bytes().replace(b"absent", b"parent"))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    second = capture("second")
    assert second[orders] == first[orders]
    assert second[payments][0]["snapshot_sha256"] == blocked["snapshot_sha256"]
    assert second[payments][1] == missing


def test_aliased_calls_keep_root_and_nested_installations_separate(tmp_path, monkeypatch):
    _require_node_grammars()
    from scripts.npm_paths import instance_ref
    from tests.test_auto_links import _npm

    root = tmp_path / "source"
    root.mkdir()
    write(root / "tsconfig.json", {})
    (root / "entry.js").write_bytes(
        b"import {run as direct} from 'leaf';\nimport {send as forward} from 'parent';\n"
        b"direct();\nforward('private-input');\n")
    _npm(tmp_path)
    out = tmp_path / "out"
    packets = dependency_explain.packets(out, 3)
    brief = _brief(monkeypatch, root, out)
    direct, nested = brief["entries"]
    assert direct["component_ref"] == instance_ref("node_modules/leaf")
    assert nested["component_ref"] == instance_ref("node_modules/parent/node_modules/leaf")
    assert direct["application"]["kind"] == "package_call"
    assert nested["application"]["kind"] == "parent_call"
    assert direct["application"]["sites"][0]["symbol"] == "leaf.run"
    assert nested["application"]["sites"][0]["symbol"] == "parent.send"
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    _, first, second = page.split("<article>")
    assert "leaf.run" in first and "parent.send" not in first
    assert "parent.send" in second and "entry.js:4" in second and "leaf.run" not in second
    assert page.count('href="#1"') == 2 and page.count('id="1"') == 1
    assert "custom_resolution_unchecked" in page and page.count("Review path aliases") == 1
    assert "private-input" not in page
    assert dependency_explain.packets(out, 3) == packets
    assert "parent.send" not in json.dumps(packets)


def test_coverage_is_bounded_escaped_and_read_only(repo, monkeypatch):
    from scripts import auto_report

    npm(repo)
    monkeypatch.setattr(sca_brief, "_LIMIT", 1)
    code, out, _ = run(repo, "--require-complete")
    brief = _brief(monkeypatch, repo, out)
    assert brief["scan_exit_code"] == code == 3 and brief["omitted"] == 1
    saved = (out / "sca-brief.json").read_bytes()
    project, other = brief["application_calls"]["projects"]
    project["manifest"] = "x" * 480 + '"><a href="https://invalid">'
    project["gaps"] = ['future<script>', "node_parser_unavailable", "workspace_resolution",
                       "python_parse_error"] * 100
    other["gaps"] = []
    before = json.dumps(brief)
    page = auto_report.render(brief)
    assert json.dumps(brief) == before and (out / "sca-brief.json").read_bytes() == saved
    assert "Scan exit 3" in page and "Omitted instances · 1." in page and page.count("<article>") == 1
    assert "control-review" not in page and "reversible control" not in page
    assert page.count("future&lt;script&gt;") == page.count("Review the unresolved gap") == 1
    assert page.count("Verify the JavaScript") == page.count("Check the workspace package") == 1
    assert "python_parse_error" in page and "Verify Python syntax" not in page
    assert "No additional gaps reported" in page and "Up to three next checks" in page
    assert 'href="https:' not in page and "<script" not in page and "default-src 'none'" in page
    assert page.count('<a href="') == 3 and page.count('<li id="') == 2
    index = brief["entries"][0]["project_index"]
    assert f'href="#{index}"' in page and f'id="{index}"' in page


def test_nested_local_module_still_shadows_package(repo, monkeypatch):
    (repo / "app.py").write_text("import demo\ndemo.run()\n")
    (repo / "demo").mkdir()
    (repo / "demo" / "__init__.py").write_text("def run(): pass\n")
    (repo / "demo" / "pyproject.toml").write_text("[tool.demo]\n")
    _, out, _ = run(repo)
    brief = _brief(monkeypatch, repo, out)
    assert brief["entries"][0]["application"]["kind"] == "unknown"
    assert "python_local_module" in brief["application_calls"]["projects"][0]["gaps"]


def test_priority_selects_a_later_finding_without_sending_source(repo, monkeypatch):
    names = ("amber", "bronze", "copper", "zinc")
    (repo / "requirements.txt").write_text("".join(f"{n}==1.2.0\n" for n in names))
    (repo / "app.py").write_text("import zinc\nzinc.unique_secret_method('private')\n")
    write(repo.parent / "db.json", [advisory(name=n) for n in names])
    _, out, _ = run(repo)
    brief = _brief(monkeypatch, repo, out)
    first = brief["entries"][0]
    assert "zinc" in first["purl"] and first["finding_index"] == 4
    order = [(1, e["finding_index"]) for e in brief["entries"][:3]]
    for k, v in {"DEPREACH_REVIEW_PRIORITY": json.dumps(order), "DEPREACH_AI_MODE": "preview",
                 "DEPREACH_AI_SCOPE": "auto", "DEPREACH_AI_PROVIDER": "openai"}.items():
        monkeypatch.setenv(k, v)
    assert action_explain.main([str(out)]) == 3  # Four findings, three review slots.
    ai = read(out / "ai-review.json")
    assert [(e["project_index"], e["finding_index"]) for e in ai["entries"]] == order
    assert ai["omitted"]["limit"] == 1
    assert all(s not in json.dumps(ai) for s in ("zinc", "unique_secret_method", "app.py"))
    for invalid in ([(1, 5)], [(1, 1)] * 2, [(True, 1)], [(1, "code")]):
        with pytest.raises(ValueError):
            dependency_explain.packets(out, 3, priority=invalid)


def _pnpm_project(tmp_path, *, manifest=True, name="demo"):
    import base64
    import yaml

    root = tmp_path / "pnpm-app"
    root.mkdir()
    if manifest:
        write(root / "package.json", {"name": "app", "dependencies": {name: "1.0.0"}})
    integrity = "sha512-" + base64.b64encode(b"a" * 64).decode()
    lock = {
        "lockfileVersion": "9.0",
        "importers": {".": {"dependencies": {name: {"specifier": "1.0.0", "version": "1.0.0"}}}},
        "packages": {name + "@1.0.0": {"resolution": {"integrity": integrity}}},
        "snapshots": {name + "@1.0.0": {}},
    }
    (root / "pnpm-lock.yaml").write_text(yaml.safe_dump(lock), encoding="utf-8")
    (root / "app.ts").write_bytes(f"import {{run}} from '{name}'; run();\n".encode())
    write(tmp_path / "db.json", [advisory("npm", name)])
    return root


def test_pnpm_scan_binds_snapshot_and_manifest_separately_from_target_flags(tmp_path):
    root = _pnpm_project(tmp_path)
    for cpu in ("x64", "arm64"):
        code, out, summary = run(root, "--fail-on", "any", "--target-os", "linux", "--target-cpu", cpu,
                                 "--node-version", "22.14.0", name=cpu)
        assert code == 1 and summary["policy"]["triggered"] and summary["target_cpu"] == cpu
        project, = summary["projects"]
        folder = out / "project-0001"
        inventory = read(folder / "inventory.json")
        assert project["provider"] == "pnpm" and project["completeness"] == "complete"
        for name, field in (("pnpm-lock.yaml", "input_sha256"), ("package.json", "manifest_sha256")):
            assert project[field] == inventory[field] == sha256((root / name).read_bytes()).hexdigest()
        assert inventory["include_dev"] is summary["include_dev"] is True
        assert not {"target_os", "target_cpu", "node_version", "libc"}.intersection(inventory)
        assert not inventory["installed_tree_verified"]
        ref = "depreach:pnpm:" + sha256(b"demo@1.0.0").hexdigest()
        assert inventory["importers"] == [{"path": ".", "dependencies": [
            {"name": "demo", "kind": "dependencies", "ref": ref}]}]
        row, = read(out / "findings.json")
        assert row["component_refs"] == [ref] and "installation_paths" not in row
        path, = row["dependency_paths"]
        edge, = path["steps"]
        assert edge["from"] == "depreach:root" and edge["to"] == ref and "node_modules" not in ref
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert read(tmp_path / "x64/project-0001/inventory.json") == read(tmp_path / "arm64/project-0001/inventory.json")


def test_pnpm_lock_without_bound_package_keeps_an_explicit_gap(tmp_path, monkeypatch):
    root = _pnpm_project(tmp_path, manifest=False)
    code, out, summary = run(root, "--fail-on", "any")
    assert code == 1 and summary["projects"][0]["manifest_sha256"] is None
    data = _brief(monkeypatch, root, out)
    item, = data["entries"]
    assert item["application"]["kind"] in ("unsupported", "unknown") and not item["application"]["sites"]
    assert data["application_calls"]["projects"][0]["gaps"]
    assert data["scan_exit_code"] == code and item["status"] == "unsupported"


def test_pnpm_direct_link_requires_a_bound_importer_and_exact_snapshot(tmp_path, monkeypatch):
    from copy import deepcopy
    import yaml
    from scripts import auto_links, npm_inventory

    root = _pnpm_project(tmp_path)
    _, out, summary = run(root)
    project, = summary["projects"]
    bom = read(out / "project-0001/sbom.json")
    row, = read(out / "findings.json")
    ref, = row["component_refs"]
    calls = [{"package": "demo", "symbol": "demo.run"}]
    package = (root / "package.json").read_bytes()
    lock = (root / "pnpm-lock.yaml").read_bytes()
    monkeypatch.setattr(npm_inventory, "_resolve", lambda *args: pytest.fail("No npm ancestor lookup"))

    def prepare(graph=bom, metadata=project, raw=lock, manifest=package):
        return auto_links.prepare_pnpm(graph, metadata, lock=raw, package=manifest, include_dev=True)

    index = prepare()
    assert auto_links.link(row, ref, index, calls) == ("package_call", calls)
    assert auto_links.link(row, ref, bom, calls) == ("unknown", [])
    wrong = deepcopy(row)
    wrong["dependency_paths"][0]["steps"][0]["to"] = "depreach:pnpm:" + "0" * 64
    assert auto_links.link(wrong, ref, index, calls) == ("unknown", [])
    assert prepare(metadata=dict(project, completeness="partial")) == "unknown"
    assert prepare(metadata=dict(project, manifest_sha256=None)) == "unknown"
    assert prepare(graph=dict(bom, dependencies=[])) == "unknown"
    assert prepare(raw=lock + b"\n") == prepare(manifest=package + b" ") == "unknown"
    for case in ("workspace", "alias", "peer", "mismatch", "platform"):
        data, manifest = yaml.safe_load(lock), json.loads(package)
        entry = data["importers"]["."]["dependencies"]["demo"]
        if case == "workspace":
            data["importers"]["other"] = deepcopy(data["importers"]["."])
        elif case == "alias":
            entry["specifier"] = manifest["dependencies"]["demo"] = "npm:demo@1.0.0"
        elif case == "peer":
            entry["version"] = "1.0.0(host@2.0.0)"
        elif case == "platform":
            data["packages"]["demo@1.0.0"]["cpu"] = ["x64"]
        else:
            manifest["dependencies"]["demo"] = "^2"
        raw, declared = yaml.safe_dump(data).encode(), json.dumps(manifest).encode()
        metadata = dict(project, input_sha256=sha256(raw).hexdigest(), manifest_sha256=sha256(declared).hexdigest())
        assert prepare(metadata=metadata, raw=raw, manifest=declared) == "unknown", case


def _pnpm_nested(tmp_path, *, name="demo"):
    import yaml

    root = _pnpm_project(tmp_path, name=name)
    manifest, file = root / "package.json", root / "pnpm-lock.yaml"
    package = read(manifest)
    package["dependencies"]["bridge"] = "2.0.0"
    write(manifest, package)
    lock = yaml.safe_load(file.read_bytes())
    lock["importers"]["."]["dependencies"]["bridge"] = {"specifier": "2.0.0", "version": "2.0.0"}
    for key in ("bridge@2.0.0", name + "@1.2.0"):
        lock["packages"][key] = {"resolution": dict(lock["packages"][name + "@1.0.0"]["resolution"])}
    lock["snapshots"].update({"bridge@2.0.0": {"dependencies": {name: "1.2.0"}}, name + "@1.2.0": {}})
    file.write_text(yaml.safe_dump(lock), encoding="utf-8")
    return root


@pytest.mark.parametrize("filename,source", [
    ("app.ts", b"import {run} from 'demo'; run();\n"),
    ("app.js", b"const demo = require('demo'); demo.run();\n"),
])
def test_pnpm_direct_call_does_not_transfer_to_nested_version(tmp_path, monkeypatch, filename, source):
    _require_node_grammars()
    root = _pnpm_nested(tmp_path)
    (root / "app.ts").unlink()
    (root / filename).write_bytes(source)
    code, out, summary = run(root, "--fail-on", "any", "--target-os", "linux", "--target-cpu", "x64")
    data = _brief(monkeypatch, root, out)
    assert code == data["scan_exit_code"] == 1 and summary["policy"]["triggered"] is data["policy_triggered"] is True
    assert data["application_calls"]["projects"][0]["gaps"] == []
    by_package = {row["purl"]: row for row in data["entries"]}
    direct, nested = by_package["pkg:npm/demo@1.0.0"], by_package["pkg:npm/demo@1.2.0"]
    assert direct["application"]["kind"] == "package_call"
    site, = direct["application"]["sites"]
    assert site["file"] == filename and site["source_sha256"] == sha256(source).hexdigest()
    assert nested["application"] == {"kind": "unknown", "sites": []}
    assert direct["component_ref"] != nested["component_ref"]
    assert all(r["status"] == "unsupported" and r["is_reachable"] is None for r in data["entries"])


@pytest.mark.parametrize("change,gap", [
    ("revision", "revision_unavailable"), ("package.json", "inputs_changed"), ("pnpm-lock.yaml", "inputs_changed"),
    ("during", "inputs_changed"), ("workspace", "workspace_resolution"), ("alias", "node_path_alias"),
])
def test_pnpm_selection_gaps_withhold_call_hints(tmp_path, monkeypatch, change, gap):
    from scripts import auto_node

    _require_node_grammars()
    root = _pnpm_project(tmp_path)
    if change == "workspace":
        (root / "pnpm-workspace.yaml").write_bytes(b"packages: ['packages/*']\n")
    code, out, _ = run(root, "--fail-on", "any")
    if change in ("package.json", "pnpm-lock.yaml"):
        path = root / change
        path.write_bytes(path.read_bytes() + b"\n")
    if change == "alias":
        write(root / "tsconfig.json", {"compilerOptions": {"paths": {"demo": ["./local"]}}})
    if change == "during":
        analyze = auto_node.analyze

        def edit(files):
            path = root / "pnpm-lock.yaml"
            path.write_bytes(path.read_bytes() + b"\n")
            return analyze(files)

        monkeypatch.setattr(auto_node, "analyze", edit)
    data = _brief(monkeypatch, root, out, "0" * 40 if change == "revision" else "a" * 40)
    assert code == data["scan_exit_code"] == 1
    assert gap in data["application_calls"]["projects"][0]["gaps"]
    entry, = data["entries"]
    assert entry["application"] == {"kind": "unknown", "sites": []}


def test_pnpm_importer_respects_dev_selection_and_rejects_another_projection(tmp_path, monkeypatch):
    import yaml

    _require_node_grammars()
    root = _pnpm_nested(tmp_path)
    manifest, file = root / "package.json", root / "pnpm-lock.yaml"
    package = read(manifest)
    package["devDependencies"] = {"demo": package["dependencies"].pop("demo")}
    write(manifest, package)
    lock = yaml.safe_load(file.read_bytes())
    importer = lock["importers"]["."]
    importer["devDependencies"] = {"demo": importer["dependencies"].pop("demo")}
    file.write_text(yaml.safe_dump(lock), encoding="utf-8")
    for include_dev in (True, False):
        flags = [] if include_dev else ["--omit-dev"]
        code, out, summary = run(root, *flags, name="all" if include_dev else "prod")
        data = _brief(monkeypatch, root, out)
        assert code == data["scan_exit_code"] == 0 and summary["include_dev"] is include_dev
        assert data["counts"]["package_call"] == int(include_dev)
        assert len(data["entries"]) == 1 + int(include_dev)
        project, = summary["projects"]
        bom = read(out / "project-0001/sbom.json")
        analysis = auto_evidence.Analysis(root, "a" * 40)
        analysis.start(1, project, bom, dict(summary, include_dev=not include_dev))
        assert analysis.projects[0]["gaps"] == ["selection_ambiguous"]


def test_pnpm_nested_hint_needs_the_exact_graph_route(tmp_path):
    from copy import deepcopy
    from scripts import auto_links

    root = _pnpm_nested(tmp_path)
    _, out, summary = run(root)
    project, = summary["projects"]
    bom = read(out / "project-0001/sbom.json")
    index = auto_links.prepare_pnpm(bom, project, include_dev=True, package=(root / "package.json").read_bytes(),
                                    lock=(root / "pnpm-lock.yaml").read_bytes())
    row, = [r for r in read(out / "findings.json") if r["installed_version"] == "1.2.0"]
    ref, = row["component_refs"]
    calls = [{"package": "bridge", "symbol": "bridge.run"}]
    assert auto_links.link(row, ref, index, calls) == ("parent_call", calls)
    changed = deepcopy(row)
    changed["dependency_paths"][0]["steps"][1]["from"] = "depreach:root"
    assert auto_links.link(changed, ref, index, calls) == ("unknown", [])
    assert auto_links.link(row, ref, index, [{"package": "demo", "symbol": "demo.run"}]) == ("unknown", [])


@pytest.mark.parametrize("threshold,code", (("any", 1), ("never", 0)))
@pytest.mark.parametrize("alternate", [False, True])
def test_gitlab_pnpm_parent_call_is_opt_in_and_never_a_target(tmp_path, monkeypatch, capsys, threshold, code, alternate):
    import shutil
    import yaml
    from scripts import ci
    from tests.test_ci_setup import GL, preview
    from tests.test_gitlab_sca import _scan_args

    _require_node_grammars()
    root = _pnpm_nested(tmp_path)
    (root / "app.ts").write_bytes(b"import {send} from 'bridge'; send();\n")
    if alternate:
        # Keep the same direct importer and add a second route to the nested version.
        file = root / "pnpm-lock.yaml"
        lock = yaml.safe_load(file.read_bytes())
        lock["snapshots"]["demo@1.0.0"]["dependencies"] = {"demo": "1.2.0"}
        file.write_text(yaml.safe_dump(lock), encoding="utf-8")
    options = [*GL, "--sca", "--fail-on", threshold]
    default, _ = preview(root, capsys, *options)
    enabled, _ = preview(root, capsys, *options, "--application-calls")
    plain, = default["depreach-sca"]["script"]
    script, = enabled["depreach-sca"]["script"]
    assert "DEPREACH_CALLS_ROOT" not in plain and 'DEPREACH_CALLS_ROOT="$CI_PROJECT_DIR"' in script
    assert "require_reports sca-brief.json sca-brief.md sca-brief.html" in script
    args = _scan_args(script, root)
    assert args == _scan_args(plain, root)
    assert ci.main([*args, "--offline", "--advisories", str(tmp_path / "db.json")]) == code
    out = root / ".depreach-ci" / "42"
    saved = shutil.copytree(out, tmp_path / "plain")
    for variable in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(variable, raising=False)
    assert sca_brief.main([str(saved)]) == 0
    baseline = read(saved / "sca-brief.json")
    assert "application_calls" not in baseline and not (saved / "sca-brief.html").exists()
    data = _brief(monkeypatch, root, out)
    assert data["scan_exit_code"] == baseline["scan_exit_code"] == code
    assert data["policy_triggered"] is baseline["policy_triggered"] is bool(code)
    assert data["coverage"] == baseline["coverage"] == "complete_for_inputs"
    stripped = [{k: v for k, v in row.items() if k != "application"} for row in data["entries"]]
    assert sorted(stripped, key=lambda e: e["purl"]) == sorted(baseline["entries"], key=lambda e: e["purl"])
    assert data["counts"]["parent_call"] == int(not alternate) and not data["counts"]["package_call"]
    direct, nested = sorted(data["entries"], key=lambda e: e["purl"])
    assert direct["application"] == {"kind": "unknown", "sites": []}
    assert nested["application"]["kind"] == ("unknown" if alternate else "parent_call")
    assert all(r["status"] == "unsupported" and r["is_reachable"] is None and not r["runtime_proven"]
               for r in data["entries"])
    rows = read(out / "findings.json")
    child, = [r for r in rows if r["installed_version"] == "1.2.0"]
    path, = child["dependency_paths"]
    assert path["component_ref"] == nested["component_ref"]
    assert bool(path["steps"][-1]["alternate_parents"]) == alternate
    assert all(r["reachability"]["paths"] == [] for r in rows)
    page = (out / "sca-brief.html").read_text(encoding="utf-8")
    assert ("bridge.send" in page) == (not alternate)
    assert "A call to a parent does not establish a call to its child." in page


def test_pnpm_scoped_calls_require_exact_snapshot_and_group(tmp_path, monkeypatch):
    from copy import deepcopy
    from scripts import auto_links
    import yaml

    _require_node_grammars()
    root = _pnpm_nested(tmp_path, name="@org/demo")
    lock = yaml.safe_load((root / "pnpm-lock.yaml").read_bytes())
    package = read(root / "package.json")
    records = [advisory("npm", "@org/demo")]
    for i, name in enumerate(("demo", "@other/demo"), start=2):
        package["dependencies"][name] = "1.0.0"
        lock["importers"]["."]["dependencies"][name] = {"specifier": "1.0.0", "version": "1.0.0"}
        lock["packages"][name + "@1.0.0"] = deepcopy(lock["packages"]["@org/demo@1.0.0"])
        lock["snapshots"][name + "@1.0.0"] = {}
        records.append(dict(advisory("npm", name), id=f"TEST-{i}", aliases=[]))
    write(tmp_path / "db.json", records)
    write(root / "package.json", package)
    (root / "pnpm-lock.yaml").write_text(yaml.safe_dump(lock), encoding="utf-8")
    (root / "app.ts").write_bytes(b"import {run} from '@org/demo'; run();\n"
                                 b"import {check} from 'demo'; check();\n"
                                 b"import {send} from 'bridge'; send();\n")
    code, out, summary = run(root, "--fail-on", "any")
    data = _brief(monkeypatch, root, out)
    assert code == data["scan_exit_code"] == 1
    assert data["application_calls"]["projects"][0]["gaps"] == []
    hints = {row["purl"]: (row["application"]["kind"], [s["package"] for s in row["application"]["sites"]])
             for row in data["entries"]}
    assert hints == {
        "pkg:npm/%40org/demo@1.0.0": ("package_call", ["@org/demo"]),
        "pkg:npm/%40org/demo@1.2.0": ("parent_call", ["bridge"]),
        "pkg:npm/%40other/demo@1.0.0": ("unknown", []),
        "pkg:npm/demo@1.0.0": ("package_call", ["demo"]),
    }
    bom = read(out / "project-0001/sbom.json")
    project, = summary["projects"]

    def prepare(graph):
        return auto_links.prepare_pnpm(graph, project, include_dev=True, package=(root / "package.json").read_bytes(),
                                       lock=(root / "pnpm-lock.yaml").read_bytes())

    direct, = [r for r in read(out / "findings.json") if r["purl"] == "pkg:npm/%40org/demo@1.0.0"]
    ref, = direct["component_refs"]
    calls = [{"package": "@org/demo", "symbol": "@org/demo.run"}]
    assert auto_links.link(dict(direct, package="demo"), ref, prepare(bom), calls) == ("unknown", [])
    for change in ({"group": "@other"}, {"name": "@org/demo"}, {"purl": "pkg:npm/%40other/demo@1.0.0"}):
        altered = deepcopy(bom)
        component, = [c for c in altered["components"] if c["bom-ref"] == ref]
        component.update(change)
        assert prepare(altered) == "unknown"
