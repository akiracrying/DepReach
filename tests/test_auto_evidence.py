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
    assert "Shown advisory rows (1)" in page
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


@pytest.mark.parametrize("case,kind", [
    ("direct", "package_call"), ("unique", "parent_call"), ("shared", "unknown"), ("wrong_site", "unknown"),
])
@pytest.mark.parametrize("claim", [None, "The vulnerable call is reachable", "There is no vulnerable call path"])
def test_pnpm_agent_and_mock_review_preserve_parent_ambiguity(tmp_path, monkeypatch, capsys, case, kind, claim):
    import io
    import yaml
    from scripts import ci_explain, gitlab_sca
    from tests.test_ci_explain import KEY, snapshot
    from tests.test_gitlab_sca import _review_transport
    from tests.test_sca_brief import _stdin

    _require_node_grammars()
    root = _pnpm_nested(tmp_path)
    direct = case == "direct"
    record = advisory("npm", "demo", "1.1.0" if direct else "1.3.0")
    record["affected"][0]["ranges"][0]["events"][0]["introduced"] = "1.0.0" if direct else "1.2.0"
    write(tmp_path / "db.json", [record])
    if case == "shared":
        file = root / "pnpm-lock.yaml"
        data = yaml.safe_load(file.read_bytes())
        data["snapshots"]["demo@1.0.0"]["dependencies"] = {"demo": "1.2.0"}
        file.write_text(yaml.safe_dump(data), encoding="utf-8")
    if case in ("unique", "shared"):
        (root / "app.ts").write_bytes(b"import {send} from 'bridge'; send();\n")
    # In wrong_site the source calls the direct demo version, not the nested version or its parent.
    code, out, _ = run(root, "--fail-on", "any")
    brief = _brief(monkeypatch, root, out)
    before = snapshot(out)
    item, = brief["entries"]
    row, = read(out / "findings.json")
    path, = row["dependency_paths"]
    assert item["component_ref"] == path["component_ref"]
    assert bool(path["steps"][-1]["alternate_parents"]) is (case == "shared")
    assert item["application"]["kind"] == kind
    assert [s["symbol"] for s in item["application"]["sites"]] == (
        ["demo.run"] if direct else ["bridge.send"] if case == "unique" else [])
    assert not row["reachability"]["paths"] and item["status"] == "unsupported"
    assert item["is_reachable"] is None and not item["runtime_proven"]
    assert brief["policy_triggered"] and code == brief["scan_exit_code"] == 1

    answer = dict(focus="review_direct_constraint" if direct else "review_parent_dependency",
                  evidence_ids=["e1", "e2", "e3"], next_steps=["verify_registry_release"])
    if claim:
        answer["summary"] = claim
    calls = _review_transport(monkeypatch, "openai", answer)
    args = [str(out), "1", "openai", "offline-model"]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == (3 if claim else 0)
    packet = dict(scope="dependency_paths_only", includes_code=False, evidence=[
        dict(id="e1", kind="dependency_paths", value=dict(
            instances=1, direct=int(direct), transitive=int(not direct), unknown=0,
            max_depth=1 if direct else 2, alternate_parents=case == "shared")),
        dict(id="e2", kind="remediation_signals", value=dict(
            fix_hints=1, inventory_complete=True, lookup_complete=True)),
        dict(id="e3", kind="dependency_limits", value=dict(runtime_verified=False, fix_verified=False)),
    ])
    assert calls == [ci_explain._request("openai", "offline-model", packet, 500)]
    review = read(out / "ai-review.json")
    entry, = review["entries"]
    assert review["scan_exit_code"] == 1 and review["scan_unchanged"]
    if claim:
        assert entry["status"] == "error" and "opinion" not in entry
        assert claim not in json.dumps(review) and claim not in (out / "ai-review.html").read_text(encoding="utf-8")
    else:
        assert "Runtime exposure remains unverified" in entry["opinion"]["summary"]
    assert _stdin(monkeypatch, capsys, (out / "sca-brief.json").read_bytes()) == (
        0, sca_brief.NEXT_STEPS["inconclusive"] + "\n")
    assert all(path.read_bytes() == raw for path, raw in before.items())


def test_yarn_classic_distinguishes_direct_and_nested_resolutions_of_one_purl(tmp_path):
    import copy
    from scripts import evaluate_ci, yarn_lock

    _require_node_grammars()
    root, database = _yarn_app(tmp_path)
    lock = root / "yarn.lock"
    raw = lock.read_bytes().replace(b'demo "^2"', b'demo "1.0.0"')
    lock.write_bytes(raw.replace(b"demo@^2:", b"demo@1.0.0:").replace(b"2.0.0", b"1.0.0"))
    job = evaluate_ci._gitlab_job(root, database)
    summary = read(job / "summary.json")
    project, = summary["projects"]
    assert project["instances"] == 3 and project["packages"] == ["pkg:npm/bridge@3.0.0", "pkg:npm/demo@1.0.0"]
    direct = yarn_lock.reference("demo", "1.0.0", ["demo@^1", "demo@~1.0.0"])
    nested = yarn_lock.reference("demo", "1.0.0", ["demo@1.0.0"])
    parent = yarn_lock.reference("bridge", "3.0.0", ["bridge@^3"])
    row, = read(job / "findings.json")
    assert row["component_refs"] == sorted([direct, nested])
    assert {p["component_ref"]: [s["to"] for s in p["steps"]] for p in row["dependency_paths"]} == {
        direct: [direct], nested: [parent, nested]}
    brief = evaluate_ci._gitlab_report(job)
    assert brief["scan_exit_code"] == 1 and len(brief["entries"]) == 2
    assert {e["component_ref"]: (e["application"]["kind"], [s["symbol"] for s in e["application"]["sites"]])
            for e in brief["entries"]} == {direct: ("package_call", ["demo.run"]),
                                          nested: ("parent_call", ["bridge.send"])}
    bom = read(job / "project-0001/sbom.json")
    for damage in ("ref", "count", "package"):
        altered = copy.deepcopy(bom)
        changed = dict(project)
        if damage == "ref":
            next(c for c in altered["components"] if c["bom-ref"] == nested)["bom-ref"] = direct
        elif damage == "count":
            changed["instances"] = 2
        else:
            changed["packages"] = project["packages"] + ["pkg:npm/demo@1.0.0"]
        analysis = auto_evidence.Analysis(root, "a" * 40)
        analysis.start(1, changed, altered, summary)
        assert not analysis.calls and analysis.projects[0]["gaps"] == ["selection_ambiguous"]


def _yarn_app(tmp_path, *, berry=False):
    root = tmp_path / "checkout"
    root.mkdir()
    write(root / "package.json", {"name": "app", "dependencies": {"demo": "^1", "bridge": "^3"}})
    classic = """# yarn lockfile v1
demo@^1, "demo@~1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/demo/-/demo-1.0.0.tgz"

bridge@^3:
  version "3.0.0"
  resolved "https://registry.yarnpkg.com/bridge/-/bridge-3.0.0.tgz"
  dependencies:
    demo "^2"

demo@^2:
  version "2.0.0"
  resolved "https://registry.yarnpkg.com/demo/-/demo-2.0.0.tgz"
"""
    modern = """__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    demo: "npm:^1"
    bridge: "npm:^3"
  linkType: soft

"demo@npm:^1, demo@npm:~1.0.0":
  version: 1.0.0
  resolution: "demo@npm:1.0.0"

"bridge@npm:^3":
  version: 3.0.0
  resolution: "bridge@npm:3.0.0"
  dependencies:
    demo: "npm:^2"

"demo@npm:^2":
  version: 2.0.0
  resolution: "demo@npm:2.0.0"
"""
    (root / "yarn.lock").write_bytes((modern if berry else classic).encode())
    (root / "app.ts").write_bytes(b"import {run} from 'demo'; run();\nimport {send} from 'bridge'; send();\n")
    database = write(tmp_path / "db.json", [advisory("npm", "demo", "2.1.0")])
    return root, database


@pytest.mark.parametrize("berry", [False, True])
def test_yarn_resolution_identity_survives_the_gitlab_brief(tmp_path, berry):
    from scripts import evaluate_ci, yarn_lock

    _require_node_grammars()
    root, database = _yarn_app(tmp_path, berry=berry)
    inventory = yarn_lock.read_yarn_lock(root / "yarn.lock")
    meta = inventory.pop("depreach")
    job = evaluate_ci._gitlab_job(root, database)
    project, = read(job / "summary.json")["projects"]
    assert project["provider"] == "yarn" and project["instances"] == 3 and project["findings"] == 2
    assert project["completeness"] == "complete" and not meta["installed_tree_verified"]
    assert inventory == read(job / "project-0001/sbom.json")
    lock = sha256((root / "yarn.lock").read_bytes()).hexdigest()
    manifest = sha256((root / "package.json").read_bytes()).hexdigest()
    assert manifest == project["manifest_sha256"] == meta["manifest_sha256"]
    assert project["input_sha256"] == meta["input_sha256"] == yarn_lock.input_digest(lock, manifest)
    prefix = "npm:" if berry else ""
    direct = yarn_lock.reference("demo", "1.0.0", [f"demo@{prefix}^1", f"demo@{prefix}~1.0.0"])
    nested = yarn_lock.reference("demo", "2.0.0", [f"demo@{prefix}^2"])
    parent = yarn_lock.reference("bridge", "3.0.0", [f"bridge@{prefix}^3"])
    paths = {r["component_refs"][0]: [s["to"] for s in r["dependency_paths"][0]["steps"]]
             for r in read(job / "findings.json")}
    assert paths == {direct: [direct], nested: [parent, nested]}
    brief = evaluate_ci._gitlab_report(job)
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert {e["component_ref"] for e in brief["entries"]} == {direct, nested}
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None and not e["runtime_proven"]
               for e in brief["entries"])
    if berry:
        assert brief["application_calls"]["projects"][0]["gaps"] == ["unsupported_manifest"]
        assert all(e["application"] == {"kind": "unsupported", "sites": []} for e in brief["entries"])
    else:
        assert not brief["application_calls"]["projects"][0]["gaps"]
        hints = {e["component_ref"]: e["application"] for e in brief["entries"]}
        assert hints[direct]["kind"] == "package_call" and hints[nested]["kind"] == "parent_call"
        assert [s["symbol"] for s in hints[direct]["sites"]] == ["demo.run"]
        assert [s["symbol"] for s in hints[nested]["sites"]] == ["bridge.send"]


@pytest.mark.parametrize("change", ["peer", "alias", "missing", "workspace", "mixed", "override"])
def test_yarn_ambiguous_selection_never_supplies_a_hint(tmp_path, monkeypatch, change):
    root, _ = _yarn_app(tmp_path)
    manifest, file = root / "package.json", root / "yarn.lock"
    package = read(manifest)
    if change == "peer":
        package["peerDependencies"] = {"host": "^1"}
    elif change == "alias":
        package["dependencies"]["renamed"] = "npm:demo@^1"
        file.write_bytes(file.read_bytes().replace(b"demo@^1,", b'"renamed@npm:demo@^1", demo@^1,'))
    elif change == "missing":
        file.write_bytes(file.read_bytes().replace(b'demo "^2"', b'demo "^4"'))
    elif change == "workspace":
        package["workspaces"] = ["apps/*"]
    elif change == "mixed":
        (root / ".yarnrc").write_bytes(b"")
    else:
        package["resolutions"] = {"demo": "2.0.0"}
    write(manifest, package)
    code, out, summary = run(root, "--fail-on", "any")
    brief = _brief(monkeypatch, root, out)
    assert brief["scan_exit_code"] == code == 1 and summary["policy"]["triggered"] is True
    assert brief["application_calls"]["projects"][0]["gaps"] in (["selection_ambiguous"], ["workspace_resolution"])
    assert brief["entries"] and all(e["application"] == {"kind": "unknown", "sites": []} for e in brief["entries"])


@pytest.mark.parametrize("case", ["grouped", "shared", "scopes", "yarn.lock", "package.json", "dev", "berry"])
def test_gitlab_yarn_call_reports_keep_selection_and_scanner_bytes(tmp_path, monkeypatch, case):
    from pathlib import Path
    from scripts import evaluate_ci
    from tests.test_ci_explain import snapshot

    _require_node_grammars()
    root, database = _yarn_app(tmp_path, berry=case == "berry")
    lock, manifest = root / "yarn.lock", root / "package.json"
    package = read(manifest)
    if case == "shared":
        lock.write_bytes(lock.read_bytes().replace(b'\n\nbridge@', b'\n  dependencies:\n    demo "^2"\n\nbridge@'))
    elif case == "dev":
        package["devDependencies"] = {"demo": package["dependencies"].pop("demo")}
        write(manifest, package)
    elif case == "scopes":
        package["dependencies"].update({"@one/demo": "^1", "@two/demo": "^1"})
        write(manifest, package)
        records = read(database)
        for number, name in enumerate(("@one/demo", "@two/demo"), 2):
            records.append(dict(advisory("npm", name), id=f"TEST-{number}", aliases=[]))
            lock.write_bytes(lock.read_bytes() + (
                f'\n"{name}@^1":\n  version "1.0.0"\n'
                f'  resolved "https://registry.npmjs.org/{name}/-/demo-1.0.0.tgz"\n').encode())
        write(database, records)
        (root / "app.ts").write_bytes(b"import {run} from '@one/demo'; run();\n")

    generate = sca_brief.main
    original = {}

    def after_scan(args):
        original.update(snapshot(Path(args[0])))
        if case in ("yarn.lock", "package.json"):
            file = root / case
            file.write_bytes(file.read_bytes() + b"\n")
        return generate(args)

    with monkeypatch.context() as context:
        context.setattr(sca_brief, "main", after_scan)
        job = evaluate_ci._gitlab_job(root, database)
    brief = evaluate_ci._gitlab_report(job)
    assert original and all(path.read_bytes() == raw for path, raw in original.items())
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in brief["entries"])
    kinds = {e["purl"]: e["application"]["kind"] for e in brief["entries"]}
    direct, nested = "pkg:npm/demo@1.0.0", "pkg:npm/demo@2.0.0"
    if case in ("grouped", "dev", "shared"):
        assert kinds == {direct: "package_call", nested: "unknown" if case == "shared" else "parent_call"}
    elif case == "scopes":
        assert kinds == {direct: "unknown", nested: "unknown", "pkg:npm/%40one/demo@1.0.0": "package_call",
                         "pkg:npm/%40two/demo@1.0.0": "unknown"}
    else:
        expected = "unsupported" if case == "berry" else "unknown"
        assert kinds == {direct: expected, nested: expected}
        assert brief["application_calls"]["projects"][0]["gaps"] == [
            "unsupported_manifest" if case == "berry" else "inputs_changed"]
    page = (job / "sca-brief.html").read_text(encoding="utf-8")
    markdown = (job / "sca-brief.md").read_text(encoding="utf-8")
    assert page.count("Target review \u00b7 unsupported") == len(kinds)
    assert ("bridge.send" in page) == ("parent_call" in kinds.values())
    assert ("@one/demo.run" in page) == (case == "scopes")
    assert f"Unknown or unsupported call checks \u00b7 **{len(kinds)}**" in markdown
    assert brief["counts"]["package_call"] == list(kinds.values()).count("package_call")
    assert brief["counts"]["parent_call"] == list(kinds.values()).count("parent_call")
    if case in ("dev", "scopes"):
        summary = read(job / "summary.json")
        bom = read(job / "project-0001/sbom.json")
        if case == "dev":
            summary["include_dev"] = False
        else:
            component, = [c for c in bom["components"] if c.get("group") == "@one"]
            component["group"] = "@two"
        analysis = auto_evidence.Analysis(root, "a" * 40)
        analysis.start(1, summary["projects"][0], bom, summary)
        assert analysis.projects[0]["gaps"] == ["selection_ambiguous"]
        assert not analysis.calls


def _uv_app(tmp_path, case="direct"):
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "app.py").write_bytes(b"import demo as api\napi.run()\n")
    (tmp_path / "outside.py").write_bytes(b"import demo\ndemo.unrelated()\n")
    (root / "pyproject.toml").write_bytes(
        b'[project]\nname = "app"\nversion = "1.0"\ndependencies = ["demo>=1"]\n')
    lock = """version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "app"
version = "1.0"
source = { virtual = "." }
dependencies = [{ name = "demo" }]
"""
    versions = ["1.0.0"] if case == "direct" else ["1.0.0", "1.2.0"]
    for index, version in enumerate(versions):
        lock += f'\n[[package]]\nname = "demo"\nversion = "{version}"\n'
        lock += 'source = { registry = "https://pypi.org/simple" }\n'
        if case == "target":
            operator = "<" if index == 0 else ">="
            lock += f"""resolution-markers = ["python_full_version {operator} '3.12'"]\n"""
    (root / "uv.lock").write_bytes(lock.encode())
    database = write(tmp_path / "db.json", [advisory()])
    return root, database


@pytest.mark.parametrize("case,python,refs", [
    ("direct", "3.11.0", ["python:demo@1.0.0#1"]),
    ("ambiguous", "3.11.0", ["python:demo@1.0.0#1", "python:demo@1.2.0#2"]),
    ("target", "3.11.0", ["python:demo@1.0.0#1"]),
    ("target", "3.12.0", ["python:demo@1.2.0#2"]),
])
def test_gitlab_uv_resolution_requires_a_unique_active_root(tmp_path, monkeypatch, case, python, refs):
    from scripts import evaluate_ci, python_locks

    root, database = _uv_app(tmp_path, case)
    monkeypatch.setitem(evaluate_ci._TARGET, "python-version", python)
    job = evaluate_ci._gitlab_job(root, database)
    summary = read(job / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "uv.lock" and summary["python_version"] == python
    bom, lock, manifest = python_locks.read_python_capture(
        root / "uv.lock", environment={"python_full_version": python}, include_dev=summary["include_dev"])
    meta = bom.pop("depreach")
    assert project["input_sha256"] == sha256(lock).hexdigest()
    assert project["manifest_sha256"] == sha256(manifest).hexdigest()
    assert meta["environment"]["python_full_version"] == python and not meta["installed_tree_verified"]
    assert bom == read(job / "project-0001/sbom.json")
    assert sorted(c["bom-ref"] for c in bom["components"]) == refs
    assert all(c["properties"][0] == {"name": "depreach:source-kind", "value": "registry"}
               for c in bom["components"])
    graph = {edge["ref"]: edge["dependsOn"] for edge in bom["dependencies"]}
    assert graph["python:root"] == ([] if case == "ambiguous" else refs)
    assert ("ambiguous_dependency" in project["inventory_reasons"]) is (case == "ambiguous")
    brief = evaluate_ci._gitlab_report(job)
    assert sorted(e["component_ref"] for e in brief["entries"]) == refs
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in brief["entries"])
    analysis, = brief["application_calls"]["projects"]
    if case == "ambiguous":
        assert analysis["gaps"] == ["selection_ambiguous"] and analysis["files"] == 0
        assert all(e["application"] == {"kind": "unknown", "sites": []} for e in brief["entries"])
    else:
        assert analysis["gaps"] == [] and analysis["files"] == 1
        entry, = brief["entries"]
        assert entry["application"]["kind"] == "package_call"
        site, = entry["application"]["sites"]
        assert site["symbol"] == "demo.run" and site["file"] == "app.py" and site["line"] == 2
        assert site["source_sha256"] == sha256((root / "app.py").read_bytes()).hexdigest()


@pytest.mark.parametrize("change", ["registry", "version", "renamed", "unbound", "shadow", "duplicate", "stale"])
def test_uv_call_needs_an_exact_distribution_and_import_binding(tmp_path, monkeypatch, change):
    root, database = _uv_app(tmp_path)
    lock, manifest = root / "uv.lock", root / "pyproject.toml"
    if change == "registry":
        lock.write_bytes(lock.read_bytes().replace(b"pypi.org", b"private.invalid"))
    elif change == "version":
        manifest.write_bytes(manifest.read_bytes().replace(b"demo>=1", b"demo>=2"))
    elif change == "renamed":
        for path in (lock, manifest):
            path.write_bytes(path.read_bytes().replace(b"demo", b"demo-tools"))
        write(database, [advisory(name="demo-tools")])
        (root / "app.py").write_bytes(b"import demo_tools\ndemo_tools.run()\n")
    elif change == "unbound":
        (root / "app.py").write_bytes(b"demo.run()\n")
    elif change == "shadow":
        (root / "app.py").write_bytes(b"import demo\ndemo = other\ndemo.run()\n")
    elif change == "duplicate":
        manifest.write_bytes(manifest.read_bytes().replace(b'"demo>=1"', b'"demo>=1", "demo<2"'))
    code, out, _ = run(root, "--fail-on", "any")
    if change == "stale":
        lock.write_bytes(lock.read_bytes() + b"\n")
    brief = _brief(monkeypatch, root, out)
    assert brief["scan_exit_code"] == code == 1 and brief["policy_triggered"]
    assert brief["entries"] and all(e["application"] == {"kind": "unknown", "sites": []} for e in brief["entries"])
    assert brief["counts"]["package_call"] == brief["counts"]["parent_call"] == 0


@pytest.mark.parametrize("case,gap", [
    ("direct", None), ("stale", "inputs_changed"), ("local", "python_local_module"),
    ("mixed", "ambiguous_python_inputs"), ("overlap", "selection_ambiguous"),
    ("platform", "selection_ambiguous"), ("transitive", None),
])
def test_gitlab_uv_brief_preserves_legacy_scan_and_target_gaps(tmp_path, monkeypatch, case, gap):
    import shutil
    from scripts import evaluate_ci, watch
    from tests.test_ci_explain import snapshot

    root, database = _uv_app(tmp_path, "target" if case in ("direct", "overlap") else "direct")
    manifest, lock = root / "pyproject.toml", root / "uv.lock"
    if case == "local":
        (root / "demo.py").write_bytes(b"def run(): pass\n")
    elif case == "mixed":
        (root / "requirements.txt").write_bytes(b"unrelated==1.0.0\n")
    elif case == "overlap":
        lock.write_bytes(lock.read_bytes().replace(b">= '3.12'", b">= '3.11'"))
    elif case == "platform":
        # The job supplies Python's version but does not bind every interpreter marker.
        lock.write_bytes(lock.read_bytes() + b"""resolution-markers = ["sys_platform != 'unavailable'"]\n""")
    elif case == "transitive":
        manifest.write_bytes(manifest.read_bytes().replace(b"demo>=1", b"bridge>=1"))
        lock.write_bytes(lock.read_bytes().replace(b'{ name = "demo" }', b'{ name = "bridge" }') + b"""
[[package]]
name = "bridge"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "demo" }]
""")
    generate = sca_brief.main
    original = {}

    def after_scan(args):
        from pathlib import Path
        original.update(snapshot(Path(args[0])))
        if case == "stale":
            manifest.write_bytes(manifest.read_bytes() + b"\n")
        return generate(args)

    with monkeypatch.context() as context:
        context.setattr(sca_brief, "main", after_scan)
        job = evaluate_ci._gitlab_job(root, database)
    brief = evaluate_ci._gitlab_report(job)
    legacy = shutil.copytree(job, tmp_path / "legacy", ignore=shutil.ignore_patterns("sca-brief.*"))
    for name in ("DEPREACH_CALLS_ROOT", "DEPREACH_CALLS_REVISION"):
        monkeypatch.delenv(name, raising=False)
    assert sca_brief.main([str(legacy)]) == 0
    plain = read(legacy / "sca-brief.json")
    assert "application_calls" not in plain and not (legacy / "sca-brief.html").exists()
    assert plain["scan_exit_code"] == brief["scan_exit_code"] == 1
    assert plain["policy_triggered"] is brief["policy_triggered"] is True
    assert [{k: v for k, v in e.items() if k != "application"} for e in brief["entries"]] == plain["entries"]
    assert original and all(path.read_bytes() == raw for path, raw in original.items())
    uv, = [p for p in brief["application_calls"]["projects"] if p["manifest"] == "uv.lock"]
    assert uv["gaps"] == ([gap] if gap else [])
    assert len(brief["entries"]) == (2 if case == "overlap" else 1)
    assert brief["counts"]["package_call"] == int(case == "direct") and not brief["counts"]["parent_call"]
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in brief["entries"])
    html = (job / "sca-brief.html").read_text(encoding="utf-8")
    assert ("demo.run" in html) == (case == "direct") and "unrelated()" not in html
    if gap:
        assert gap in html
    if case == "direct":
        summary = read(job / "summary.json")
        project, = summary["projects"]
        bom, _ = watch._project_bom(read(job / "project-0001/sbom.json"), project)
        for metadata, target in ((project, "3.12.0"), (dict(project, sbom_sha256="0" * 64), "3.11.0")):
            analysis = auto_evidence.Analysis(root, "a" * 40)
            analysis.start(1, metadata, bom, dict(summary, python_version=target))
            assert analysis.projects[0]["gaps"] == ["selection_ambiguous"] and not analysis.calls
    else:
        assert all(e["application"] == {"kind": "unknown", "sites": []} for e in brief["entries"])


def _poetry_app(tmp_path, case="direct"):
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "app.py").write_bytes(b"import demo\ndemo.run()\n")
    declaration = '[tool.poetry.dependencies]\npython = ">=3.10"\n'
    if case == "optional":
        declaration += '[tool.poetry.group.extra]\noptional = true\n[tool.poetry.group.extra.dependencies]\n'
    (root / "pyproject.toml").write_text(
        '[tool.poetry]\nname = "app"\nversion = "1.0"\n' + declaration + 'demo = "^1.0"\n', encoding="utf-8")
    rows = []
    for index, version in enumerate(["1.0.0", "1.2.0"] if case == "split" else ["1.0.0"]):
        group = "extra" if case == "optional" else "main"
        row = f'[[package]]\nname = "demo"\nversion = "{version}"\ngroups = ["{group}"]\n'
        if case == "split":
            operator = "<" if index == 0 else ">="
            row += f"""markers = "python_version {operator} '3.12'"\n"""
        rows.append(row)
    (root / "poetry.lock").write_text("\n".join(rows), encoding="utf-8")
    return root, write(tmp_path / "db.json", [advisory()])


@pytest.mark.parametrize("case,python,ref,scope", [
    ("direct", "3.11.0", "python:demo@1.0.0#0", "runtime"),
    ("optional", "3.11.0", "python:demo@1.0.0#0", "group:extra"),
    ("split", "3.11.0", "python:demo@1.0.0#0", "runtime"),
    ("split", "3.12.0", "python:demo@1.2.0#1", "runtime"),
])
def test_poetry_gitlab_resolution_distinguishes_optional_and_active_roots(tmp_path, monkeypatch, case, python, ref, scope):
    from scripts import evaluate_ci, python_locks

    root, database = _poetry_app(tmp_path, case)
    monkeypatch.setitem(evaluate_ci._TARGET, "python-version", python)
    job = evaluate_ci._gitlab_job(root, database)
    summary = read(job / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "poetry.lock" and project["completeness"] == "partial"
    if case == "optional":
        assert "poetry_layout_unsupported" in project["inventory_reasons"]
    else:
        assert project["inventory_reasons"] == ["transitive_closure_not_established"]
    bom, raw, companion = python_locks.read_python_capture(
        root / "poetry.lock", environment={"python_full_version": python}, include_dev=summary["include_dev"])
    meta = bom.pop("depreach")
    assert meta["environment"]["python_full_version"] == summary["python_version"] == python
    assert sha256(raw).hexdigest() == project["input_sha256"]
    assert companion == (root / "pyproject.toml").read_bytes()
    assert project["manifest_sha256"] == sha256(companion).hexdigest()
    assert read(job / "project-0001/inventory.json")["manifest_sha256"] == project["manifest_sha256"]
    assert bom == read(job / "project-0001/sbom.json")
    assert bom["dependencies"] == ([] if case == "optional" else [{"ref": "python:root", "dependsOn": [ref]}])
    component, = bom["components"]
    properties = {p["name"]: p["value"] for p in component["properties"]}
    assert component["bom-ref"] == ref and properties["depreach:source-kind"] == "index"
    assert properties["depreach:dependency-scope"] == scope
    brief = evaluate_ci._gitlab_report(job)
    item, = brief["entries"]
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] and brief["coverage"] == "partial"
    gaps = ["selection_ambiguous"] if case == "optional" else []
    assert brief["application_calls"]["projects"][0]["gaps"] == gaps
    assert item["component_ref"] == ref and item["status"] == "unsupported" and item["is_reachable"] is None
    if case == "optional":
        assert item["application"] == {"kind": "unknown", "sites": []}
    else:
        assert item["application"]["kind"] == "package_call"
        assert [site["symbol"] for site in item["application"]["sites"]] == ["demo.run"]


@pytest.mark.parametrize("kind,reason", [
    ("missing", "poetry_manifest_missing"), ("broken", "poetry_declaration_ambiguous"),
    ("duplicate", "poetry_declaration_ambiguous"), ("mixed", "poetry_declaration_ambiguous"),
    ("large", "poetry_manifest_unavailable"),
])
def test_poetry_unusable_companion_preserves_locked_inventory(tmp_path, kind, reason):
    root, _ = _poetry_app(tmp_path)
    manifest = root / "pyproject.toml"
    if kind == "missing":
        manifest.unlink()
    elif kind == "large":
        manifest.write_bytes(b"#" * (1024 * 1024 + 1))
    else:
        suffix = {"broken": b"[PRIVATE_SENTINEL", "duplicate": b'Demo = "1"\n',
                  "mixed": b'[project]\ndependencies = ["other"]\n'}[kind]
        manifest.write_bytes(manifest.read_bytes() + suffix)
    code, out, summary = run(root, "--fail-on", "any")
    project, = summary["projects"]
    assert project["packages"] == ["pkg:pypi/demo@1.0.0"] and code == 1
    assert project["completeness"] == "partial" and reason in project["inventory_reasons"]
    assert not read(out / "project-0001/sbom.json")["dependencies"]
    digest = None if kind in ("missing", "large") else sha256(manifest.read_bytes()).hexdigest()
    assert project["manifest_sha256"] == digest
    assert all(b"PRIVATE_SENTINEL" not in p.read_bytes() for p in out.rglob("*") if p.is_file())


@pytest.mark.parametrize("case,gap", [
    ("transitive", None), ("exact", None), ("release", "poetry_constraint_unverified"),
    ("python", "poetry_python_unverified"), ("group", "poetry_selection_unverified"),
    ("ambiguous", "poetry_release_ambiguous"), ("alternate", "poetry_layout_unsupported"),
    ("marker", "poetry_selection_unverified"), ("stale", "poetry_lock_unverified"),
    ("metadata", None), ("missing", "poetry_release_ambiguous"),
])
def test_poetry_roots_require_selected_main_declarations(tmp_path, case, gap):
    root, _ = _poetry_app(tmp_path)
    lock = root / "poetry.lock"
    manifest = root / "pyproject.toml"
    raw = lock.read_bytes()
    declaration = manifest.read_bytes()
    if case == "transitive":
        raw += b'[[package]]\nname = "peer"\nversion = "1"\ngroups = ["main"]\n'
    elif case == "exact":
        declaration = declaration.replace(b"^1.0", b"1.0.0")
    elif case == "release":
        declaration = declaration.replace(b"^1.0", b"^2.0")
    elif case == "python":
        declaration = declaration.replace(b">=3.10", b"<3.10")
    elif case == "group":
        raw = raw.replace(b'["main"]', b'["test"]')
    elif case == "ambiguous":
        raw += raw.replace(b"1.0.0", b"1.1.0")
    elif case == "alternate":
        declaration += b'[[tool.poetry.source]]\nname = "private"\n'
    elif case == "marker":
        raw += b"""markers = "sys_platform != 'unavailable'"\n"""
    elif case in ("metadata", "stale"):
        data = {"dependencies": {"python": ">=3.10", "demo": "^1.0"}, "source": None,
                "extras": None, "dev-dependencies": None}
        digest = sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
        raw += b'[metadata]\nlock-version = "2.1"\npython-versions = ">=3.10"\n'
        raw += f'content-hash = "{digest}"\n'.encode()
        if case == "stale":
            declaration = declaration.replace(b"^1.0", b">=1.0")
    elif case == "missing":
        declaration += b'other = "2"\n'
    manifest.write_bytes(declaration)
    lock.write_bytes(raw)
    code, out, summary = run(root, "--fail-on", "any", "--python-version", "3.11.0")
    project, = summary["projects"]
    assert project["completeness"] == "partial" and code == 1
    bom = read(out / "project-0001/sbom.json")
    if gap:
        assert gap in project["inventory_reasons"] and not bom["dependencies"] and not bom["metadata"]
    else:
        assert project["inventory_reasons"] == ["transitive_closure_not_established"]
        assert bom["dependencies"] == [{"ref": "python:root", "dependsOn": ["python:demo@1.0.0#0"]}]
        assert bom["metadata"]["component"]["name"] == "app"
        path, = read(out / "findings.json")[0]["dependency_paths"]
        assert len(path["steps"]) == 1 and path["component_ref"] == "python:demo@1.0.0#0"


@pytest.mark.parametrize("case", ["changed_root", "groups", "custom_source", "renamed", "stale_lock"])
def test_poetry_never_borrows_a_direct_import_from_unbound_metadata(tmp_path, monkeypatch, case):
    from scripts import auto_links, auto_python, python_locks

    root, _ = _poetry_app(tmp_path)
    manifest, lock = root / "pyproject.toml", root / "poetry.lock"
    if case == "groups":
        lock.write_bytes(lock.read_bytes().replace(b'["main"]', b'["main", "test"]'))
    elif case == "custom_source":
        lock.write_bytes(lock.read_bytes() + b"""
[[package]]
name = "demo"
version = "1.1.0"
groups = ["main"]
source = {type = "git", url = "https://example.invalid/repository"}
""")
    elif case == "renamed":
        (root / "app.py").write_bytes(b"import other as demo\ndemo.run()\n")
    code, out, summary = run(root, "--fail-on", "any")
    project, = summary["projects"]
    bom = read(out / "project-0001/sbom.json")
    assert project["manifest_sha256"] == sha256(manifest.read_bytes()).hexdigest()
    assert bool(bom["dependencies"]) is (case not in ("groups", "custom_source"))
    if case == "changed_root":
        captured = python_locks.read_python_capture(lock)
        manifest.write_bytes(manifest.read_bytes().replace(b'demo = "^1.0"', b'other = "^2.0"'))
        _, same_lock, changed = python_locks.read_python_capture(lock)
        assert same_lock == captured[1] and changed != captured[2]
        _, other, second = run(root, "--fail-on", "any", name="rescan")
        current, = second["projects"]
        assert current["input_sha256"] == project["input_sha256"]
        assert current["manifest_sha256"] == sha256(changed).hexdigest() != project["manifest_sha256"]
        assert (other / "summary.json").read_bytes() != (out / "summary.json").read_bytes()
    elif case == "stale_lock":
        lock.write_bytes(lock.read_bytes() + b'\n[metadata]\ncontent-hash = "stale"\n')
    elif case == "custom_source":
        assert "unsupported_package_source" in project["inventory_reasons"]
        assert project["packages"] == ["pkg:pypi/demo@1.0.0"]
    if case != "renamed":
        monkeypatch.setattr(auto_python, "analyze", lambda *_: pytest.fail("No verified Poetry root"))
    brief = _brief(monkeypatch, root, out)
    assert brief["scan_exit_code"] == code == 1 and brief["policy_triggered"]
    assert sca_brief.next_step(brief) == sca_brief.NEXT_STEPS["incomplete"]
    item, = brief["entries"]
    assert item["application"] == {"kind": "unknown", "sites": []}
    assert auto_links.prepare(bom, project) == "unsupported"
    row, = read(out / "findings.json")
    assert auto_links.link(row, item["component_ref"], bom, [{"package": "demo"}]) == ("unknown", [])


@pytest.mark.parametrize("case", ["legacy", "changed_during_analysis", "ambiguous", "source", "snapshot"])
def test_poetry_replay_refuses_unbound_evidence(tmp_path, monkeypatch, case):
    from scripts import auto_python, python_locks

    root, _ = _poetry_app(tmp_path)
    lock = root / "poetry.lock"
    manifest = root / "pyproject.toml"
    if case == "ambiguous":
        lock.write_bytes(lock.read_bytes() + lock.read_bytes().replace(b"1.0.0", b"1.1.0"))
    if case == "source":
        manifest.write_bytes(manifest.read_bytes() + b'[[tool.poetry.source]]\nname = "private"\n')
    with monkeypatch.context() as context:
        if case == "legacy":
            from scripts import discovery

            def legacy(path, **kwargs):
                bom, raw, _ = python_locks.read_python_capture(path, **kwargs)
                bom.update(metadata={}, dependencies=[])
                bom["depreach"].update(reasons=["dependency_edges_unavailable"],
                                       issues=[{"reason": "dependency_edges_unavailable"}])
                return bom, raw, None

            context.setattr(discovery, "read_python_capture", legacy)
        code, out, summary = run(root, "--fail-on", "any")
    if case == "changed_during_analysis":
        analyze = auto_python.analyze

        def edit(files):
            manifest.write_bytes(manifest.read_bytes() + b"\n")
            return analyze(files)

        monkeypatch.setattr(auto_python, "analyze", edit)
    brief = _brief(monkeypatch, root, out)
    assert brief["scan_exit_code"] == code == 1 and brief["policy_triggered"]
    record, = brief["application_calls"]["projects"]
    if case == "snapshot":
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        _, fresh, rerun = run(root, "--fail-on", "any", name="next")
        assert summary["projects"][0]["sbom_sha256"] == rerun["projects"][0]["sbom_sha256"]
        new = _brief(monkeypatch, root, fresh)
        assert new["entries"][0]["application"] == brief["entries"][0]["application"]
        assert new["application_calls"]["projects"][0]["snapshot_sha256"] != record["snapshot_sha256"]
        return
    gap = {"legacy": "unsupported_manifest", "changed_during_analysis": "inputs_changed"}
    assert record["gaps"] == [gap.get(case, "selection_ambiguous")]
    kind = "unsupported" if case == "legacy" else "unknown"
    assert brief["entries"] and all(e["application"] == {"kind": kind, "sites": []} for e in brief["entries"])


@pytest.mark.parametrize("case, gap", [
    ("siblings", None), ("poetry_shadow", None), ("uv_shadow", "python_local_module"),
    ("missing_uv", "selection_ambiguous"), ("missing_poetry", None), ("ancestor", "workspace_resolution"),
])
def test_mixed_gitlab_python_roots_keep_distinct_call_and_review_scope(tmp_path, monkeypatch, case, gap):
    import io
    from scripts import ci_explain, evaluate_ci, gitlab_sca
    from tests.test_ci_explain import KEY, snapshot
    from tests.test_gitlab_sca import _review_transport

    root = tmp_path / "services"
    for folder in ("a", "b"):
        (root / folder).mkdir(parents=True)
    uv, _ = _uv_app(root / "a")
    poetry, _ = _poetry_app(root / "b")
    (poetry / "app.py").write_bytes(b"import demo\ndemo.private_poetry_call()\n")
    if case.endswith("_shadow"):
        service = uv if case == "uv_shadow" else poetry
        (service / "demo.py").write_bytes(b"def run(): pass\n")
    elif case.startswith("missing_"):
        service = uv if case == "missing_uv" else poetry
        (service / "pyproject.toml").unlink()
    elif case == "ancestor":
        (root / "a/uv.toml").write_bytes(b"")
    job = evaluate_ci._gitlab_job(root, write(tmp_path / "db.json", [advisory()]))
    brief = evaluate_ci._gitlab_report(job)
    first, second = brief["application_calls"]["projects"]
    assert first["manifest"] == "a/checkout/uv.lock" and second["manifest"] == "b/checkout/poetry.lock"
    poetry_gap = {"poetry_shadow": "python_local_module", "missing_poetry": "selection_ambiguous"}.get(case)
    assert first["gaps"] == ([gap] if gap else [])
    assert second["gaps"] == ([poetry_gap] if poetry_gap else [])
    direct, sibling = sorted(brief["entries"], key=lambda e: e["project_index"])
    assert direct["purl"] == sibling["purl"] == "pkg:pypi/demo@1.0.0"
    assert direct["application"]["kind"] == ("unknown" if gap else "package_call")
    assert [s["symbol"] for s in direct["application"]["sites"]] == ([] if gap else ["demo.run"])
    assert sibling["application"]["kind"] == ("unknown" if poetry_gap else "package_call")
    symbols = [site["symbol"] for site in sibling["application"]["sites"]]
    assert symbols == ([] if poetry_gap else ["demo.private_poetry_call"])
    assert brief["policy_triggered"] and brief["scan_exit_code"] == 1
    assert sca_brief.next_step(brief) == sca_brief.NEXT_STEPS["incomplete"]
    html = (job / "sca-brief.html").read_text(encoding="utf-8")
    assert ("private_poetry_call" in html) is (not poetry_gap)
    before = snapshot(job)
    code, packets, _ = dependency_explain.packets(job, 2)
    assert code == 1 and [(i, j) for i, j, _ in packets] == [(1, 1), (2, 1)]
    assert packets[0][2]["evidence"][0]["value"]["direct"] == 1
    route = "unknown" if case == "missing_poetry" else "direct"
    assert packets[1][2]["evidence"][0]["value"][route] == 1
    assert packets[0][2]["evidence"][1]["value"]["inventory_complete"] is (case != "missing_uv")
    answer = dict(focus="review_direct_constraint", evidence_ids=["e1", "e2", "e3"],
                  next_steps=["verify_registry_release"])
    calls = _review_transport(monkeypatch, "openai", answer)
    args = [str(job), "1", "openai", "offline-model"]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == 0
    assert calls == [ci_explain._request("openai", "offline-model", packets[0][2], 500)]
    review = read(job / "ai-review.json")
    assert review["scan_exit_code"] == 1 and review["omitted"] == {"limit": 1}
    assert review["entries"][0]["project_index"] == 1 and review["review_coverage"]["findings"] == 2
    assert all(path.read_bytes() == raw for path, raw in before.items())


def _pipenv_app(tmp_path, case="direct"):
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "app.py").write_bytes(b"import demo\ndemo.run()\n")
    develop = case == "develop"
    index = "private" if case == "custom" else "pypi"
    source = {"name": index, "url": "https://example.invalid/simple" if case == "custom"
              else "https://pypi.org/simple", "verify_ssl": True}
    declaration = f'[[source]]\nname = "{index}"\nurl = "{source["url"]}"\nverify_ssl = true\n'
    declaration += '[requires]\npython_version = "3.11"\n[packages]\nparent = "==2"\n'
    if develop:
        declaration += "[dev-packages]\n"
    if case != "transitive":
        declaration += 'demo = "==1.0.0"\n'
    (root / "Pipfile").write_bytes(declaration.encode())
    lock = {"_meta": {"sources": [source], "requires": {"python_version": "3.11"}},
            "default": {"parent": {"version": "==2", "index": index}}, "develop": {}}
    lock["develop" if develop else "default"]["demo"] = {
        "version": "==1.0.0", "index": index, "markers": "python_version < '3.12'"}
    write(root / "Pipfile.lock", lock)
    return root, write(tmp_path / "db.json", [advisory()])


@pytest.mark.parametrize("case", ["direct", "transitive", "develop", "custom"])
def test_gitlab_pipenv_lock_scope_does_not_prove_a_direct_import(tmp_path, case):
    from scripts import evaluate_ci, python_locks

    root, database = _pipenv_app(tmp_path, case)
    job = evaluate_ci._gitlab_job(root, database)
    brief = evaluate_ci._gitlab_report(job)
    summary = read(job / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "Pipfile.lock"
    assert project["inventory_reasons"] == ["dependency_edges_unavailable"]
    lock = root / "Pipfile.lock"
    bom, raw, companion = python_locks.read_python_capture(
        lock, environment={"python_full_version": summary["python_version"]})
    assert sha256(raw).hexdigest() == project["input_sha256"] and companion == (root / "Pipfile").read_bytes()
    assert project["manifest_sha256"] == sha256(companion).hexdigest()
    assert read(job / "project-0001/inventory.json")["manifest_sha256"] == project["manifest_sha256"]
    assert bom.pop("depreach")["environment"]["python_full_version"] == "3.11.0"
    assert bom == read(job / "project-0001/sbom.json") and not bom["dependencies"]
    demo, = [c for c in bom["components"] if c["name"] == "demo"]
    props = {p["name"]: p["value"] for p in demo["properties"]}
    assert props["depreach:source-kind"] == "index"
    assert props["depreach:dependency-scope"] == ("group:develop" if case == "develop" else "runtime")
    runtime = python_locks.read_python_lock(lock, environment={"python_full_version": "3.11.0"}, include_dev=False)
    assert (demo in runtime["components"]) is (case != "develop")
    later = python_locks.read_python_lock(lock, environment={"python_full_version": "3.12.0"})
    assert [c["name"] for c in later["components"]] == ["parent"]
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] and brief["coverage"] == "partial"
    item, = brief["entries"]
    assert item["component_ref"] == demo["bom-ref"] and item["status"] == "unsupported"
    assert item["application"] == {"kind": "unsupported", "sites": []}


def test_pipenv_same_lock_preserves_distinct_declarations_without_inventing_edges(tmp_path):
    from scripts import python_locks

    captures = []
    for case in ("direct", "transitive"):
        folder = tmp_path / case
        folder.mkdir()
        root, _ = _pipenv_app(folder, case)
        captures.append(python_locks.read_python_capture(root / "Pipfile.lock"))
        assert (b'demo = "' in (root / "Pipfile").read_bytes()) is (case == "direct")
    assert captures[0][:2] == captures[1][:2]
    assert captures[0][2] != captures[1][2]
    assert not captures[0][0]["dependencies"]


@pytest.mark.parametrize("kind", ["missing", "oversize", "changed"])
def test_pipenv_no_import_guidance_for_unavailable_or_stale_manifest(tmp_path, monkeypatch, kind):
    root, _ = _pipenv_app(tmp_path)
    manifest = root / "Pipfile"
    original = manifest.read_bytes()
    if kind == "missing":
        manifest.unlink()
    elif kind == "oversize":
        manifest.write_bytes(b"#" * (1024 * 1024 + 1))
    code, out, summary = run(root, "--fail-on", "any", "--python-version", "3.11.0")
    project, = summary["projects"]
    assert project["completeness"] == "partial" and project["instances"] == 2
    if kind == "changed":
        manifest.write_bytes(b'[packages]\nother = "*"\n')
        assert project["manifest_sha256"] == sha256(original).hexdigest()
    else:
        assert project["manifest_sha256"] is None
        reason = "pipenv_manifest_missing" if kind == "missing" else "pipenv_manifest_unavailable"
        assert reason in project["inventory_reasons"]
    brief = _brief(monkeypatch, root, out)
    assert brief["scan_exit_code"] == code == 1
    assert brief["application_calls"]["projects"][0]["gaps"] == ["unsupported_manifest"]
    assert brief["entries"][0]["application"] == {"kind": "unsupported", "sites": []}


def _bound_pipenv(tmp_path, case="direct"):
    from scripts.python_locks import tomllib

    root, database = _pipenv_app(tmp_path, case)
    manifest, file = root / "Pipfile", root / "Pipfile.lock"
    data = read(file)
    if case == "stdlib":
        manifest.write_bytes(manifest.read_bytes().replace(b"demo", b"json"))
        data["default"]["json"] = data["default"].pop("demo")
        (root / "app.py").write_bytes(b"import json\njson.run()\n")
        write(database, [advisory(name="json")])
    config = tomllib.loads(manifest.read_text(encoding="utf-8"))
    normalized = {"_meta": dict(data["_meta"]), "default": config["packages"],
                  "develop": config.get("dev-packages", {})}
    digest = sha256(json.dumps(normalized, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
    data["_meta"].update({"hash": {"sha256": digest}, "pipfile-spec": 6})
    write(file, data)
    return root, database


@pytest.mark.parametrize("case", ["direct", "transitive", "custom", "develop", "version", "stale", "missing",
                                  "other_python", "inactive", "platform", "alias", "index", "ssl", "digest"])
def test_direct_pipenv_edge_requires_bound_default_selection(tmp_path, case):
    root, _ = _bound_pipenv(tmp_path, case)
    manifest, file = root / "Pipfile", root / "Pipfile.lock"
    data = read(file)
    if case == "version":
        data["default"]["demo"]["version"] = "==1.1.0"
    elif case == "stale":
        manifest.write_bytes(manifest.read_bytes().replace(b'demo = "==1.0.0"', b""))
    elif case == "missing":
        manifest.unlink()
    elif case in ("inactive", "platform"):
        data["default"]["demo"]["markers"] = ("python_version < '3.10'" if case == "inactive"
                                                else "sys_platform != 'unavailable'")
    elif case == "alias":
        data["default"]["Demo"] = dict(data["default"]["demo"], version="==1.1.0")
    elif case == "index":
        data["default"]["demo"]["index"] = "another"
    elif case == "ssl":
        data["_meta"]["sources"][0]["verify_ssl"] = 1
    elif case == "digest":
        data["_meta"]["hash"]["sha256"] = "0" * 64
    write(file, data)
    target = "3.10.0" if case == "other_python" else "3.11.0"
    code, out, summary = run(root, "--fail-on", "any", "--python-version", target)
    project, = summary["projects"]
    assert project["completeness"] == "partial" and code == (0 if case == "inactive" else 1)
    bom = read(out / "project-0001/sbom.json")
    if case in ("direct", "transitive"):
        refs = ["python:parent@2"]
        if case == "direct":
            refs.insert(0, "python:demo@1.0.0")
        assert bom["dependencies"] == [{"ref": "python:root", "dependsOn": refs}]
        assert project["inventory_reasons"] == ["transitive_closure_not_established"]
        path, = read(out / "findings.json")[0]["dependency_paths"]
        assert path["status"] == ("resolved" if case == "direct" else "unknown")
    else:
        assert not bom["dependencies"] and not bom["metadata"]
        gap = "pipenv_manifest_missing" if case == "missing" else "pipenv_binding_unverified"
        assert gap in project["inventory_reasons"] and "dependency_edges_unavailable" in project["inventory_reasons"]


@pytest.mark.parametrize("case", ["direct", "transitive", "custom", "develop", "stdlib", "local", "stale",
                                  "wrong_target", "omit_dev", "late_lock", "mixed"])
def test_pipenv_call_requires_verified_active_import(tmp_path, monkeypatch, case):
    from scripts import auto_python

    root, _ = _bound_pipenv(tmp_path, "develop" if case == "omit_dev" else case)
    if case == "local":
        (root / "demo.py").write_bytes(b"def run(): pass\n")
    flags = ["--omit-dev"] if case == "omit_dev" else []
    code, out, summary = run(root, "--fail-on", "any", "--python-version", "3.11.0", *flags)
    if case == "stale":
        (root / "Pipfile").write_bytes(b'[packages]\nother = "==1.0.0"\n')
    elif case == "mixed":
        (root / "requirements.txt").write_bytes(b"demo==1.0.0\n")
    elif case == "late_lock":
        original = auto_python.analyze

        def change(files):
            lock = root / "Pipfile.lock"
            lock.write_bytes(lock.read_bytes() + b"\n")
            return original(files)

        monkeypatch.setattr(auto_python, "analyze", change)
    elif case == "wrong_target":
        analysis = auto_evidence.Analysis(root, "a" * 40)
        bom = read(out / "project-0001/sbom.json")
        analysis.start(1, summary["projects"][0], bom, dict(summary, python_version="3.10.0"))
        assert not analysis.calls and analysis.projects[0]["gaps"] == ["selection_ambiguous"]
        return
    brief = _brief(monkeypatch, root, out)
    assert brief["scan_exit_code"] == code == (0 if case == "omit_dev" else 1)
    if case == "omit_dev":
        assert not brief["entries"] and summary["projects"][0]["packages"] == ["pkg:pypi/parent@2"]
        return
    item, = brief["entries"]
    assert item["status"] == "unsupported" and item["is_reachable"] is None and item["runtime_proven"] is False
    if case == "direct":
        assert item["application"]["kind"] == "package_call"
        site, = item["application"]["sites"]
        assert site["symbol"] == "demo.run" and site["line"] == 2 and site["file"] == "app.py"
        assert site["source_sha256"] == sha256((root / "app.py").read_bytes()).hexdigest()
    else:
        assert item["application"] == {"kind": "unknown", "sites": []}
        gap = {"local": "python_local_module", "stale": "inputs_changed", "late_lock": "inputs_changed",
               "mixed": "ambiguous_python_inputs", "custom": "selection_ambiguous", "develop": "selection_ambiguous"}
        if case in gap:
            assert gap[case] in brief["application_calls"]["projects"][0]["gaps"]


def test_call_summary_counts_shown_installations_separately_from_advisories():
    from scripts.auto_report import _call_summary

    def entry(ref, kind, status, advisory):
        return dict(project_index=0, component_ref=ref, application={"kind": kind}, status=status, advisory=advisory)

    first = "node_modules/a/node_modules/lib"
    second = "node_modules/b/node_modules/lib"
    summary = _call_summary([
        entry(first, "package_call", "reviewed_static_path", "A"),
        entry(first, "package_call", "unknown", "B"),
        entry(second, "parent_call", "unsupported", "A"),
        entry(second, "unknown", "unknown", "B"),
    ])
    assert "Shown installations (2): possible package calls 1, parent calls 1, unknown or unsupported observations 1" in summary
    assert "Shown advisory rows (4): reviewed static paths 1, reachable 0, unknown or unsupported targets 3" in summary
