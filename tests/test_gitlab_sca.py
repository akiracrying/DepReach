"""Generate a read-only GitLab SCA pipeline from a reviewed scanner image."""
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest
import yaml

import depreach
from scripts import ai_review, ci, ci_explain, ci_setup, sca_brief
from tests.test_ci import advisory, npm, read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_risk import _project as npm_project
from tests.test_ci_setup import GH, GL, IMAGE, preview
from tests.test_container import fixture


SCA = [*GL, "--sca"]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("GitLab setup tests must not contact a provider")

    for path in ("socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, forbidden)


@pytest.fixture
def offline(monkeypatch, no_network):
    # Only the authored Linux shell tests need to start a process.
    if sys.platform == "win32":
        info = sys.getwindowsversion()
        version = f"{info.major}.{info.minor}.{info.build}"
        monkeypatch.setattr("platform.win32_ver", lambda: (str(info.major), version, info.service_pack, ""))

    def forbidden(*args, **kwargs):
        pytest.fail("Previewing or parsing reports must not execute a project")

    monkeypatch.setattr(subprocess, "Popen", forbidden)


def test_sca_dispatch_preview_and_write(tmp_path, capsys, monkeypatch, offline):
    monkeypatch.setattr(sys, "argv", ["depreach", "init", str(tmp_path), *SCA])
    assert depreach.main() == 0
    output = capsys.readouterr()
    assert not list(tmp_path.iterdir()) and "GitHub" not in output.err
    workflow = yaml.safe_load(output.out)
    assert set(workflow) == {"depreach-sca"}
    job = workflow["depreach-sca"]
    plain, _ = preview(tmp_path, capsys, *GL)
    reference = plain["depreach-review"]
    assert job["stage"] == "test"
    assert job["image"] == {"name": IMAGE, "entrypoint": [""]}
    assert job["inherit"] == {"default": False, "variables": False}
    assert job["dependencies"] == []
    assert job["rules"] == reference["rules"]
    assert job["variables"] == reference["variables"]
    assert job["artifacts"] == reference["artifacts"]
    script, = job["script"]
    assert 'cd "$work"' in script and 'env -i HOME="$work"' in script
    assert '/opt/depreach/bin/python -I -B -m depreach ci "$CI_PROJECT_DIR"' in script
    assert '--output "$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID" --fail-on critical' in script
    assert not any(word in output.out.lower() for word in (
        "token", "secret", "--apply", "--allow-", "draft", "autofix", "pip install", "|| true"))
    assert ci_setup.main([str(tmp_path), *SCA, "--write"]) == 0
    assert (tmp_path / ".gitlab-ci.yml").read_text(encoding="utf-8") == output.out


def test_sca_include_preserves_edits_and_ignores_github_workflows(tmp_path, capsys, offline):
    existing = tmp_path / ".gitlab-ci.yml"
    existing.write_bytes(b"operator-edit\xff")
    github = tmp_path / ".github/workflows/depreach.yml"
    github.parent.mkdir(parents=True)
    github.write_bytes(b"unchanged")
    include = tmp_path / "depreach.gitlab-ci.yml"
    options = [*SCA, "--fail-on", "never", "--source", "osv", "--require-complete"]
    workflow, output = preview(tmp_path, capsys, *options)
    job = workflow["depreach-sca"]
    assert job["stage"] == ".pre"
    assert "--fail-on never --source osv --require-complete" in job["script"][0]
    assert "api.osv.dev" in output.err
    assert "local: '/depreach.gitlab-ci.yml'" in output.err
    assert not include.exists()
    assert ci_setup.main([str(tmp_path), *options, "--write"]) == 0
    assert include.read_text(encoding="utf-8") == output.out
    include.write_bytes(b"keep")
    assert ci_setup.main([str(tmp_path), *SCA, "--write"]) == 4
    assert include.read_bytes() == b"keep"
    assert existing.read_bytes() == b"operator-edit\xff"
    assert github.read_bytes() == b"unchanged"


@pytest.mark.parametrize("extra", [
    ["--new-only"], ["--daily"], ["--autopilot"], ["--autofix"], ["--allow-go"],
    ["--watch", "any"], ["--python-version", "3.11"], ["--node-draft"],
    ["--ai-scope", "dependencies"], ["--ai-preview", "--ai-scope", "reachability"],
    ["--ai-preview", "--reachability"], ["--ai-preview", "--autofix"],
    ["--reachability"], ["--action-sha", "a" * 40], ["--fetch-kev"], ["--draft-image", IMAGE],
])
def test_sca_rejects_unsupported_options(tmp_path, extra, offline):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *SCA, *extra, "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("layout", ["standalone", "include"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_layout_preview_matches_default_file_bytes(tmp_path, capsys, monkeypatch, offline, layout, newline):
    fresh = tmp_path / "default"
    fresh.mkdir()
    if layout == "include":
        (fresh / ".gitlab-ci.yml").write_bytes(b"existing")
    flags = [*SCA, "--include-tags", "--ai-preview", "--fail-on", "high", "--source", "osv"]
    assert ci_setup.main([str(fresh), *flags, "--write"]) == 0
    capsys.readouterr()
    filename = "depreach.gitlab-ci.yml" if layout == "include" else ".gitlab-ci.yml"
    expected = (fresh / filename).read_bytes()

    root = tmp_path / "current checkout"
    root.mkdir()
    for name in (".gitlab-ci.yml", "depreach.gitlab-ci.yml"):
        (root / name).write_bytes(b"private-sentinel\xff")
    before = snapshot(root)
    with io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline=newline) as output:
        with monkeypatch.context() as cli:
            cli.setattr(sys, "stdout", output)
            cli.setattr(sys, "argv", ["depreach", "init", str(root), *flags, "--gitlab-layout", layout])
            assert depreach.main() == 0
        output.flush()
        assert output.buffer.getvalue() == expected
    diagnostic = capsys.readouterr().err
    assert "api.osv.dev" in diagnostic and "private-sentinel" not in diagnostic
    assert ("include:" in diagnostic) is (layout == "include")
    assert snapshot(root) == before and set(root.rglob("*")) == set(before)
    job = yaml.safe_load(expected)["depreach-sca"]
    assert job["stage"] == (".pre" if layout == "include" else "test")
    assert job["rules"][-1] == {"if": "$CI_COMMIT_TAG"}
    assert "--fail-on high" in job["script"][0] and "depreach explain" in job["script"][0]


def test_layout_preview_rejects_missing_pin_and_renderer_failure(tmp_path, capsys, monkeypatch, offline):
    flags = [str(tmp_path), "--platform", "gitlab", "--sca", "--gitlab-layout", "include"]
    with pytest.raises(SystemExit) as exc:
        ci_setup.main(flags)
    assert exc.value.code == 2 and not capsys.readouterr().out

    def broken(*args, **kwargs):
        raise yaml.YAMLError("private-sentinel")

    monkeypatch.setattr(ci_setup.yaml, "dump", broken)
    assert ci_setup.main([*flags, "--image", IMAGE]) == 4
    output = capsys.readouterr()
    assert not output.out and "private-sentinel" not in output.err and "include:" not in output.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("extra", [[], ["--ai-preview", "--include-tags", "--gitlab-layout", "include"]])
def test_application_calls_change_only_isolated_brief_generation(tmp_path, capsys, offline, extra):
    baseline, _ = preview(tmp_path, capsys, *SCA, *extra)
    workflow, _ = preview(tmp_path, capsys, *SCA, *extra, "--application-calls")
    job = workflow["depreach-sca"]
    script, = job["script"]
    assert script.count("DEPREACH_CALLS_") == 2 and script.count("CI_COMMIT_SHA") == 1
    bindings = '  DEPREACH_CALLS_ROOT="$CI_PROJECT_DIR" DEPREACH_CALLS_REVISION="${CI_COMMIT_SHA-}" \\\n'
    assert bindings + '  /opt/depreach/bin/python -I -B -m scripts.sca_brief "$report"' in script
    assert "require_reports sca-brief.json sca-brief.md sca-brief.html" in script
    job["script"] = [script.replace(bindings, "").replace(" sca-brief.html", "")]
    assert workflow == baseline and not list(tmp_path.iterdir())


@pytest.mark.parametrize("case", ["calls", "missing_revision", "no_parser", "oversize", "missing_sbom"])
def test_gitlab_application_brief_preserves_the_scan(tmp_path, capsys, monkeypatch, offline, case):
    from scripts import auto_evidence, auto_node

    if case == "calls":
        pytest.importorskip("tree_sitter")
        pytest.importorskip("tree_sitter_typescript")
        pytest.importorskip("tree_sitter_javascript")
    root = tmp_path / "source with spaces"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    source = b"import demo\ndemo.private_api('private-value')\n"
    if case == "oversize":
        source += b"#" * auto_evidence._MAX_SOURCE
    (root / "private&app.py").write_bytes(source)
    npm(root / "web")
    (root / "web/entry.js").write_bytes(b"import {privateMethod} from 'parent'; privateMethod()")
    (root / "go.mod").write_bytes(b"module example.org/service\nrequire example.org/lib v1.0.0\n")
    records = [advisory(), advisory("npm", "leaf"), advisory("Go", "example.org/lib")]
    for index, record in enumerate(records):
        record.update(id=f"TEST-{index}", aliases=[], database_specific={"severity": "CRITICAL"})
    db = write(tmp_path / "local.json", records)
    workflow, _ = preview(root, capsys, *SCA, "--application-calls", "--ai-preview")
    args = _scan_args(workflow["depreach-sca"]["script"][0], root)
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == 1
    report = Path(args[2])
    if case == "missing_sbom":
        (report / "project-0001/sbom.json").unlink()
    if case == "no_parser":
        def unavailable(*args, **kwargs):
            raise ImportError("private-parser-location")
        monkeypatch.setattr(auto_node, "parse_javascript", unavailable)
    revision = "" if case == "missing_revision" else "a" * 40
    original = snapshot(report)
    monkeypatch.setenv("DEPREACH_CALLS_ROOT", str(root))
    monkeypatch.setenv("DEPREACH_CALLS_REVISION", revision)
    capsys.readouterr()
    code = sca_brief.main([str(report)])
    assert capsys.readouterr() == ("", "")
    if case == "missing_sbom":
        assert code == 4 and snapshot(report) == original
        return
    assert code == 0 and all(path.read_bytes() == raw for path, raw in original.items())
    summary = read(report / "summary.json")
    data = read(report / "sca-brief.json")
    page = (report / "sca-brief.html").read_text(encoding="utf-8")
    markdown = (report / "sca-brief.md").read_text(encoding="utf-8")
    assert data["scan_exit_code"] == summary["exit_code"] == 1
    assert data["policy_triggered"] is summary["policy"]["triggered"] is True
    assert data["verification"] == summary.get("verification", "not_run")
    assert data["counts"]["critical_with_path"] == 0
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None and not e["runtime_proven"]
               for e in data["entries"])
    calls = data["application_calls"]
    assert calls["workflow_revision"] == (revision or None)
    projects = {p["project_index"]: p for p in calls["projects"]}
    evidence = {projects[e["project_index"]]["manifest"]: e["application"] for e in data["entries"]}
    assert "private-value" not in page + json.dumps(data)
    assert all(value not in markdown for value in ("private", "entry.js", str(root), "a" * 40))
    if case == "missing_revision":
        assert all(p["gaps"] == ["revision_unavailable"] for p in projects.values())
        assert all(item == {"kind": "unknown", "sites": []} for item in evidence.values())
        assert "revision_unavailable" in page
        return
    assert evidence["go.mod"] == {"kind": "unsupported", "sites": []}
    assert "unsupported_manifest" in page
    direct, parent = evidence["requirements.txt"], evidence["web/package-lock.json"]
    if case == "calls":
        assert direct["kind"] == "package_call" and parent["kind"] == "parent_call"
        assert direct["sites"][0]["symbol"] == "demo.private_api"
        assert parent["sites"][0]["symbol"] == "parent.privateMethod"
        assert "private&amp;app.py:2" in page and "parent.privateMethod" in page
        before = snapshot(report)
        for _, name in ai_review.PROVIDERS.values():
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(ci_explain, "_ask", lambda *a, **kw: pytest.fail("No live model calls"))
        assert ci_explain.main(_preview_args(workflow["depreach-sca"]["script"][0], report)) == 0
        for suffix in ("json", "html"):
            preview_bytes = (report / f"deepseek-preview.{suffix}").read_bytes()
            assert all(value not in preview_bytes for value in (b"private", b"entry.js", b"a" * 40))
        assert all(path.read_bytes() == raw for path, raw in before.items())
    elif case == "no_parser":
        assert parent == {"kind": "unknown", "sites": []} and "node_parser_unavailable" in page
        assert "private-parser-location" not in page + json.dumps(data)
    else:
        assert direct == {"kind": "unknown", "sites": []} and "file_limit" in page


def test_only_gitlab_sca_emits_fixed_recovery_instructions(tmp_path, capsys, offline):
    job, _ = preview(tmp_path, capsys, *SCA)
    plain, _ = preview(tmp_path, capsys, *GL)
    script, = job["depreach-sca"]["script"]
    assert 'artifact: $file' not in script
    for hint in ("Check for a fresh checkout and advisory source access.",
                 "Check free space and report write permissions.",
                 "Check this job's scan reports for missing data.",
                 "Check both brief outputs in this job."):
        line, = [line for line in script.splitlines() if hint in line]
        assert '>&2' in line and '$' not in line.replace('$status', '')
        assert hint not in plain["depreach-review"]["script"][0]


def test_sca_brief_contract_and_distribution(tmp_path, capsys, offline):
    workflow, _ = preview(tmp_path, capsys, *SCA)
    script, = workflow["depreach-sca"]["script"]
    assert script.count("env -i HOME=") == script.count("/opt/depreach/bin/python -I -B -m ") == 3
    assert script.count(">/dev/null 2>&1") == 2
    assert script.index("0|1|3)") < script.index("require_reports summary.json") < script.index(
        'scripts.sca_brief "$report"') < script.index("require_reports sca-brief.json sca-brief.md")
    command = 'scripts.sca_brief --next-step 2>/dev/null < "$report/sca-brief.json"'
    assert script.count(command) == 1
    assert script.index("require_reports sca-brief.json sca-brief.md") < script.index(command)
    assert 'if ! suggestion=$(' in script and script.count('$suggestion') == 1
    assert 'case "$suggestion" in' in script
    for text in sca_brief.NEXT_STEPS.values():
        assert f"{shlex.quote(text)}) echo {shlex.quote('DepReach next step: ' + text)} ;;" in script
    assert '*) echo "DepReach next step unavailable. Review the job artifacts." ;;' in script
    assert script.endswith('exit "$status"\n')
    assert all(word not in script for word in ("--live", "DEPREACH_CALLS", "explain", "cat "))
    plain, _ = preview(tmp_path, capsys, *GL)
    assert "sca_brief" not in plain["depreach-review"]["script"][0]
    root = Path(__file__).resolve().parents[1]
    guide = (root / "docs/GITLAB.md").read_text(encoding="utf-8")
    example = guide.split("## Read the result", 1)[1].split("```text\n", 1)[1].split("```", 1)[0]
    advice, verdict = example.splitlines()
    assert advice == "DepReach next step: " + sca_brief.NEXT_STEPS["incomplete"]
    assert shlex.quote(advice) in script
    assert verdict == "DepReach scan exit 1. See the job artifacts for the report and local agent brief."
    assert verdict.replace("exit 1", "exit $status") in script
    assert (root / "scripts/sca_brief.py").is_file()
    assert 'packages = ["scripts"]' in (root / "pyproject.toml").read_text(encoding="utf-8")
    assert "recursive-include scripts *.py" in (root / "MANIFEST.in").read_text(encoding="utf-8")
    assert "!scripts/*.py" in (root / ".dockerignore").read_text(encoding="utf-8")
    assert "COPY scripts/*.py" in (root / "Dockerfile").read_text(encoding="utf-8")


def _scan_args(script, root):
    command = script.split("-m depreach ci ", 1)[1].split(" >/dev/null", 1)[0]
    args = shlex.split(command.replace("\\\n", " "))
    assert args[:3] == ["$CI_PROJECT_DIR", "--output", "$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID"]
    return [arg.replace("$CI_PROJECT_DIR", str(root)).replace("$CI_JOB_ID", "42") for arg in args]


@pytest.mark.skipif(sys.platform != "linux", reason="Requires POSIX runner shells")
@pytest.mark.parametrize("shell", ["/bin/sh", "/bin/bash"])
@pytest.mark.parametrize("status", [0, 1, 3])
@pytest.mark.parametrize("unexpected", [True, False])
def test_traced_advice_keeps_response_private(tmp_path, shell, status, unexpected):
    from scripts import gitlab_sca

    normal = sca_brief.NEXT_STEPS["incomplete"]
    response = "private-response-sentinel" if unexpected else normal
    (tmp_path / "sca-brief.json").write_bytes(response.encode() + b"\n")
    # Only replace the isolated interpreter. Read the synthetic reply from stdin.
    (tmp_path / "respond").write_bytes(b'IFS= read -r reply && echo "$reply"\n')
    script = gitlab_sca._script(":", True, False, False)
    tail = script.split("require_reports sca-brief.json sca-brief.md\n", 1)[1]
    tail = tail.replace('exit "$status"', 'test "$suggestion" = parent || echo changed\nexit "$status"')
    probe = f"""set -eu
work=.
report=.
status={status}
suggestion=parent
set -x
{tail.replace('/opt/depreach/bin/python', 'sh ./respond')}"""
    result = subprocess.run([shell, "-c", probe], cwd=tmp_path, capture_output=True, timeout=15)
    assert result.returncode == status
    assert b"private-response-sentinel" not in result.stdout + result.stderr
    assert b"exit " + str(status).encode() in result.stderr
    advice = ("DepReach next step unavailable. Review the job artifacts." if unexpected
              else "DepReach next step: " + normal)
    assert result.stdout.decode().splitlines() == [
        advice, f"DepReach scan exit {status}. See the job artifacts for the report and local agent brief."]


def test_advice_reads_only_the_current_job_on_retry(tmp_path, capsys, monkeypatch, offline):
    root = tmp_path / "source with spaces"
    npm_project(root)
    workflow, _ = preview(root, capsys, *SCA)
    script, = workflow["depreach-sca"]["script"]
    assert 'report="$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID"' in script
    assert script.count('< "$report/sca-brief.json"') == 1
    assert script.index("require_reports sca-brief.json sca-brief.md") < script.index("--next-step")
    args = _scan_args(script, root)
    first = Path(args[2])
    records = [{"id": f"TEST-{i}", "database_specific": {"severity": "CRITICAL"},
                "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]}
               for i in range(101)]
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(sys, "argv", ["depreach", "next-step"])
    original = {}
    for job, items, code, advice in (("42", records, 1, "Review all findings in the full report"),
                                     ("43", [], 0, "Review the scan and policy evidence")):
        report = first.with_name(job)
        args[2] = str(report)
        db = write(tmp_path / f"db-{job}.json", items)
        assert ci.main([*args, "--offline", "--advisories", str(db)]) == code
        assert sca_brief.main([str(report)]) == 0
        brief = report / "sca-brief.json"
        assert read(brief)["omitted"] == (1 if job == "42" else 0)
        assert not list(report.glob("deepseek-preview.*"))
        assert not (report / "verification.json").exists()
        assert not (report / "sca-brief.html").exists()
        assert read(brief)["scan_exit_code"] == read(report / "summary.json")["exit_code"] == code
        original.update(snapshot(report))
        capsys.readouterr()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(brief.read_bytes())))
        assert depreach.main() == 0
        assert capsys.readouterr() == (advice + "\n", "")
        # A second read at EOF must not return a previous job's instruction.
        assert depreach.main() == 4
        assert capsys.readouterr() == (sca_brief._UNAVAILABLE + "\n", "")
        assert snapshot(first.parent) == original

    # A collision on the current job remains a hard failure, even with valid old advice.
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == 4
    assert snapshot(first.parent) == original


def _preview_args(script, report):
    command = script.split("-m depreach explain ", 1)[1].split(" >/dev/null", 1)[0]
    argv = shlex.split(command.replace("\\\n", " "))
    return [arg.replace("$report", str(report)) for arg in argv]


@pytest.mark.parametrize("threshold,strict,code", [("never", False, 0), ("high", False, 1), ("never", True, 3)])
def test_offline_brief_and_preview_preserve_scan_result(fixture, threshold, strict, code, offline, capsys, monkeypatch):
    source, output, _, db = fixture
    report = source / ".depreach-ci/42"
    args = [str(source), "--output", str(report), "--offline", "--advisories", str(db), "--fail-on", threshold]
    if strict:
        args.append("--require-complete")
    assert ci.main(args) == code
    original = {p: p.read_bytes() for p in report.rglob("*") if p.is_file()}
    assert sca_brief.main([str(report)]) == 0
    assert all(p.read_bytes() == data for p, data in original.items())
    brief = read(report / "sca-brief.json")
    assert brief["scan_exit_code"] == code and brief["advisory_only"] is True
    assert brief["policy_triggered"] is (code == 1)
    assert brief["coverage"] == "partial"
    assert "TEST-CONTAINER-1" not in (report / "sca-brief.md").read_text(encoding="utf-8")

    before = snapshot(report)
    capsys.readouterr()
    workflow, _ = preview(source, capsys, *SCA, "--ai-preview")
    script, = workflow["depreach-sca"]["script"]
    assert script.count("env -i HOME=") == script.count("/opt/depreach/bin/python -I -B -m ") == 4
    assert script.index('exit "$status"') < script.index("require_reports sca-brief.json") < script.index(
        "depreach explain") < script.rindex('exit "$status"')
    argv = _preview_args(script, report)
    assert argv[-4:] == ["--output", f"{report}/deepseek-preview.json", "--html", f"{report}/deepseek-preview.html"]
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(ci_explain, "_ask", lambda *a, **kw: pytest.fail("No live model calls"))

    assert ci_explain.main(argv) == 0
    data = read(report / "deepseek-preview.json")
    assert data["scan_exit_code"] == code and data["dry_run"] is True and data["scan_unchanged"] is True
    assert data["entries"] and data["model"] == "synthetic-offline-preview"
    page = report / "deepseek-preview.html"
    assert page.stat().st_size and "TEST-CONTAINER-1" not in page.read_text(encoding="utf-8")
    assert snapshot(report) == {**before, page: page.read_bytes(),
                                report / "deepseek-preview.json": (report / "deepseek-preview.json").read_bytes()}

    # Damage a copy after the brief has been written. The optional command must
    # refuse it without changing the saved status, brief or other evidence.
    broken = shutil.copytree(report, output / "broken", ignore=shutil.ignore_patterns("deepseek-preview.*"))
    (broken / "findings.json").write_bytes(b"malformed-sentinel")
    damaged = snapshot(broken)
    assert ci_explain.main(_preview_args(script, broken)) == 4 and snapshot(broken) == damaged
    logs = capsys.readouterr()
    assert "malformed-sentinel" not in logs.out + logs.err


# The fixture is outside the checkout. Run only the installed, isolated CLI.
_PREVIEW_PROBE = """
from pathlib import Path
import runpy
import shutil
import sys

home = Path(__file__).parent
assert sys.argv[1:6] == ["-I", "-B", "-m", "depreach", "explain"]
report = Path(sys.argv[6])
shutil.copytree(report, home / "before")

def deny(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"}:
        (home / "forbidden").touch()
        raise AssertionError("Unexpected external action")

sys.addaudithook(deny)
from scripts import ci_explain
ci_explain._ask = lambda *a, **kw: deny("socket.connect", ())
sys.argv = sys.argv[4:]
runpy.run_module("depreach", run_name="__main__")
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Run the generated POSIX job on Linux")
@pytest.mark.parametrize("case,expected", [
    ("calls-retry", 1), ("calls-no-sha", 0), ("calls-bad-sha", 3), ("calls-no-html", 4),
    ("pass", 0), ("blocked", 1), ("incomplete", 3), ("scan-error", 7),
    ("no-report", 4), ("brief-error", 4), ("no-brief", 4), ("tag-scan-error", 7),
    ("missing-advice", 0), ("failed-advice", 1), ("hostile-advice", 3),
    ("malformed-advice", 1), ("oversize-advice", 0), ("duplicate-advice", 1),
    ("blocked-preview", 1), ("empty-preview", 0), ("gap-preview", 3),
    ("collision-json", 1), ("collision-html", 0), ("failed-preview", 1), ("missing-preview", 0),
    ("existing-job", 4), ("linked-parent", 4), ("earlier-job", 0),
    ("no-manifest", 3), ("unsupported-lock", 3), ("spaces", 0),
    ("tag-blocked-preview", 1), ("tag-gap-preview", 3), ("tag-failed-preview", 1), ("tag-setup", 2),
])
def test_generated_shell(fixture, capsys, case, expected, monkeypatch):
    source, output, cache, db = fixture
    tagged = case.startswith("tag-")
    case = case.removeprefix("tag-")
    if tagged:
        _tag_parent(source)
        args = ["--include-tags", "--gitlab-layout", "include"]
        if expected == 1:
            record, = read(db)
            record["database_specific"]["severity"] = "CRITICAL"
            write(db, [record])
    else:
        args = ["--fail-on", "high" if expected == 1 else "never"]
    if not tagged and case in ("scan-error", "brief-error", "no-report", "no-brief"):
        args += ["--gitlab-layout", "standalone"]
    calls = case.startswith("calls-")
    revision = {"calls-no-sha": "", "calls-bad-sha": "invalid $sha; sentinel"}.get(case, "a" * 40)
    if calls or case == "spaces":
        source = shutil.copytree(source, source.parent / "source with spaces $value")
    if calls:
        args.append("--application-calls")
        (source / "private-entry.py").write_bytes(
            b"import fixture\nfixture.private_call('private-sentinel')\nraise SystemExit(90)\n")
    if case in ("no-manifest", "unsupported-lock"):
        source = source.parent / case
        source.mkdir()
        if case == "unsupported-lock":
            (source / "bun.lockb").write_bytes(b"synthetic")
    if expected == 3 and case != "no-manifest":
        args.append("--require-complete")
    enabled = not case.endswith("-advice") and case not in (
        "pass", "blocked", "incomplete", "no-manifest", "unsupported-lock")
    if enabled:
        args.append("--ai-preview")
    if case == "empty-preview":
        write(db, [])
    probe = output / "probe.py"
    probe.write_text(_PREVIEW_PROBE, encoding="utf-8")
    previous = None
    if case in ("existing-job", "linked-parent", "earlier-job", "calls-retry"):
        parent = source / ".depreach-ci"
        if case == "linked-parent":
            target = output / "elsewhere"
            target.mkdir()
            parent.symlink_to(target, target_is_directory=True)
            previous = target
        else:
            previous = parent / ("42" if case == "existing-job" else "41")
            assert ci.main([str(source), "--offline", "--advisories", str(db),
                            "--fail-on", "high", "--output", str(previous)]) == 1
            if calls:
                with monkeypatch.context() as prior:
                    prior.setenv("DEPREACH_CALLS_ROOT", str(source))
                    prior.setenv("DEPREACH_CALLS_REVISION", "b" * 40)
                    assert sca_brief.main([str(previous)]) == 0
                assert read(previous / "sca-brief.json")["application_calls"]["workflow_revision"] == "b" * 40
            capsys.readouterr()
        (previous / "earlier-sentinel").write_bytes(b"keep")
        untouched = snapshot(previous)
    inputs = snapshot(source)
    workflow, _ = preview(source, capsys, *SCA, *args)
    job = workflow["depreach-sca"]
    assert job["artifacts"]["paths"] == [".depreach-ci/$CI_JOB_ID/"]
    script, = job["script"]
    # Replace the image interpreter with the installed CLI and a trusted snapshot.
    # Fail selected steps at the boundary without ever invoking a registry.
    wrapper = output / "python"
    advice_job = "43" if case == "brief-error" else "42"
    wrapper.write_text(f"""\
set -eu
touch {shlex.quote(str(output / "started"))}
if [ "$5" != --next-step ]; then echo 'scanned-text-sentinel'; fi
echo 'scanned-text-sentinel' >&2
test "$1 $2 $3" = "-I -B -m"
if [ "{calls}" = True ] && [ "$4" = scripts.sca_brief ] && [ "$5" != --next-step ]; then
  test "$DEPREACH_CALLS_ROOT" = {shlex.quote(str(source))}
  test "$DEPREACH_CALLS_REVISION" = {shlex.quote(revision)}
else
  test -z "${{DEPREACH_CALLS_ROOT+x}}${{DEPREACH_CALLS_REVISION+x}}"
fi
test -z "${{CI_PROJECT_DIR+x}}${{CI_COMMIT_SHA+x}}"
if [ -n "${{CI_COMMIT_TAG-}}${{IF_LEAKED-}}${{DEEPSEEK_API_KEY-}}${{PYTHONPATH-}}" ]; then
  touch {shlex.quote(str(output / "forbidden"))}
  exit 91
fi
case "$4" in
  depreach)
    if [ "$5" = explain ]; then
      touch {shlex.quote(str(output / "preview-attempted"))}
      case {case} in
        collision-json) echo keep > "$6/deepseek-preview.json" ;;
        collision-html) echo keep > "$6/deepseek-preview.html" ;;
        failed-preview|missing-preview)
          cp -R "$6" {shlex.quote(str(output / "before"))}
          if [ "{case}" = failed-preview ]; then exit 93; fi
          exit 0 ;;
      esac
      exec {shlex.quote(sys.executable)} -I -B {shlex.quote(str(probe))} "$@"
    fi
    case {case} in
      scan-error) exit 7 ;;
      no-report) exit 0 ;;
    esac
    exec {shlex.quote(sys.executable)} "$@" --offline --advisories {shlex.quote(str(db))} ;;
  scripts.sca_brief)
    if [ "$5" = --next-step ]; then
      test "$#" -eq 5
      test "$1 $2 $3" = "-I -B -m"
      test /dev/stdin -ef {shlex.quote(str(source / ".depreach-ci" / advice_job / "sca-brief.json"))}
      touch {shlex.quote(str(output / "advice-attempted"))}
      case {case} in
        missing-advice) exit 127 ;;
        failed-advice) echo "Resolve gaps in the scan"; exit 91 ;;
        hostile-advice) echo "scanned-text-sentinel"; exit 0 ;;
        duplicate-advice) sed '1s/^{{/{{"omitted":0,/' | {shlex.quote(sys.executable)} "$@"; exit $? ;;
        malformed-advice) echo '{{' | {shlex.quote(sys.executable)} "$@"; exit $? ;;
        oversize-advice) head -c 8388609 /dev/zero | {shlex.quote(sys.executable)} "$@"; exit $? ;;
      esac
      exec {shlex.quote(sys.executable)} "$@"
    fi
    touch {shlex.quote(str(output / "attempted"))}
    case {case} in
      brief-error) case "$5" in */42) exit 1 ;; esac ;;
      no-brief) exit 0 ;;
      calls-no-html) echo present > "$5/sca-brief.json"; echo present > "$5/sca-brief.md"; exit 0 ;;
    esac
    exec {shlex.quote(sys.executable)} "$@" ;;
  *) exit 92 ;;
esac
""", encoding="utf-8")
    script = script.replace("/opt/depreach/bin/python", "/bin/sh " + shlex.quote(str(wrapper)))
    script = script.replace("/tmp/depreach.XXXXXXXX", shlex.quote(str(cache / "depreach.XXXXXXXX")))
    env = {"CI_PROJECT_DIR": str(source), "CI_JOB_ID": "42", "IF_LEAKED": "unrelated-sentinel",
           "DEEPSEEK_API_KEY": "fake-key-sentinel", "PYTHONPATH": str(source),
           "DEPREACH_CALLS_ROOT": "wrong-root", "DEPREACH_CALLS_REVISION": "b" * 40}
    if revision:
        env["CI_COMMIT_SHA"] = revision
    if tagged:
        env["CI_COMMIT_TAG"] = "synthetic-tag-sentinel"
        assert job["stage"] == ".pre" and job["rules"][-1] == {"if": "$CI_COMMIT_TAG"}
    if case == "setup":
        env.pop("CI_JOB_ID")
    result = subprocess.run(["/bin/sh", "-ec", script], env=env, cwd=source, capture_output=True, timeout=90)
    logs = result.stdout + result.stderr
    assert result.returncode == expected, logs
    assert b"scanned-text-sentinel" not in logs and b"TEST-CONTAINER-1" not in logs
    assert b"synthetic-tag-sentinel" not in logs
    if calls:
        assert all(item not in logs for item in (b"private", b"invalid $sha", b"a" * 40, str(source).encode()))
    if case == "setup":
        assert not (output / "started").exists() and snapshot(source) == inputs
        assert not (source / ".depreach-ci").exists()
        assert result.stderr.strip() == b"DepReach requires a numeric CI_JOB_ID for job artifacts."
        return
    assert (output / "advice-attempted").exists() is (expected in (0, 1, 3))
    if expected not in (0, 1, 3):
        assert b"DepReach next step" not in logs
    attempted = enabled and expected in (0, 1, 3)
    assert (output / "preview-attempted").exists() is attempted
    assert not (output / "forbidden").exists()
    assert all(path.read_bytes() == data for path, data in inputs.items())
    assert b"fake-key-sentinel" not in logs and b"unrelated-sentinel" not in logs
    assert (output / "attempted").exists() is (case not in ("scan-error", "no-report", "existing-job", "linked-parent"))
    if previous is not None:
        assert snapshot(previous) == untouched and b"earlier-sentinel" not in logs
        if case == "linked-parent":
            assert not (previous / "42").exists()
        if case not in ("earlier-job", "calls-retry"):
            assert result.stderr.strip() == (
                b"DepReach scan failed (exit 4). Check for a fresh checkout and advisory source access.")
    if expected in (0, 1, 3):
        report = source / ".depreach-ci/42"
        assert read(report / "summary.json")["exit_code"] == read(report / "sca-brief.json")["scan_exit_code"] == expected
        assert (report / "sca-brief.md").stat().st_size
        advice = ("DepReach next step unavailable. Review the job artifacts." if case.endswith("-advice")
                  else "DepReach next step: Resolve gaps in the scan")
        assert result.stdout.decode().splitlines() == [
            advice, f"DepReach scan exit {expected}. See the job artifacts for the report and local agent brief."]
        if tagged:
            summary = read(report / "summary.json")
            assert summary["policy"]["fail_on"] == "critical"
            if expected == 1:
                entry, = read(report / "sca-brief.json")["entries"]
                assert summary["policy"]["triggered"] and entry["severity"] == "CRITICAL"
                assert entry["candidate_version"] is None and entry["action"] == "check_upstream"
            else:
                assert summary["coverage"] == "partial" and summary["policy"]["require_complete"]
        artifacts = snapshot(report)
        assert not any(b"fake-key-sentinel" in data or b"unrelated-sentinel" in data for data in artifacts.values())
        extra = set(report.glob("deepseek-preview.*"))
        if not attempted:
            assert not extra
            return
        before = output / "before"
        original = {report / path.relative_to(before): data for path, data in snapshot(before).items()}
        assert not (report / "earlier-sentinel").exists()
        if calls or case in ("blocked-preview", "empty-preview", "gap-preview", "earlier-job", "spaces"):
            payload, page = report / "deepseek-preview.json", report / "deepseek-preview.html"
            assert extra == {payload, page} and page.stat().st_size
            assert not result.stderr
            data = read(payload)
            assert data["dry_run"] is True and data["scan_exit_code"] == expected
            assert bool(data["entries"]) is (case != "empty-preview")
            if calls:
                brief = read(report / "sca-brief.json")
                evidence = brief["application_calls"]
                entry, = brief["entries"]
                html = (report / "sca-brief.html").read_bytes()
                if case == "calls-retry":
                    assert evidence["workflow_revision"] == revision
                    assert entry["application"]["sites"][0]["symbol"] == "fixture.private_call"
                    assert b"private-entry.py:2" in html
                else:
                    assert evidence["workflow_revision"] is None
                    assert entry["application"] == {"kind": "unknown", "sites": []}
                    assert b"revision_unavailable" in html
                for path in extra:
                    assert b"private" not in artifacts[path] and b"a" * 40 not in artifacts[path]
            assert {p: d for p, d in artifacts.items() if p not in extra} == original
        else:
            assert result.stderr.strip() == b"DepReach dependency preview unavailable. The scan result is unchanged."
            assert artifacts == original
            if case.startswith("collision-"):
                only, = extra
                assert only.read_text(encoding="utf-8").strip() == "keep"
            else:
                assert not extra
    elif case in ("scan-error", "no-report", "no-brief", "brief-error", "calls-no-html"):
        hints = {
            "scan-error": "DepReach scan failed (exit 7). Check for a fresh checkout and advisory source access.",
            "no-report": "DepReach scan missing a required artifact. Check free space and report write permissions.",
            "calls-no-html": "DepReach brief missing a required artifact. Check both brief outputs in this job.",
            "no-brief": "DepReach brief missing a required artifact. Check both brief outputs in this job.",
            "brief-error": "DepReach could not generate the local agent brief. Check this job's scan reports for missing data.",
        }
        assert not result.stdout and result.stderr.decode().splitlines() == [hints[case]]
        if case == "brief-error":
            failed = source / ".depreach-ci/42"
            saved = snapshot(failed)
            assert saved and not list(failed.glob("sca-brief.*"))
            retry = subprocess.run(["/bin/sh", "-ec", script], env={**env, "CI_JOB_ID": "43"}, cwd=source,
                                   capture_output=True, timeout=90)
            assert retry.returncode == 0 and not retry.stderr
            assert retry.stdout.splitlines() == [
                b"DepReach next step: Resolve gaps in the scan",
                b"DepReach scan exit 0. See the job artifacts for the report and local agent brief."]
            assert snapshot(failed) == saved and (source / ".depreach-ci/43/sca-brief.json").is_file()
            assert (output / "preview-attempted").exists() and not (output / "forbidden").exists()


@pytest.mark.parametrize("intact", [True, False], ids=["blocked-scan", "missing-sbom"])
def test_gitlab_deepseek_preview_is_offline_and_keeps_policy(tmp_path, capsys, monkeypatch, offline, intact):
    def forbidden(*args, **kwargs):
        pytest.fail("A preview cannot invoke a provider or process invalid evidence")

    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(ci_explain, "_ask", forbidden)
    root = tmp_path / "checkout-sentinel"
    service = root / "path-sentinel"
    service.mkdir(parents=True)
    name, version, advisory = "package-sentinel", "93.84.75", "TEST-ADVISORY-SENTINEL"
    (service / "requirements.txt").write_text(f"{name}=={version} # comment-sentinel\n", encoding="utf-8")
    db = write(tmp_path / "db.json", [{
        "id": advisory, "summary": "summary-sentinel", "database_specific": {"severity": "CRITICAL"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": name}, "versions": [version]}],
    }])
    job, config = preview(root, capsys, *SCA)
    assert all(word not in config.out.lower() for word in ("deepseek", "explain", "api_key", "ai-key"))
    # Replay the generated scanner arguments with an offline advisory snapshot.
    script, = job["depreach-sca"]["script"]
    args = _scan_args(script, root)
    assert args[-2:] == ["--fail-on", "critical"]
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == 1
    report = Path(args[2])
    assert sca_brief.main([str(report)]) == 0
    summary = read(report / "summary.json")
    assert summary["exit_code"] == 1 and summary["policy"]["triggered"] is True
    assert service.name in summary["projects"][0]["manifest"]
    local, = read(report / "sca-brief.json")["entries"]
    assert local["advisory"] == advisory and local["purl"] == f"pkg:pypi/{name}@{version}"
    if not intact:
        report = shutil.copytree(report, tmp_path / "incomplete-sentinel", ignore=shutil.ignore_patterns("sbom.json"))
        monkeypatch.setattr(ci_explain, "_request", forbidden)
    before = snapshot(report)
    capsys.readouterr()
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "deepseek-preview.json"
    model = "chosen-model"
    monkeypatch.setattr(sys, "argv", [
        "depreach", "explain", str(report), "--scope", "dependencies", "--provider", "deepseek",
        "--model", model, "--dry-run", "--output", output.name,
    ])
    assert depreach.main() == (0 if intact else 4)
    logs = capsys.readouterr()
    assert snapshot(report) == before and read(report / "summary.json") == summary
    assert output.exists() is intact
    visible = logs.out + logs.err + (output.read_text(encoding="utf-8") if intact else "")
    assert all(value not in visible.lower() for value in ("sentinel", version, "requirements.txt", tmp_path.name.lower()))
    if not intact:
        assert "could not read" in logs.err
        return
    data = read(output)
    assert data["provider"] == "deepseek" and data["model"] == model and data["scope"] == "dependencies"
    assert data["dry_run"] is True and data["advisory_only"] is True and data["includes_code"] is False
    assert data["scan_exit_code"] == 1 and data["scan_unchanged"] is True
    entry, = data["entries"]
    assert entry["project_index"] == entry["finding_index"] == 1 and entry["status"] == "preview"
    body = entry["body"]
    assert body["model"] == model and body["response_format"] == {"type": "json_object"}
    system, user = body["messages"]
    assert system["role"] == "system" and user["role"] == "user"
    packet = json.loads(user["content"])
    assert packet == {"scope": "dependency_paths_only", "includes_code": False, "evidence": entry["evidence"]}
    paths, hints, limits = entry["evidence"]
    assert paths["value"]["instances"] == 1 and hints["value"]["inventory_complete"] is False
    assert limits["value"] == {"runtime_verified": False, "fix_verified": False}


def test_gitlab_dependency_preview_is_explicit(tmp_path, capsys, offline):
    original, _ = preview(tmp_path, capsys, *SCA)
    enabled, output = preview(tmp_path, capsys, *SCA, "--ai-preview")
    explicit, _ = preview(tmp_path, capsys, *SCA, "--ai-preview", "--ai-scope", "dependencies")
    assert enabled == explicit
    script, = enabled["depreach-sca"].pop("script")
    default, = original["depreach-sca"].pop("script")
    assert original == enabled and "explain" not in default and "deepseek" not in default
    assert script.count("depreach explain") == 1
    assert 'depreach explain "$report" --scope dependencies' in script
    assert "--provider deepseek --model synthetic-offline-preview --dry-run" in script
    assert not any(word in output.out.lower() for word in (
        "secret", "token", "api_key", "ai-key", "--live", "https:", "autofix", "draft", "--apply"))
    assert not list(tmp_path.iterdir())


def test_plain_gitlab_still_rejects_ai_preview(tmp_path, offline):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *GL, "--ai-preview", "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


def test_two_services_map_brief_and_preview_to_local_findings(tmp_path, capsys, monkeypatch, offline):
    root = tmp_path / "checkout"
    root.mkdir()
    npm_project(root / "billing")
    npm_project(root / "shipping", nested=True)
    records = [{
        "id": f"TEST-{n}", "database_specific": {"severity": "CRITICAL" if n == 2 else "HIGH"},
        "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}],
    } for n in range(3)]
    db = write(tmp_path / "db.json", records)
    workflow, _ = preview(root, capsys, *SCA, "--ai-preview")
    script, = workflow["depreach-sca"]["script"]
    report = root / ".depreach-ci/123"
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--output", str(report),
                    "--fail-on", "critical"]) == 1
    original = snapshot(report)
    summary = read(report / "summary.json")
    assert summary["exit_code"] == 1 and summary["policy"]["triggered"] is True
    assert [p["manifest"] for p in summary["projects"]] == ["billing/package-lock.json", "shipping/package-lock.json"]
    rows = {}
    for number, project in enumerate(summary["projects"], 1):
        findings = read(report / project["artifacts"] / "findings.json")
        for position, row in enumerate(findings, 1):
            assert row["manifest"] == project["manifest"] and row["purl"] == "pkg:npm/demo@1.0.0"
            assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
            rows[number, position] = row
    assert list(rows.values()) == read(report / "findings.json") and len(rows) == 6
    assert sca_brief.main([str(report)]) == 0
    brief = read(report / "sca-brief.json")
    assert brief["scan_exit_code"] == 1 and brief["counts"]["inconclusive"] == 9
    expected = {(i, j, ref) for (i, j), row in rows.items() for ref in row["component_refs"]}
    assert len(brief["entries"]) == len(expected) == 9 and brief["omitted"] == 0
    for entry in brief["entries"]:
        i, j = entry["project_index"], entry["finding_index"]
        expected.remove((i, j, entry["component_ref"]))
        assert entry["advisory"] == rows[i, j]["cve"] and entry["purl"] == rows[i, j]["purl"]
        assert entry["status"] == "unsupported" and entry["is_reachable"] is None and not entry["runtime_proven"]
    assert not expected

    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(ci_explain, "_ask", lambda *a, **kw: pytest.fail("No live model calls"))
    assert ci_explain.main(_preview_args(script, report)) == 0
    data = read(report / "deepseek-preview.json")
    assert data["scan_exit_code"] == 1 and data["status"] == "partial" and data["omitted"] == {"limit": 1}
    assert [(e["project_index"], e["finding_index"]) for e in data["entries"]] == list(rows)[:5]
    for entry in data["entries"]:
        row = rows[entry["project_index"], entry["finding_index"]]
        paths, _, limits = entry["evidence"]
        assert paths["value"]["instances"] == len(row["component_refs"])
        assert paths["value"]["transitive"] == int(row["manifest"].startswith("shipping/"))
        assert limits["value"] == {"runtime_verified": False, "fix_verified": False}
    assert all(p.read_bytes() == value for p, value in original.items())

    # Missing evidence in one service must not produce a partial handoff for another.
    broken = tmp_path / "missing-evidence"
    for path, content in original.items():
        relative = path.relative_to(report)
        if relative.as_posix() != "project-0002/sbom.json":
            (broken / relative).parent.mkdir(parents=True, exist_ok=True)
            (broken / relative).write_bytes(content)
    before = snapshot(broken)
    assert sca_brief.main([str(broken)]) == 4
    assert ci_explain.main(_preview_args(script, broken)) == 4
    assert snapshot(broken) == before and read(broken / "summary.json") == summary


def _tag_section():
    guide = (Path(__file__).resolve().parents[1] / "docs/GITLAB.md").read_text(encoding="utf-8")
    return guide.split("## Gate release tags", 1)[1].split("\n## ", 1)[0]


def _tag_examples():
    section = _tag_section()
    return [yaml.safe_load(block.split("```", 1)[0]) for block in section.split("```yaml\n")[1:]]


def _tag_parent(root):
    _, _, gate = _tag_examples()
    gate["release"]["stage"] = "ship"
    parent = {"stages": ["build", "ship"], "include": [{"local": "/depreach.gitlab-ci.yml"}], **gate}
    (root / ".gitlab-ci.yml").write_text(yaml.safe_dump(parent), encoding="utf-8")
    return parent


def test_documented_tag_rules_preserve_untagged_defaults(tmp_path, capsys, offline):
    tags, additional, gate = _tag_examples()
    default = [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'},
               {"if": '$CI_PIPELINE_SOURCE == "web"'}, {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}]
    tag = {"if": "$CI_COMMIT_TAG"}
    assert tags == {"rules": [tag]} and additional == {"rules": [*default, tag]}
    release = gate["release"]
    assert release["rules"] == tags["rules"]
    assert release["needs"] == [{"job": "depreach-sca", "artifacts": False}]
    assert release["stage"] == "deploy" and release["script"] == ['echo "Tag gate passed"']
    for included in (False, True):
        if included:
            (tmp_path / ".gitlab-ci.yml").write_text("stages: [deploy]\n", encoding="utf-8")
        for extra in ([], ["--ai-preview"]):
            workflow, output = preview(tmp_path, capsys, *SCA, *extra)
            job = workflow["depreach-sca"]
            assert job["rules"] == default and "CI_COMMIT_TAG" not in output.out
            assert not job.get("allow_failure") and job["stage"] == (".pre" if included else "test")
            for override in (tags, additional):
                reviewed = {**job, **override}
                assert tag in reviewed["rules"]
                assert all(reviewed[key] == job[key] for key in job if key != "rules")


@pytest.mark.parametrize("layout", ["no-manifest", "unsupported", "mixed"])
@pytest.mark.parametrize("strict", [False, True])
def test_gitlab_sca_reports_coverage_gaps(tmp_path, layout, strict, capsys, monkeypatch, offline):
    root = tmp_path / layout
    root.mkdir()
    if layout != "no-manifest":
        (root / "bun.lockb").write_bytes(b"synthetic")
    if layout == "mixed":
        npm_project(root / "service")
    original = snapshot(root)
    flags = ["--require-complete"] if strict else []
    workflow, _ = preview(root, capsys, *SCA, *flags)
    script, = workflow["depreach-sca"]["script"]
    args = _scan_args(script, root)
    assert args[3:] == ["--fail-on", "critical", *flags]
    db = write(tmp_path / "db.json", [])
    monkeypatch.setattr(sys, "argv", ["depreach", "ci", *args, "--offline", "--advisories", str(db)])
    code = depreach.main()
    assert code == (0 if layout == "mixed" and not strict else 3)
    report = Path(args[2])
    summary = read(report / "summary.json")
    assert summary["exit_code"] == code and summary["coverage"] == "partial"
    assert summary["status"] == ("incomplete" if code else "observed")
    assert summary["findings"] == 0 and summary["policy"]["require_complete"] is strict
    assert summary["versions_checked"] == (2 if layout == "mixed" else 0)
    assert summary["skipped"] == ([] if layout == "no-manifest" else [
        {"path": "bun.lockb", "reason": "unsupported_or_missing_lock"}])
    assert sca_brief.main([str(report)]) == 0
    brief = read(report / "sca-brief.json")
    assert brief["scan_exit_code"] == code and brief["coverage"] == "partial" and brief["entries"] == []
    guidance = (report / "sca-brief.md").read_text(encoding="utf-8")
    assert "Resolve incomplete checks and inventory gaps" in guidance
    assert not any(term in guidance.lower() for term in ("passed", "clean scan", "safe to release"))
    assert all(path.read_bytes() == data for path, data in original.items())


@pytest.mark.parametrize("attested", [False, True], ids=["gitlab", "separate-operator-review"])
def test_critical_transitive_copy_without_upgrade(tmp_path, capsys, monkeypatch, offline, attested):
    root = tmp_path / "source"
    npm_project(root, nested=True)
    inputs = snapshot(root)
    record = {"id": "TEST-CRITICAL", "database_specific": {"severity": "CRITICAL"},
              "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]}
    db = write(tmp_path / "advisories.json", [record])
    workflow, _ = preview(root, capsys, *SCA, "--ai-preview")
    script, = workflow["depreach-sca"]["script"]
    args = _scan_args(script, root)
    assert "--mitigations" not in script
    if attested:
        # Only a separate, trusted CLI run has an operator's no-fix assessment.
        control = {"purl": "pkg:npm/demo@1.0.0", "advisory": record["id"], "upstream": "no_fix_available",
                   "owner": "team-sentinel", "review_by": "2099-01-01", "measures": ["measure-sentinel"],
                   "reference": "https://example.invalid/record-sentinel"}
        policy = write(tmp_path / "policy.json", {"schema_version": 1, "mitigations": [control]})
        args.extend(["--mitigations", str(policy)])
    report = Path(args[2])
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == 1
    original = snapshot(report)
    summary = read(report / "summary.json")
    assert summary["exit_code"] == 1 and summary["policy"]["triggered"] is True and not summary["applied"]
    row, = read(report / "findings.json")
    assert row["severity"] == "CRITICAL" and row["osv_fix_versions"] == []
    assert sorted([[s["name"] for s in path["steps"]] for path in row["installation_paths"]]) == [
        ["demo"], ["wrapper", "demo"]]
    risk, = read(report / "project-0001/open-risks.json")
    assert risk["candidate_version"] is None
    assert risk["fix_status"] == ("no_fix_available" if attested else "unknown")
    assert sca_brief.main([str(report)]) == 0
    brief = read(report / "sca-brief.json")
    assert brief["scan_exit_code"] == 1 and brief["policy_triggered"] is True
    assert brief["counts"]["critical"] == 2 and brief["counts"]["critical_with_path"] == 0
    assert {e["component_ref"] for e in brief["entries"]} == set(row["component_refs"])
    for item in brief["entries"]:
        assert item["fix_status"] == risk["fix_status"] and item["candidate_version"] is None
        assert item["action"] == ("contain" if attested else "check_upstream")
        assert item["is_reachable"] is None and not item["runtime_proven"]
    guidance = (report / "sca-brief.md").read_text(encoding="utf-8")
    assert ("test the control" if attested else "Missing version data does not rule out a fix") in guidance
    assert "Review these paths before release" not in guidance

    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(ci_explain, "_ask", lambda *a, **kw: pytest.fail("No live model calls"))
    assert ci_explain.main(_preview_args(script, report)) == 0
    data = read(report / "deepseek-preview.json")
    assert data["dry_run"] is True and data["scan_exit_code"] == 1 and "sentinel" not in json.dumps(data)
    paths, hints, limits = data["entries"][0]["evidence"]
    assert paths["value"]["direct"] == paths["value"]["transitive"] == 1
    assert hints["value"]["fix_hints"] == 0
    assert limits["value"] == {"runtime_verified": False, "fix_verified": False}
    assert all(p.read_bytes() == value for p, value in {**inputs, **original}.items())


@pytest.mark.parametrize("options", [GL, [*SCA, "--ai-preview"]])
def test_setup_checks_run_before_the_interpreter(tmp_path, capsys, offline, options):
    pipeline, _ = preview(tmp_path, capsys, *options)
    job, = pipeline.values()
    script, = job["script"]
    assert script.index('case "${CI_JOB_ID-}"') < script.index("mktemp") < script.index("/opt/depreach/bin/python")
    assert "DepReach requires a numeric CI_JOB_ID for job artifacts." in script
    assert script.index('case "${CI_PROJECT_DIR-}"') < script.index('[ ! -d "$CI_PROJECT_DIR" ]')
    assert script.index('[ ! -d "$CI_PROJECT_DIR" ]') < script.index('if [ ! -w "$CI_PROJECT_DIR" ]') < script.index("mktemp")


@pytest.mark.skipif(sys.platform != "linux", reason="Run the generated POSIX setup on Linux")
@pytest.mark.parametrize("job_id", [None, "", "42/../old", "abc-sentinel", "42\n", "42"])
def test_failed_setup_never_starts_scan(tmp_path, capsys, job_id):
    root = tmp_path / "source with spaces"
    root.mkdir()
    workflow, _ = preview(root, capsys, *SCA, "--ai-preview")
    script, = workflow["depreach-sca"]["script"]
    marker = tmp_path / "invoked"
    probe = tmp_path / "python"
    probe.write_text(f"touch {shlex.quote(str(marker))}\nexit 95\n", encoding="utf-8")
    script = script.replace("/opt/depreach/bin/python", "/bin/sh " + shlex.quote(str(probe)))
    env = {"CI_PROJECT_DIR": str(root)}
    if job_id is not None:
        env["CI_JOB_ID"] = job_id
    readonly = job_id == "42"
    if readonly and os.geteuid() == 0:
        pytest.skip("The non-root image write check requires an unprivileged runner")
    try:
        if readonly:
            root.chmod(0o555)
        result = subprocess.run(["/bin/sh", "-ec", script], cwd=root, env=env, capture_output=True, timeout=15)
    finally:
        if readonly:
            root.chmod(0o755)
    assert not result.stdout and not marker.exists() and not list(root.iterdir())
    assert result.returncode == (4 if readonly else 2)
    assert result.stderr.strip() == (
        b"DepReach needs a checkout writable by the non-root image user for job artifacts." if readonly
        else b"DepReach requires a numeric CI_JOB_ID for job artifacts.")


@pytest.mark.parametrize("included", [False, True], ids=["standalone", "included"])
def test_review_to_sca_migration_uses_previews_only(tmp_path, capsys, offline, included):
    root = tmp_path / "checkout"
    root.mkdir()
    parent = root / ".gitlab-ci.yml"
    fragment = root / "depreach.gitlab-ci.yml"
    release = """# Operator settings
release:
  stage: deploy
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  needs: [depreach-review]
  script: ['echo gate']
"""
    if included:
        parent.write_bytes(("include:\n  - local: '/depreach.gitlab-ci.yml'\n" + release).encode())
    policy = ["--fail-on", "high"]
    plain, original = preview(root, capsys, *GL, *policy)
    assert set(plain) == {"depreach-review"}
    job_file = fragment if included else parent
    text = original.out + "  timeout: 15m  # operator override\n"
    job_file.write_bytes((text if included else text + release).replace("\n", "\r\n").encode())
    before = snapshot(root)
    saved = yaml.safe_load(parent.read_bytes())
    if included:
        saved.update(yaml.safe_load(fragment.read_bytes()))
        assert saved["include"] == [{"local": "/depreach.gitlab-ci.yml"}]
    old = saved["depreach-review"]
    assert old["timeout"] == "15m" and old["stage"] == (".pre" if included else "test")
    # Any existing parent selects an include. Appending it would retain the old job.
    candidate, _ = preview(root, capsys, *SCA, *policy)
    assert candidate["depreach-sca"]["stage"] == ".pre"
    layout = "include" if included else "standalone"
    candidate, _ = preview(root, capsys, *SCA, *policy, "--gitlab-layout", layout)
    assert set(candidate) == {"depreach-sca"}
    new = candidate["depreach-sca"]
    assert new["stage"] == old["stage"] and new["image"] == old["image"] and new["rules"] == old["rules"]
    assert all("--fail-on high" in job["script"][0] for job in (old, new))

    # Model the operator's reviewed replacement and rollback in memory only.
    proposed = {k: v for k, v in saved.items() if k != "depreach-review"}
    proposed["depreach-sca"] = {**new, "timeout": old["timeout"]}
    proposed["release"] = {**saved["release"], "needs": ["depreach-sca"]}

    def scan_jobs(pipeline):
        return [name for name, job in pipeline.items() if isinstance(job, dict)
                for command in job.get("script", []) if "depreach ci " in command]

    assert scan_jobs(proposed) == proposed["release"]["needs"] == ["depreach-sca"]
    assert "depreach-review" not in proposed
    assert proposed["release"]["rules"][0] in proposed["depreach-sca"]["rules"]
    proposed.pop("depreach-sca")
    proposed.update({"depreach-review": old, "release": saved["release"]})
    assert proposed == saved
    assert scan_jobs(proposed) == proposed["release"]["needs"] == ["depreach-review"]
    assert snapshot(root) == before


@pytest.mark.parametrize("extra", [[], ["--ai-preview", "--require-complete", "--fail-on", "high"]])
def test_include_tags_appends_one_rule_and_changes_nothing_else(tmp_path, capsys, monkeypatch, offline, extra):
    original, _ = preview(tmp_path, capsys, *SCA, *extra)
    monkeypatch.setattr(sys, "argv", ["depreach", "init", str(tmp_path), *SCA, *extra, "--include-tags"])
    assert depreach.main() == 0
    tagged = yaml.safe_load(capsys.readouterr().out)
    repeated, _ = preview(tmp_path, capsys, *SCA, *extra, "--include-tags", "--include-tags")
    assert tagged == repeated
    assert tagged["depreach-sca"]["rules"].pop() == {"if": "$CI_COMMIT_TAG"}
    assert tagged == original and "CI_COMMIT_TAG" not in str(original)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("profile", [
    GL, GH, [*GH, "--sca"], [*GH, "--autopilot"], [*GH, "--reachability"], [*GH, "--watch", "any"],
    [*GH, "--new-only"], [*GH, "--node-draft"], [*GH, "--autofix"], [*GH, "--ai-preview"],
])
def test_include_tags_rejects_other_profiles(tmp_path, capsys, offline, profile):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *profile, "--include-tags", "--write"])
    output = capsys.readouterr()
    assert exc.value.code == 2 and "--include-tags requires --platform gitlab --sca" in output.err
    assert not output.out and not list(tmp_path.iterdir())


@pytest.mark.parametrize("image", [[], ["--image", "registry/name:latest"], ["--image", IMAGE[:-1]]])
def test_include_tags_still_requires_pinned_image(tmp_path, capsys, offline, image):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), "--platform", "gitlab", "--sca", "--include-tags", *image, "--write"])
    assert exc.value.code == 2 and "GitLab requires --image" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("extra", [[], ["--ai-preview", "--require-complete"]])
def test_tag_gate_uses_required_scan_in_custom_pipeline(tmp_path, capsys, offline, extra):
    parent = _tag_parent(tmp_path)
    before = snapshot(tmp_path)
    original, _ = preview(tmp_path, capsys, *SCA, *extra)
    tagged, output = preview(tmp_path, capsys, *SCA, *extra, "--include-tags")
    assert snapshot(tmp_path) == before and "local: '/depreach.gitlab-ci.yml'" in output.err
    release = parent["release"]
    assert release["stage"] in parent["stages"]
    need, = release["needs"]
    assert need == {"job": "depreach-sca", "artifacts": False}
    assert set(tagged) == {need["job"]}
    job = tagged[need["job"]]
    assert job["stage"] == ".pre" and job["dependencies"] == []
    assert job["inherit"] == {"default": False, "variables": False}
    assert "allow_failure" not in job and "when" not in job
    assert release["rules"] == [{"if": "$CI_COMMIT_TAG"}]
    assert job["rules"].pop() == release["rules"][0] and tagged == original
    script, = job["script"]
    assert "--fail-on critical" in script and script.endswith('exit "$status"\n')
    assert all(term not in script for term in ("CI_COMMIT_TAG", "--apply", "sudo", "docker ", "git push", "token"))


def test_documented_include_tags_preview_and_safe_rerun(tmp_path, capsys, monkeypatch, offline):
    command = _tag_section().split("```bash\n", 1)[1].split("```", 1)[0]
    argv = shlex.split(command)
    assert argv == ["depreach", "init", ".", "--platform", "gitlab", "--sca", "--image", "$DEPREACH_IMAGE",
                    "--include-tags"]
    argv[argv.index("$DEPREACH_IMAGE")] = IMAGE
    _tag_parent(tmp_path)
    parent = tmp_path / ".gitlab-ci.yml"
    original = parent.read_bytes()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", argv)
    assert depreach.main() == 0
    text = capsys.readouterr().out
    job = yaml.safe_load(text)["depreach-sca"]
    manual, generated, _ = _tag_examples()
    assert job["rules"] == generated["rules"] and job["rules"] != manual["rules"]
    assert snapshot(tmp_path) == {parent: original}
    assert ci_setup.main([*argv[2:], "--write"]) == 0
    include = tmp_path / "depreach.gitlab-ci.yml"
    assert include.read_text(encoding="utf-8") == text
    include.write_bytes(include.read_bytes() + b"# keep local edits\n")
    edited = snapshot(tmp_path)
    capsys.readouterr()
    assert depreach.main() == 0 and capsys.readouterr().out == text
    assert ci_setup.main([*argv[2:], "--write"]) == 4
    assert "will not overwrite" in capsys.readouterr().err
    assert snapshot(tmp_path) == edited and parent.read_bytes() == original


@pytest.mark.skipif(sys.platform != "linux", reason="Run the generated POSIX setup on Linux")
@pytest.mark.parametrize("case", ["unset", "empty", "relative", "missing", "file"])
def test_invalid_checkout_stops_before_changing_directory(tmp_path, capsys, case):
    root = tmp_path / "source with spaces"
    root.mkdir()
    regular = root / "file-sentinel"
    regular.write_bytes(b"keep")
    values = {"empty": "", "relative": ".", "missing": str(root / "absent-sentinel"), "file": str(regular)}
    env = {"CI_JOB_ID": "42"}
    if case in values:
        env["CI_PROJECT_DIR"] = values[case]
    before = snapshot(tmp_path)
    for flags in (GL, [*SCA, "--include-tags", "--ai-preview"]):
        workflow, _ = preview(root, capsys, *flags)
        job, = workflow.values()
        script, = job["script"]
        # Fail distinctly if the preflight lets execution reach the temporary directory or CLI.
        script = script.replace("mktemp -d /tmp/depreach.XXXXXXXX", "exit 91").replace("/opt/depreach/bin/python", "/bin/false")
        result = subprocess.run(["/bin/sh", "-ec", script], cwd=root, env=env, capture_output=True, timeout=15)
        assert result.returncode == 4 and not result.stdout
        assert result.stderr.strip() == (
            b"DepReach requires an absolute CI_PROJECT_DIR." if case in ("unset", "empty", "relative")
            else b"DepReach requires an accessible checkout directory.")
        assert snapshot(tmp_path) == before and not (root / ".depreach-ci").exists()


@pytest.mark.parametrize("extra", [[], ["--ai-preview", "--include-tags"]])
def test_sca_include_is_independent_of_parent_defaults(tmp_path, capsys, offline, extra):
    standalone, _ = preview(tmp_path, capsys, *SCA, *extra)
    parent = tmp_path / ".gitlab-ci.yml"
    config = {
        "include": [{"local": "/depreach.gitlab-ci.yml"}],
        "default": {
            "image": "example.invalid/team/parent-sentinel:local",
            "before_script": ["echo before-sentinel"], "after_script": ["echo after-sentinel"],
            "artifacts": {"paths": ["output-sentinel/"]}, "cache": {"paths": ["cache-sentinel/"]},
        },
        "variables": {"PARENT_SETTING": "value-sentinel"},
        "workflow": {"rules": [{"if": "$CI_COMMIT_BRANCH"}]},
        "build": {"stage": "build", "script": ["echo build-sentinel"]},
    }
    parent.write_text(yaml.safe_dump(config), encoding="utf-8")
    before = parent.read_bytes()
    options = [*SCA, *extra]
    expected, output = preview(tmp_path, capsys, *options)
    assert ci_setup.main([str(tmp_path), *options, "--write"]) == 0
    written = capsys.readouterr()
    assert written.out.strip() == "Created depreach.gitlab-ci.yml" and "sentinel" not in written.err
    include = tmp_path / config["include"][0]["local"].lstrip("/")
    assert parent.read_bytes() == before and yaml.safe_load(include.read_bytes()) == expected
    assert "sentinel" not in output.out + output.err
    reference = standalone["depreach-sca"]
    assert expected == {"depreach-sca": {**reference, "stage": ".pre"}}
    job = expected["depreach-sca"]
    assert job["inherit"] == {"default": False, "variables": False}
    assert job["image"] == {"name": IMAGE, "entrypoint": [""]} and job["dependencies"] == []
    assert job["artifacts"] == {"when": "always", "paths": [".depreach-ci/$CI_JOB_ID/"], "expire_in": "7 days"}
    assert not {"cache", "before_script", "after_script", "extends", "services"} & job.keys()

    # A same-name job in the parent is not detected or repaired by generation.
    config["depreach-sca"] = {"before_script": ["echo collision-sentinel"]}
    parent.write_text(yaml.safe_dump(config), encoding="utf-8")
    original = snapshot(tmp_path)
    repeated, _ = preview(tmp_path, capsys, *options)
    assert repeated == expected and snapshot(tmp_path) == original
