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
    assert not any(token in output.out for token in ("scripts.gitlab_sca", "--approved-", "--draft-prerequisites"))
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


def test_draft_prerequisites_require_independent_revision_and_receipt(tmp_path, monkeypatch, offline):
    from scripts.gitlab_sca import draft_prerequisites
    from tests.test_repair_checks import _builtin

    summary, _, _ = _builtin(tmp_path, "two_copies", monkeypatch)
    report = tmp_path / "out"
    root = tmp_path / "project"
    revision = "ab" * 20
    digest = summary["repair_evidence"]["sha256"]
    original = snapshot(tmp_path)
    result = draft_prerequisites(report, root=root, revision=revision, approval=(revision, digest))
    assert result == {"binding": "confirmed", "scope": "confirmed", "inputs": "confirmed",
                      "comparison": "passed", "rescan": "passed"}
    for approval in (None, (revision, "a" * 64), ("cd" * 20, digest), (revision, digest.upper())):
        assert draft_prerequisites(report, root=root, revision=revision, approval=approval) == dict.fromkeys(
            result, "unknown")
    assert snapshot(tmp_path) == original


@pytest.mark.parametrize("profile", ["unittest", "two_copies"])
@pytest.mark.parametrize("case", ["checked", "manifest", "proposal", "revision", "conflict", "missing_copy",
                                  "baseline", "regression", "suite", "skipped"])
def test_gitlab_handoff_checks_preserve_evidence(tmp_path, monkeypatch, offline, profile, case, capsys):
    from scripts import gitlab_sca, repair_rank
    from tests.test_repair_checks import _builtin, _custom
    from tests.test_ci import repo
    from tests import test_ci_npm as node

    report = tmp_path / "out"
    npm = profile == "two_copies"
    root = tmp_path / ("project" if npm else "source")
    if case == "skipped":
        if npm:
            root = node.repo.__wrapped__(tmp_path, monkeypatch)
            report, summary = node.scan(root)
        else:
            summary, _, _ = _custom(repo.__wrapped__(tmp_path))
    else:
        summary, _, _ = _builtin(tmp_path, profile, monkeypatch, case)
    revision = "a" * 40
    directory = report / "project-0001"
    if case == "manifest":
        path = root / ("package.json" if npm else "requirements.txt")
        path.write_bytes(path.read_bytes() + b" ")
    elif case == "proposal":
        path = directory / "proposal.json"
        path.write_bytes(path.read_bytes() + b" ")
    elif case == "conflict":
        shutil.copytree(directory, report / "project-0002")
    elif case == "missing_copy":
        path = directory / "proposed-sbom.json"
        bom = read(path)
        affected = read(directory / "findings.json")[0]["component_refs"]
        if npm:
            assert len(affected) == 2
            bom["components"].remove(next(c for c in bom["components"] if c["bom-ref"] == affected[1]))
        else:
            assert len(bom["components"]) == 1
            bom["components"].pop()
        write(path, bom)
        # Recompute the receipt to exercise inventory reconciliation independently of byte checks.
        repair_rank.record(report, summary)
        write(report / "summary.json", summary)
    approval = (revision, summary["repair_evidence"]["sha256"])
    original = snapshot(tmp_path)
    actual = gitlab_sca.draft_prerequisites(report, root=root, revision="b" * 40 if case == "revision" else revision,
                                            approval=approval)
    # The independent command cannot replace the original scan gate, even when it exits zero.
    job = tmp_path / "trusted-job"
    job.mkdir()
    monkeypatch.chdir(job)
    flags = _checklist_flags(report, root, approval[1])
    if case == "revision":
        flags[5] = "b" * 40
    capsys.readouterr()
    assert gitlab_sca.main(flags) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == {"status": "checklist_only", "checks": actual}
    if case == "checked":
        assert gitlab_sca.main([*flags[:-1], "c" * 64]) == 0
        assert set(json.loads(capsys.readouterr().out)["checks"].values()) == {"unknown"}
        assert gitlab_sca.main(flags[:-2]) == 4
        assert capsys.readouterr() == ("", "Draft prerequisite checklist unavailable.\n")
    assert snapshot(tmp_path) == original
    assert read(report / "summary.json")["policy"] == summary["policy"]
    if case in ("manifest", "proposal", "revision", "conflict", "missing_copy"):
        assert set(actual.values()) == {"unknown"}
    else:
        assert actual["binding"] == actual["scope"] == actual["inputs"] == "confirmed"
        assert actual["comparison"] == {"checked": "passed", "regression": "failed"}.get(case, "unknown")
        # A pinned Python file cannot prove that the entire transitive graph was observed.
        assert actual["rescan"] == ("passed" if npm else "unknown")
    assert (actual["comparison"] == actual["rescan"] == "passed") == (npm and case == "checked")


def _checklist_flags(report, root, digest):
    return ["--draft-prerequisites", str(report), "--checkout", str(root), "--checkout-revision", "a" * 40,
            "--approved-revision", "a" * 40, "--approved-evidence-sha256", digest]


def test_local_draft_command_requires_every_independent_input(tmp_path, monkeypatch, capsys, offline):
    from scripts import gitlab_sca

    report, root = tmp_path / "private-report", tmp_path / "private-checkout"
    report.mkdir()
    root.mkdir()
    args = _checklist_flags(report, root, "b" * 64)

    def unexpected(*args, **kwargs):
        pytest.fail("No inferred approval or revision")

    monkeypatch.setattr(gitlab_sca, "draft_prerequisites", unexpected)
    invalid = [[], args + ["private"], args + ["--help"], args[:-1] + ["B" * 64],
               ["--draft", *args[1:]], [args[0], "relative", *args[2:]],
               [args[0], str(root), *args[2:]], [*args[:3], "//private/share", *args[4:]],
               [*args[:5], "0" * 40, *args[6:]], [*args[:7], "private", *args[8:]]]
    for i in range(0, len(args), 2):
        invalid.extend((args[:i] + args[i + 2:], args + args[i:i + 2]))
    for case in invalid:
        assert gitlab_sca.main(case) == 4
        assert capsys.readouterr() == ("", "Draft prerequisite checklist unavailable.\n")
    assert gitlab_sca.main(["--help"]) == 0
    assert "never authorizes" in capsys.readouterr().out


def test_local_draft_command_exports_only_known_checks(tmp_path, monkeypatch, capsys, offline):
    from scripts import gitlab_sca

    report, root = tmp_path / "report", tmp_path / "source"
    report.mkdir()
    root.mkdir()
    flags = _checklist_flags(report, root, "b" * 64)
    result = dict.fromkeys(("binding", "scope", "inputs", "comparison", "rescan"), "unknown")
    monkeypatch.setattr(gitlab_sca, "draft_prerequisites", lambda *a, **k: result)
    assert gitlab_sca.main(flags) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "checklist_only", "checks": result}
    for key in ("inputs", "extra"):
        with monkeypatch.context() as patch:
            patch.setitem(result, key, "private-value")
            assert gitlab_sca.main(flags) == 4
            assert capsys.readouterr() == ("", "Draft prerequisite checklist unavailable.\n")


@pytest.mark.parametrize("provider", ["deepseek", "openai", "claude"])
@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize("code", [0, 1, 3])
def test_separate_dependency_advice_preserves_gitlab_gate(tmp_path, monkeypatch, capsys, offline,
                                                         provider, failed, code):
    from tests.test_ai_dependencies import _advisory, _answer, _anonymous, _packet, _project
    from tests.test_ci_explain import KEY, mock_provider

    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    root = tmp_path / "private-checkout"
    _project(root / "private-service")
    database = write(tmp_path / "osv.json", [_advisory("transitive")])
    flags = {0: [], 1: ["--fail-on", "high"], 3: ["--require-complete"]}[code]
    workflow, yaml_output = preview(root, capsys, *SCA, "--application-calls", *flags)
    script, = workflow["depreach-sca"]["script"]
    assert "merge_request_event" in yaml_output.out and "depreach explain" not in script
    assert all(variable not in yaml_output.out for _, variable in ai_review.PROVIDERS.values())
    scan = _scan_args(script, root)
    gate = ci.main([*scan, "--offline", "--advisories", str(database)])
    report = Path(scan[2])
    assert gate == read(report / "summary.json")["exit_code"] == code
    assert sca_brief.main([str(report), "--calls-root", str(root), "--calls-revision", "a" * 40]) == 0
    assert (report / "sca-brief.html").is_file()
    original = snapshot(root)

    # Only the protected host receives the synthetic key and the advisory response.
    job = tmp_path / "trusted-job"
    job.mkdir()
    monkeypatch.chdir(job)
    output = job / "advice.json"
    sentinel = "private-model-response"
    response = OSError(sentinel + KEY) if failed else _answer("transitive")
    calls = mock_provider(monkeypatch, provider, response)
    command = ["depreach", "explain", str(report), "--scope", "dependencies", "--provider", provider,
               "--model", "offline-model", "--limit", "1", "--max-total-tokens", "500", "--output", str(output)]
    monkeypatch.setattr(sys, "argv", command)
    capsys.readouterr()
    assert depreach.main() == 0
    out, err = capsys.readouterr()
    expected = "partial" if failed else "completed"
    assert out == f"DepReach explanation {expected} | 1 entry\n" and not err
    body, = calls
    _packet(body, "transitive", provider)
    data = read(output)
    _anonymous(json.dumps(data))
    assert data["status"] == expected and data["advisory_only"] and not data["includes_code"]
    assert data["reserved_output_tokens"] == 500 and data["scan_exit_code"] == gate and data["scan_unchanged"]
    entry, = data["entries"]
    if failed:
        assert entry["reason"] == "provider_unavailable" and "opinion" not in entry
    else:
        assert entry["opinion"]["next_steps"] == [response["focus"], *response["next_steps"]]
    assert sentinel not in json.dumps(data) and snapshot(root) == original
    assert all(KEY.encode() not in raw and sentinel.encode() not in raw for raw in original.values())
    assert read(report / "summary.json")["exit_code"] == gate


def test_invalid_gitlab_scan_never_sends_dependency_packets(tmp_path, monkeypatch, capsys, offline):
    from tests.test_ai_dependencies import _answer, _project
    from tests.test_ci_explain import mock_provider

    root = tmp_path / "private-project"
    _project(root)
    workflow, _ = preview(root, capsys, *SCA)
    args = _scan_args(workflow["depreach-sca"]["script"][0], root)
    database = tmp_path / "private-db"
    database.write_bytes(b"invalid")
    assert ci.main([*args, "--offline", "--advisories", str(database)]) == 4
    before = snapshot(tmp_path)
    for provider in ("deepseek", "openai", "claude"):
        calls = mock_provider(monkeypatch, provider, _answer("transitive"))
        capsys.readouterr()
        monkeypatch.setattr(sys, "argv", ["depreach", "explain", args[2], "--scope", "dependencies",
                                          "--model", "offline-model", "--provider", provider, "--limit", "1",
                                          "--output", str(tmp_path / "advice.json")])
        assert depreach.main() == 4
        assert capsys.readouterr() == ("", "DepReach could not read the CI evidence or write a new explanation file\n")
        assert not calls and snapshot(tmp_path) == before


_REVIEW = ["--ai-review", "--ai-provider", "deepseek", "--ai-model", "example-model"]


@pytest.mark.parametrize("options", [
    [*GH, *_REVIEW], [*GH, "--sca", *_REVIEW], [*GL, *_REVIEW],
    [*SCA, "--ai-review"], [*SCA, *_REVIEW[1:]], [*SCA, *_REVIEW[:3]],
    [*SCA, *_REVIEW, "--ai-preview"], [*SCA, *_REVIEW, "--ai-scope", "reachability"],
    [*SCA, *_REVIEW, "--ai-review"], [*SCA, *_REVIEW, "--ai-provider", "claude"],
    [*SCA, *_REVIEW, "--ai-model", "another"], [*SCA, *_REVIEW[:-1], "sk-private"],
    [*SCA, *_REVIEW[:-1], "glpat-private"], [*SCA, *_REVIEW[:-1], "x\nprivate"],
    [*SCA, *_REVIEW[:-1], "$(private)"], [*SCA, *_REVIEW[:-1], "x" * 101],
    [*SCA, "--ai-provider", "private", "--ai-model", "model", "--ai-review"],
])
def test_review_configuration_is_explicit_and_gitlab_only(tmp_path, capsys, offline, options):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *options, "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())
    assert "private" not in capsys.readouterr().err


@pytest.mark.parametrize("provider", ["deepseek", "openai", "claude"])
def test_review_configuration_requires_protected_runner_settings(tmp_path, capsys, offline, provider):
    workflow, output = preview(tmp_path, capsys, *SCA, "--ai-review", "--ai-scope", "dependencies",
                               "--ai-provider", provider, "--ai-model", "example-v1.2")
    assert set(workflow) == {"depreach-sca"}
    assert "protected" in output.err and "DEPREACH_AI_REVIEW_PROJECT_ID" in output.err
    assert "DEPREACH_AI_KEY" in output.err


def _review_context():
    return dict(CI_PROJECT_ID="432", DEPREACH_AI_REVIEW_PROJECT_ID="432", CI_PIPELINE_SOURCE="push",
                CI_COMMIT_REF_PROTECTED="true", CI_COMMIT_BRANCH="main", CI_COMMIT_REF_NAME="main",
                CI_DEFAULT_BRANCH="main")


_REVIEW_DENIED = [
    {"CI_PIPELINE_SOURCE": source} for source in ("merge_request_event", "web", "schedule", "api", "trigger")
] + [
    {"CI_COMMIT_REF_PROTECTED": "false"}, {"CI_COMMIT_BRANCH": "topic"}, {"CI_COMMIT_TAG": "v1"},
    {"CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "789"}, {"CI_MERGE_REQUEST_IID": "1"}, {"CI_DEBUG_TRACE": "true"},
    {"CI_DEBUG_SERVICES": "true"}, {"CI_COMMIT_REF_NAME": "other"}, {"DEPREACH_AI_REVIEW_PROJECT_ID": "789"},
    {"CI_PROJECT_ID": "", "DEPREACH_AI_REVIEW_PROJECT_ID": ""}, {"CI_DEFAULT_BRANCH": "", "CI_COMMIT_BRANCH": ""},
]


@pytest.mark.skipif(sys.platform != "linux", reason="Requires POSIX runner shells")
@pytest.mark.parametrize("shell", ["/bin/sh", "/bin/bash"])
def test_review_predicate_rejects_untrusted_pipelines_and_tracing(shell):
    from scripts.gitlab_sca import _REVIEW_GUARD

    def allowed(env, *options):
        return subprocess.run([shell, *options, "-c", _REVIEW_GUARD + "review_allowed"], env=env,
                              capture_output=True, timeout=5).returncode == 0

    trusted = _review_context()
    assert allowed(trusted)
    assert not allowed(trusted, "-x") and not allowed(trusted, "-v")
    for change in _REVIEW_DENIED:
        assert not allowed({**trusted, **change})
    for key in trusted:
        assert not allowed({k: v for k, v in trusted.items() if k != key})


@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
def test_opt_in_advice_uses_isolated_bounded_dependencies_only(tmp_path, monkeypatch, capsys, offline, provider):
    from scripts import gitlab_sca
    from tests.test_ai_dependencies import _answer, _packet, _saved
    from tests.test_ci_explain import KEY

    workflow, _ = preview(tmp_path, capsys, *SCA, "--application-calls", "--ai-review",
                          "--ai-provider", provider, "--ai-model", "example-model")
    script, = workflow["depreach-sca"]["script"]
    assert script.count("--review-dependencies") == 1
    assert script.index("require_reports sca-brief.json") < script.index("if review_allowed;")
    assert "/usr/bin/timeout -k 2s 25s" in script and "-I -B -m scripts.gitlab_sca" in script
    assert '${DEPREACH_AI_KEY-}' in script and KEY not in script
    assert script.endswith('exit "$status"\n')
    report = _saved(tmp_path)
    for _, name in ai_review.PROVIDERS.values():
        monkeypatch.delenv(name, raising=False)
    calls = []

    def ask(selected, body, packet, timeout):
        assert selected == provider and timeout == 10
        assert {k: os.environ[k] for _, k in ai_review.PROVIDERS.values() if k in os.environ} == {
            ai_review.PROVIDERS[provider][1]: KEY}
        _packet(body, "transitive", provider)
        assert len(json.dumps(body)) <= 12000
        assert body.get("max_output_tokens", body.get("max_tokens")) == 500
        calls.append(body)
        return ci_explain._assessment(_answer("transitive"), packet, KEY)

    monkeypatch.setattr(ci_explain, "_ask", ask)
    args = [str(report), "1", provider, "example-model"]
    before = snapshot(report)
    for trusted, key in (("", KEY), ("1", ""), ("1", KEY + "\nsecond"), ("1", "glpat-private")):
        monkeypatch.setenv("DEPREACH_AI_TRUSTED_PUSH", trusted)
        with pytest.raises(ValueError):
            gitlab_sca._review_dependencies(args, io.BytesIO((key + "\n").encode()))
        assert not calls and snapshot(report) == before
    monkeypatch.setenv("DEPREACH_AI_TRUSTED_PUSH", "1")
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == 0
    assert len(calls) == 1 and ai_review.PROVIDERS[provider][1] not in os.environ
    files = snapshot(report)
    assert set(files) - set(before) == {report / "ai-review.json", report / "ai-review.html"}
    assert all(files[path] == raw for path, raw in before.items())
    assert all(KEY.encode() not in raw for raw in files.values())
    assert read(report / "ai-review.json")["scan_exit_code"] == 1


_REVIEW_PROBE = r"""
import json
import os
from pathlib import Path
import runpy
import sys

home = Path(__file__).parent
sys.path.insert(0, (home / "trusted").read_text(encoding="utf-8"))
assert sys.flags.isolated and sys.dont_write_bytecode
assert sys.argv[1:6] == ["-I", "-B", "-m", "scripts.gitlab_sca", "--review-dependencies"]
assert "credential-sentinel" not in repr(sys.argv)
assert "unrelated-sentinel" not in repr(os.environ)
assert not {"DEPREACH_AI_KEY", "CI_PROJECT_DIR", "DEPREACH_CALLS_ROOT", "PYTHONPATH"}.intersection(os.environ)
(home / "review-started").touch()

def deny(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
        (home / "forbidden").touch()
        raise RuntimeError("offline")

sys.addaudithook(deny)
import requests
from scripts import ai_review
provider = sys.argv[-2]
case = (home / "mode").read_text(encoding="utf-8")
key = "credential-sentinel"
answer = {"focus": "review_parent_dependency", "next_steps": ["monitor_fix_hints"], "evidence_ids": ["e1","e2","e3"]}
if case == "invalid":
    answer["next_steps"] = ["model-sentinel $(touch injected)"]

class Reply:
    status_code = 200
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def iter_content(self, size):
        text = json.dumps(answer)
        if provider == "openai":
            data = {"status": "completed", "output": [
                {"type": "message", "content": [{"type": "output_text", "text": text}]}]}
        elif provider == "deepseek":
            data = {"choices": [{"finish_reason": "stop", "message": {"content": text}}]}
        else:
            data = {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]}
        yield json.dumps(dict(data, ignored=key)).encode()

def mock(session, url, **kwargs):
    endpoint, variable = ai_review.PROVIDERS[provider]
    assert url == endpoint and kwargs["timeout"] == (10, 10)
    assert not session.trust_env and not kwargs["allow_redirects"] and key in str(kwargs["headers"])
    assert {v for _, v in ai_review.PROVIDERS.values() if v in os.environ} == {variable}
    assert os.environ[variable] == key
    with (home / "body").open("x", encoding="utf-8") as file:
        json.dump(kwargs["json"], file)
    print("model-sentinel " + key, file=sys.stderr)
    if case == "timeout":
        raise requests.Timeout("model-sentinel " + key)
    return Reply()

requests.Session.post = mock
sys.argv = sys.argv[4:]
runpy.run_module("scripts.gitlab_sca", run_name="__main__")
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Run the generated POSIX review job on Linux")
@pytest.mark.parametrize("provider,case,code", [
    ("deepseek", "ok", 1), ("openai", "ok", 0), ("claude", "ok", 3),
    ("deepseek", "timeout", 3), ("claude", "invalid", 1), ("openai", "missing", 0),
    ("openai", "debug", 1), ("openai", "trace", 1), ("openai", "mr", 1), ("openai", "manual", 3),
    ("deepseek", "unprotected", 0), ("deepseek", "tag", 1), ("deepseek", "wrong-project", 1),
])
def test_generated_isolated_advice(tmp_path, capsys, provider, case, code):
    from tests.test_ai_dependencies import _advisory, _packet, _project

    root = tmp_path / "source"
    _project(root / "private-service")
    (root / "scripts.py").write_bytes(b"raise SystemExit(99)\n")
    database = write(tmp_path / "db.json", [_advisory("transitive")])
    flags = {0: [], 1: ["--fail-on", "high"], 3: ["--require-complete"]}[code]
    workflow, _ = preview(root, capsys, *SCA, *flags, "--application-calls", "--ai-review",
                          "--ai-provider", provider, "--ai-model", "offline-model")
    script, = workflow["depreach-sca"]["script"]
    # Prepare the genuine report offline, replay its status, then run the generated review step.
    scan = _scan_args(script, root)
    assert ci.main([*scan, "--offline", "--advisories", str(database)]) == code
    report = Path(scan[2])
    assert sca_brief.main([str(report), "--calls-root", str(root), "--calls-revision", "a" * 40]) == 0
    before = snapshot(root)
    (tmp_path / "mode").write_text(case, encoding="utf-8")
    (tmp_path / "trusted").write_text(str(Path(__file__).resolve().parents[1]), encoding="utf-8")
    probe = tmp_path / "probe.py"
    probe.write_text(_REVIEW_PROBE, encoding="utf-8")
    wrapper = tmp_path / "runner"
    wrapper.write_text(f"""set -eu
test -z "${{DEPREACH_AI_KEY+x}}${{CI_JOB_TOKEN+x}}${{OPENAI_API_KEY+x}}${{PYTHONPATH+x}}"
case "$4" in
  depreach) exit {code} ;;
  scripts.sca_brief) exit 0 ;;
  scripts.gitlab_sca) exec {shlex.quote(str(sys.executable))} -I -B {shlex.quote(str(probe))} "$@" ;;
  *) exit 92 ;;
esac
""", encoding="utf-8")
    script = script.replace("/opt/depreach/bin/python", "/bin/sh " + shlex.quote(str(wrapper)))
    script = script.replace("/tmp/depreach.XXXXXXXX", shlex.quote(str(tmp_path / "work.XXXXXXXX")))
    env = dict(_review_context(), CI_PROJECT_DIR=str(root), CI_JOB_ID="42", CI_JOB_TOKEN="unrelated-sentinel",
               OPENAI_API_KEY="unrelated-sentinel", PYTHONPATH=str(root), DEPREACH_AI_KEY="credential-sentinel")
    if case == "missing":
        env.pop("DEPREACH_AI_KEY")
    env.update({"debug": {"CI_DEBUG_TRACE": "true"}, "mr": {"CI_PIPELINE_SOURCE": "merge_request_event"},
                "manual": {"CI_PIPELINE_SOURCE": "web"}, "tag": {"CI_COMMIT_TAG": "v1"},
                "unprotected": {"CI_COMMIT_REF_PROTECTED": "false"},
                "wrong-project": {"CI_PROJECT_ID": "789"}}.get(case, {}))
    result = subprocess.run(["/bin/sh", "-exc" if case == "trace" else "-ec", script], env=env, cwd=root,
                            capture_output=True, timeout=60)
    assert result.returncode == code and not (tmp_path / "forbidden").exists()
    assert not list(tmp_path.rglob("injected"))
    logs = result.stdout + result.stderr
    assert f"DepReach scan exit {code}.".encode() in logs
    after = snapshot(root)
    assert all(after[path] == raw for path, raw in before.items())
    for secret in (b"model-sentinel", b"credential-sentinel", b"unrelated-sentinel"):
        assert secret not in logs and secret not in script.encode() and all(secret not in raw for raw in after.values())
    if case in ("ok", "timeout", "invalid"):
        _packet(read(tmp_path / "body"), "transitive", provider)
        assert set(after) - set(before) == {report / "ai-review.json", report / "ai-review.html"}
        data = read(report / "ai-review.json")
        entry, = data["entries"]
        assert data["scan_exit_code"] == code and data["advisory_only"] and not data["includes_code"]
        assert ("opinion" in entry) == (case == "ok")
        assert entry["status"] == ("completed" if case == "ok" else "error")
    else:
        assert not (tmp_path / "body").exists() and after == before
        assert (tmp_path / "review-started").exists() == (case == "missing")


def _applied_candidate(tmp_path, monkeypatch, profile="two_copies", failure=None):
    """Apply only the bytes offered to the real comparison, in a disposable copy."""
    from tests.test_repair_checks import _builtin

    captured = []
    original = ci._record_verification

    def record(report, output, root, proposals):
        original(report, output, root, proposals)
        captured.extend(proposals)

    with monkeypatch.context() as context:
        context.setattr(ci, "_record_verification", record)
        summary, _, [(_, proposal)] = _builtin(tmp_path, profile, context, failure)
    (path, before, after), = captured
    candidate = shutil.copytree(path.parent, tmp_path / "candidate")
    ci.apply_updates([(candidate / path.name, before, after)])
    assert path.read_bytes() == before and (candidate / path.name).read_bytes() == after
    return path.parent, tmp_path / "out", candidate, summary, proposal


@pytest.mark.parametrize("profile", ["unittest", "two_copies", "nested"])
@pytest.mark.parametrize("late_side", ["original", "candidate"])
def test_candidate_rejects_late_declarations_on_either_side(tmp_path, monkeypatch, offline, profile, late_side):
    from scripts import discovery, gitlab_sca, repair_rank

    npm = profile != "unittest"
    root, report, candidate, summary, _ = _applied_candidate(
        tmp_path, monkeypatch, "two_copies" if npm else profile, None if npm else "regression")
    args = dict(root=root, candidate=candidate, revision="a" * 40,
                approval=("a" * 40, summary["repair_evidence"]["sha256"]))
    assert gitlab_sca.candidate_files(report, **args) == "matched"
    tree = root if late_side == "original" else candidate
    if profile == "nested":
        tree = tree / "test"
    path = tree / ("requirements.txt" if npm else "requirements.in")
    discover = discovery.discover
    confirm = repair_rank._Reader.confirm

    def add_declaration():
        info = tree.stat()
        path.write_bytes(b"demo==1.0\n")
        os.utime(tree, ns=(info.st_atime_ns, info.st_mtime_ns))

    def during_walk(directory, *a, **kwargs):
        if directory == candidate:
            walks.append(directory)
            if len(walks) == 2 and late_side == "original":
                add_declaration()
        return discover(directory, *a, **kwargs)

    def after_walks(reader):
        confirm(reader)
        if len(walks) == 2 and late_side == "candidate":
            add_declaration()

    monkeypatch.setattr(discovery, "discover", during_walk)
    monkeypatch.setattr(repair_rank._Reader, "confirm", after_walks)
    walks = []
    assert gitlab_sca.candidate_files(report, **args) == "unknown"
    assert path.is_file()


def test_candidate_files_rechecks_bytes_after_final_discovery(tmp_path, monkeypatch, offline):
    from scripts import discovery, gitlab_sca

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch)
    revision = "a" * 40
    approval = (revision, summary["repair_evidence"]["sha256"])
    lock = candidate / "package-lock.json"
    original = discovery.discover
    seen = []

    def change(directory, *args, **kwargs):
        found = original(directory, *args, **kwargs)
        if directory == candidate:
            seen.append(directory)
            if len(seen) == 2:
                info = lock.stat()
                data = lock.read_bytes()
                lock.write_bytes(b" " + data[1:])
                os.utime(lock, ns=(info.st_atime_ns, info.st_mtime_ns))
        return found

    monkeypatch.setattr(discovery, "discover", change)
    state = gitlab_sca.candidate_files(report, root=root, candidate=candidate, revision=revision, approval=approval)
    assert len(seen) == 2 and state == "unknown"


def test_gitlab_checklist_only_binds_original_inputs_and_proposal(tmp_path, monkeypatch, offline):
    import hashlib
    from scripts import gitlab_sca, npm_inventory

    root, report, candidate, summary, proposal = _applied_candidate(tmp_path, monkeypatch)
    rev = "a" * 40
    approval = (rev, summary["repair_evidence"]["sha256"])
    options = dict(omit_dev=not summary["include_dev"], omit_optional=False,
                   target_os=summary["target_os"], target_cpu=summary["target_cpu"])
    lock, manifest = candidate / "package-lock.json", candidate / "package.json"
    original_lock = lock.read_bytes()
    before = snapshot(root), snapshot(report)
    row, = read(report / "findings.json")
    assert len(row["component_refs"]) == 2
    assert {read(lock)["packages"][ref.removeprefix("npm-instance:")]["version"]
            for ref in row["component_refs"]} == {"1.1.0"}
    for change in (None, "lock", "manifest", "missing"):
        lock.write_bytes((root / lock.name).read_bytes() if change == "lock" else original_lock)
        manifest.write_bytes((root / manifest.name).read_bytes() + (b" " if change == "manifest" else b""))
        if change == "missing":
            lock.unlink()
        checks = gitlab_sca.draft_prerequisites(report, root=root, revision=rev, approval=approval)
        assert checks["comparison"] == checks["rescan"] == "passed"
        # The original checklist never reads this copy. A matching lock alone is insufficient.
        lock_matches = lock.is_file() and hashlib.sha256(lock.read_bytes()).hexdigest() == proposal["after_sha256"]
        pair_matches = lock_matches and npm_inventory.input_digest(
            manifest.read_bytes(), lock.read_bytes(), options) == proposal["rescan"]["input_sha256"]
        assert lock_matches == (change in (None, "manifest"))
        assert pair_matches == (change is None)
        assert gitlab_sca.candidate_files(report, root=root, candidate=candidate, revision=rev,
                                         approval=approval) == ("matched" if pair_matches else "unknown")
    assert (snapshot(root), snapshot(report)) == before


def test_candidate_files_require_disjoint_trees_and_bound_npm_inputs(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch)
    rev = "a" * 40
    digest = summary["repair_evidence"]["sha256"]
    args = dict(root=root, candidate=candidate, revision=rev, approval=(rev, digest))

    def check(expected="unknown", **changes):
        before = snapshot(tmp_path)
        assert gitlab_sca.candidate_files(report, **{**args, **changes}) == expected
        assert snapshot(tmp_path) == before

    check("matched")
    for tree in (None, root, report, tmp_path, root / "test", report / "project-0001", Path("candidate")):
        check(candidate=tree)
    check(root=candidate)
    check(revision="b" * 40)
    for approval in (None, (rev, "c" * 64), (rev, digest.upper())):
        check(approval=approval)
    for path in (candidate / "package-lock.json", candidate / "package.json", root / "package.json",
                 root / "package-lock.json", report / "project-0001" / "proposal.json"):
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        check()
        path.unlink()
        check()
        path.write_bytes(original)
    (candidate / "notes.md").write_bytes(b"Outside the declaration check.\n")
    check("matched")
    (candidate / "requirements.txt").write_bytes(b"another==1.0\n")
    check()


def test_candidate_files_reject_redirected_descriptor(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch)
    path = candidate / "package.json"
    path.unlink()
    try:
        path.symlink_to(root / "package.json")
    except OSError:
        try:
            os.link(root / "package.json", path)
        except OSError:
            pytest.skip("This filesystem cannot create links")
    rev = "a" * 40
    assert gitlab_sca.candidate_files(report, root=root, candidate=candidate, revision=rev,
                                     approval=(rev, summary["repair_evidence"]["sha256"])) == "unknown"


@pytest.mark.parametrize("failure", (None, "regression"))
def test_candidate_files_match_python_pins_independently_of_the_original_gate(tmp_path, monkeypatch, offline, failure):
    from scripts import gitlab_sca

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch, "unittest", failure)
    revision = "a" * 40
    args = dict(root=root, revision=revision, approval=(revision, summary["repair_evidence"]["sha256"]))
    before = snapshot(tmp_path)
    checks = gitlab_sca.draft_prerequisites(report, **args)
    files = gitlab_sca.candidate_files(report, candidate=candidate, **args)
    assert files == "matched" and checks["comparison"] == ("failed" if failure else "passed")
    assert checks["rescan"] == "unknown" and summary["coverage"] == "partial"
    assert summary["exit_code"] == (3 if failure else 0)
    # A caller needs both observations. Neither is permission to open a merge request.
    assert not (files == "matched" and checks["comparison"] == checks["rescan"] == "passed")
    assert snapshot(tmp_path) == before
    for tree in (candidate, root):
        extra = tree / "requirements.in"
        extra.write_bytes(b"demo>=1\n")
        assert gitlab_sca.candidate_files(report, candidate=candidate, **args) == "unknown"
        extra.unlink()
    (candidate / "requirements.txt").write_bytes(b"demo==1.3.0\n")
    assert gitlab_sca.candidate_files(report, candidate=candidate, **args) == "unknown"


def test_candidate_files_compare_declared_roots_and_reread_pins(tmp_path, monkeypatch, offline):
    from scripts import build_calls, gitlab_sca
    from tests import test_ci_pin_update as pins

    root = pins.repo.__wrapped__(tmp_path, monkeypatch)
    pins._source(root)
    summary, project, folder, _ = pins._scan(root, "--fail-on", "any")
    assert project["manifest_sha256"] == pins._sha(pins._ROOTS)
    assert summary["coverage"] == "partial" and summary["policy"]["triggered"] and summary["exit_code"] == 1
    candidate = shutil.copytree(root, tmp_path / "candidate")
    pin = candidate / "requirements.txt"
    ci.apply_updates([(pin, pins._PINS, pins._UPDATED)])
    report = folder.parent
    revision = "b" * 40
    approval = (revision, summary["repair_evidence"]["sha256"])
    saved = snapshot(report), snapshot(root)

    def check():
        return gitlab_sca.candidate_files(report, root=root, candidate=candidate,
                                          revision=revision, approval=approval)

    assert check() == "matched"
    for tree in (candidate, root):
        manifest = tree / "requirements.in"
        manifest.write_bytes(pins._ROOTS + b"\n")
        assert check() == "unknown"
        manifest.unlink()
        assert check() == "unknown"
        manifest.write_bytes(pins._ROOTS)
    assert check() == "matched"
    original = build_calls.Inputs.confirm
    seen = []

    def change(inputs):
        seen.append(pin)
        info = pin.stat()
        pin.write_bytes(pins._UPDATED.replace(b"1.3.0", b"1.4.0"))
        os.utime(pin, ns=(info.st_atime_ns, info.st_mtime_ns))
        original(inputs)

    monkeypatch.setattr(build_calls.Inputs, "confirm", change)
    assert check() == "unknown" and seen == [pin]
    assert (snapshot(report), snapshot(root)) == saved


def _candidate_command(capsys, args, candidate, *, unavailable=False):
    from scripts import gitlab_sca

    capsys.readouterr()
    code = gitlab_sca.main([*args, "--candidate-directory", str(candidate)])
    text, error = capsys.readouterr()
    if unavailable:
        assert code == 4 and (text, error) == ("", "Draft prerequisite checklist unavailable.\n")
        return
    assert code == 0 and not error
    data = json.loads(text)
    assert set(data) == {"status", "checks", "candidate_files"} and data["status"] == "candidate_check_only"
    assert data["candidate_files"] in ("matched", "unknown")
    return data


def test_opt_in_candidate_command_preserves_default_and_needs_approval(tmp_path, monkeypatch, capsys, offline):
    from scripts import gitlab_sca

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch)
    flags = _checklist_flags(report, root, summary["repair_evidence"]["sha256"])
    capsys.readouterr()
    assert gitlab_sca.main(flags) == 0
    original = capsys.readouterr()
    result = _candidate_command(capsys, flags, candidate)
    assert result["candidate_files"] == "matched"
    assert original == (json.dumps({"status": "checklist_only", "checks": result["checks"]}) + "\n", "")
    for invalid in (flags[:-2], flags[2:], flags + ["--candidate-directory", str(candidate)]):
        _candidate_command(capsys, invalid, candidate, unavailable=True)
    for path in ("", "relative", "//private/share", str(tmp_path / ".." / candidate.name)):
        _candidate_command(capsys, flags, path, unavailable=True)
    for invalid in (flags[:-1] + ["b" * 64], flags[:5] + ["c" * 40] + flags[6:]):
        unknown = _candidate_command(capsys, invalid, candidate)
        assert unknown["candidate_files"] == "unknown" and set(unknown["checks"].values()) == {"unknown"}
    monkeypatch.setattr(gitlab_sca, "_draft_checks",
                        lambda *a, **k: dict(result["checks"], candidate_files="private-message"))
    _candidate_command(capsys, flags, candidate, unavailable=True)


@pytest.mark.parametrize("profile", ["two_copies", "unittest"])
@pytest.mark.parametrize("failure", [None, "regression"])
def test_candidate_command_keeps_comparison_when_candidate_is_unavailable(
        tmp_path, monkeypatch, capsys, offline, profile, failure):
    from scripts import evidence_bundle

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch, profile, failure)
    flags = _checklist_flags(report, root, summary["repair_evidence"]["sha256"])
    clean = _candidate_command(capsys, flags, candidate)
    assert clean["candidate_files"] == "matched"
    assert clean["checks"]["comparison"] == ("failed" if failure else "passed")
    assert clean["checks"]["rescan"] == ("passed" if profile == "two_copies" else "unknown")
    unknown = dict(clean, candidate_files="unknown")
    before = snapshot(root), snapshot(report)
    for overlap in (root, report, tmp_path, root / "private-child", report / "project-0001"):
        _candidate_command(capsys, flags, overlap, unavailable=True)
    assert _candidate_command(capsys, flags, tmp_path / "private-missing") == unknown
    original = evidence_bundle._checked

    def inaccessible(path, *args, **kwargs):
        if path == candidate:
            raise PermissionError("private-path-and-token")
        return original(path, *args, **kwargs)

    with monkeypatch.context() as context:
        context.setattr(evidence_bundle, "_checked", inaccessible)
        assert _candidate_command(capsys, flags, candidate) == unknown
    lock = candidate / ("package-lock.json" if profile == "two_copies" else "requirements.txt")
    lock.write_bytes(lock.read_bytes() + b"private-credential")
    assert _candidate_command(capsys, flags, candidate) == unknown
    assert (snapshot(root), snapshot(report)) == before


def test_candidate_command_rejects_another_valid_pair_and_redirect(tmp_path, monkeypatch, capsys, offline):
    first, second = tmp_path / "private-first", tmp_path / "private-second"
    first.mkdir()
    second.mkdir()
    root, report, candidate, summary, _ = _applied_candidate(first, monkeypatch)
    other_root, other_report, other, other_summary, _ = _applied_candidate(second, monkeypatch, "node")
    flags = _checklist_flags(report, root, summary["repair_evidence"]["sha256"])
    other_flags = _checklist_flags(other_report, other_root, other_summary["repair_evidence"]["sha256"])
    clean = _candidate_command(capsys, flags, candidate)
    assert _candidate_command(capsys, other_flags, other)["candidate_files"] == clean["candidate_files"] == "matched"
    unknown = dict(clean, candidate_files="unknown")
    assert _candidate_command(capsys, flags, other) == unknown
    redirected = tmp_path / "private-redirect"
    try:
        redirected.symlink_to(candidate, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("This filesystem cannot create directory links")
        import _winapi

        try:
            _winapi.CreateJunction(str(candidate), str(redirected))
        except OSError:
            pytest.skip("This filesystem cannot create junctions")
    assert redirected.resolve() == candidate.resolve()
    assert _candidate_command(capsys, flags, redirected) == unknown


@pytest.mark.parametrize("failure", [pytest.param(None, id="clean"), "regression"])
def test_disposable_npm_candidate_handoff_preserves_the_original_gate(tmp_path, monkeypatch, capsys, offline, failure):
    """The trusted test caller handles rollback. The checklist has no write or delivery role."""
    root, report, candidate, summary, proposal = _applied_candidate(tmp_path, monkeypatch, failure=failure)
    gate = tmp_path / "gate"
    scan = read(gate / "summary.json")
    assert scan["exit_code"] == 1 and scan["policy"]["triggered"] and scan["findings"] == 1
    assert summary["exit_code"] == (3 if failure else 0) and not summary["applied"]
    saved = snapshot(root), snapshot(report), snapshot(gate)
    lock = candidate / "package-lock.json"
    original, proposed = (root / lock.name).read_bytes(), lock.read_bytes()
    flags = _checklist_flags(report, root, summary["repair_evidence"]["sha256"])
    before = snapshot(candidate)
    result = _candidate_command(capsys, flags, candidate)
    assert snapshot(candidate) == before
    assert result == {"status": "candidate_check_only", "candidate_files": "matched", "checks": {
        "binding": "confirmed", "scope": "confirmed", "inputs": "confirmed",
        "comparison": "failed" if failure else "passed", "rescan": "passed",
    }}
    if result["checks"]["comparison"] != "passed":
        ci.apply_updates([(lock, proposed, original)])
        assert all((candidate / path.relative_to(root)).read_bytes() == data for path, data in saved[0].items())
        assert _candidate_command(capsys, flags, candidate) == dict(result, candidate_files="unknown")
    else:
        (candidate / "test" / "basic.test.cjs").write_bytes(b"// Unrelated candidate edit\n")
        assert _candidate_command(capsys, flags, candidate) == result
        # Identical versions and JSON values cannot substitute for approved bytes.
        lock.write_bytes(proposed + b"\n")
        assert read(lock) == json.loads(proposed)
        assert _candidate_command(capsys, flags, candidate) == dict(result, candidate_files="unknown")
        lock.write_bytes(proposed)
        stale = shutil.copytree(report, tmp_path / "stale")
        artifact = stale / "project-0001" / "proposal.json"
        artifact.write_bytes(artifact.read_bytes() + b"\n")
        assert read(artifact) == proposal
        stale_flags = _checklist_flags(stale, root, summary["repair_evidence"]["sha256"])
        rejected = _candidate_command(capsys, stale_flags, candidate)
        assert rejected["candidate_files"] == "unknown" and set(rejected["checks"].values()) == {"unknown"}
    assert (snapshot(root), snapshot(report), snapshot(gate)) == saved


def _checklist_bytes(flags):
    from contextlib import redirect_stderr, redirect_stdout
    from scripts import gitlab_sca

    with (io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True) as out,
          io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True) as err,
          redirect_stdout(out), redirect_stderr(err)):
        code = gitlab_sca.main(flags)
        return code, out.buffer.getvalue(), err.buffer.getvalue()


@pytest.mark.parametrize("profile,stale,rescan,files", [
    ("two_copies", False, "passed", "matched"),
    ("two_copies", True, "passed", "unknown"),
    ("unittest", False, "unknown", "matched"),
])
def test_candidate_cli_bytes_and_original_policy(tmp_path, monkeypatch, offline, profile, stale, rescan, files):
    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch, profile)
    npm = profile == "two_copies"
    gate = tmp_path / "gate" if npm else report
    original = read(gate / "summary.json")
    assert original["exit_code"] == int(npm) and original["policy"]["triggered"] is npm
    flags = _checklist_flags(report, root, summary["repair_evidence"]["sha256"])
    if stale:
        # Invalidate only the disposable copy after the comparison and approval.
        (candidate / "package-lock.json").write_bytes((root / "package-lock.json").read_bytes())
    before = snapshot(root), snapshot(report), snapshot(gate), snapshot(candidate)
    result = _checklist_bytes([*flags, "--candidate-directory", str(candidate)])
    expected = ('{"status": "candidate_check_only", "checks": {"binding": "confirmed", '
                '"scope": "confirmed", "inputs": "confirmed", "comparison": "passed", '
                f'"rescan": "{rescan}"}}, "candidate_files": "{files}"}}')
    assert result == (0, (expected + os.linesep).encode("ascii"), b"")
    assert (snapshot(root), snapshot(report), snapshot(gate), snapshot(candidate)) == before


@pytest.mark.parametrize("initially_stale", [False, True])
def test_candidate_cli_never_combines_observations(tmp_path, monkeypatch, offline, initially_stale):
    from scripts import gitlab_sca

    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch)
    flags = _checklist_flags(report, root, summary["repair_evidence"]["sha256"])
    lock = candidate / "package-lock.json"
    updated = lock.read_bytes()
    if initially_stale:
        lock.write_bytes((root / lock.name).read_bytes())
    original = gitlab_sca._draft_checks
    observations = []

    def changing(*args, **kwargs):
        result = original(*args, **kwargs)
        observations.append(kwargs.get("candidate"))
        # A later read could match a file that was stale during the first observation.
        if len(observations) == 1:
            lock.write_bytes(updated if initially_stale else (root / lock.name).read_bytes())
        return result

    monkeypatch.setattr(gitlab_sca, "_draft_checks", changing)
    code, out, err = _checklist_bytes([*flags, "--candidate-directory", str(candidate)])
    assert code == 0 and not err
    document = json.loads(out)
    assert document["checks"]["comparison"] == document["checks"]["rescan"] == "passed"
    assert document["candidate_files"] == ("unknown" if initially_stale else "matched")
    assert observations == ([candidate, None] if initially_stale else [candidate])
