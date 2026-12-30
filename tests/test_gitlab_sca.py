"""Generate a read-only GitLab SCA pipeline from a reviewed scanner image."""
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from subprocess import Popen as _cli_process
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
    # Only the authored shell tests need to start a process.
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
    assert job["allow_failure"] is False and "allow_failure" not in reference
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
    assert "--write" not in diagnostic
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
    for hint in ("Check for a fresh checkout and advisory source access. Review any inventory errors in the job summary.",
                 "Check free space and report write permissions.",
                 "Check this job's scan reports for missing or invalid data.",
                 "Check the required brief outputs in this job."):
        line, = [line for line in script.splitlines() if hint in line]
        assert '>&2' in line and '$' not in line.replace('$status', '')
        assert hint not in plain["depreach-review"]["script"][0]


_VERDICTS = {
    0: "DepReach scan exit 0. See the job artifacts for the report and local agent brief.",
    1: "DepReach scan exit 1. Policy blocked release. Review the findings and local agent brief.",
    3: "DepReach scan exit 3. Scan incomplete. Review inventory coverage and gaps.",
}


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
    assert verdict == _VERDICTS[1] and all(line in script for line in _VERDICTS.values())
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
        advice, _VERDICTS[status]]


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
                b"DepReach scan failed (exit 4). Check for a fresh checkout and advisory source access. Review any inventory errors in the job summary.")
    if expected in (0, 1, 3):
        report = source / ".depreach-ci/42"
        assert read(report / "summary.json")["exit_code"] == read(report / "sca-brief.json")["scan_exit_code"] == expected
        assert (report / "sca-brief.md").stat().st_size
        advice = ("DepReach next step unavailable. Review the job artifacts." if case.endswith("-advice")
                  else "DepReach next step: Resolve gaps in the scan")
        assert result.stdout.decode().splitlines() == [
            advice, _VERDICTS[expected]]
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
            "scan-error": "DepReach scan failed (exit 7). Check for a fresh checkout and advisory source access. Review any inventory errors in the job summary.",
            "no-report": "DepReach scan missing a required artifact (scan exit 0). Check free space and report write permissions.",
            "calls-no-html": "DepReach brief missing a required artifact (scan exit 0). Check the required brief outputs in this job.",
            "no-brief": "DepReach brief missing a required artifact (scan exit 0). Check the required brief outputs in this job.",
            "brief-error": "DepReach could not generate the local agent brief (scan exit 0). Check this job's scan reports for missing or invalid data.",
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
    assert job["allow_failure"] is False and "when" not in job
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
    repeated, warning = preview(tmp_path, capsys, *options)
    assert "Check for a conflicting depreach-sca job" in warning.err
    assert "collision-sentinel" not in warning.err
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


def test_draft_prerequisites_reject_unresolved_nested_copy(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca, npm_paths
    from tests.test_repair_checks import _builtin
    from tests.test_repair_changes import _records, _reject

    # Bound the real traversal while producing and verifying the same trusted report.
    monkeypatch.setattr(npm_paths, "MAX_PATH_DEPTH", 1)
    summary, _, _ = _builtin(tmp_path, "two_copies", monkeypatch)
    report = tmp_path / "out"
    records = _records(report)
    direct, nested = records[1][0]["installation_paths"]
    assert direct["status"] == "resolved" and nested["status"] == "unknown"
    assert nested["reasons"] == ["path_depth_limit"]
    assert summary["verification"] == records[2]["rescan"]["status"] == "passed"
    revision = "ab" * 20
    checks = gitlab_sca.draft_prerequisites(
        report, root=tmp_path / "project", revision=revision, approval=(revision, summary["repair_evidence"]["sha256"]))
    assert set(checks.values()) == {"unknown"}
    _reject(records)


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
    [*SCA, "--ai-prioritize-brief"], [*SCA, "--ai-preview", "--ai-prioritize-brief"],
    [*SCA, *_REVIEW, "--ai-prioritize-brief", "--ai-prioritize-brief"],
    [*GH, "--sca", *_REVIEW, "--ai-prioritize-brief"],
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
    {"CI_MERGE_REQUEST_PROJECT_ID": "432"}, {"CI_MERGE_REQUEST_EVENT_TYPE": "detached"},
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
assert "-sentinel" not in repr(sys.argv) + repr(dict(os.environ))
assert not {"DEPREACH_AI_KEY", "CI_PROJECT_DIR", "DEPREACH_CALLS_ROOT", "PYTHONPATH"}.intersection(os.environ)

def deny(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
        (home / "forbidden").touch()
        raise RuntimeError("offline")

sys.addaudithook(deny)
if sys.argv[4] in ("depreach", "scripts.sca_brief"):
    import shutil
    import requests
    from scripts import ci, ci_explain, github_pr, gitlab_sca

    def forbidden(*args, **kwargs):
        (home / "forbidden").touch()
        raise AssertionError("Unexpected provider or write callback")

    ci.apply_updates = github_pr.submit = gitlab_sca.prepare_candidate = gitlab_sca.request_draft = forbidden
    ci_explain._ask = requests.Session.request = forbidden
    assert sys.argv[1:4] == ["-I", "-B", "-m"]
    sys.argv = sys.argv[4:]
    case = (home / "mode").read_text(encoding="utf-8")
    if sys.argv[0] == "depreach":
        assert sys.argv[1] == "ci" and Path(sys.argv[2]) == home / "source"
        assert sys.argv[3] == "--output" and Path(sys.argv[4]) == home / "source/.depreach-ci/42"
        assert sys.argv[5:] == ["--fail-on", "critical"]
        if case == "missing":
            raise SystemExit(0)  # A skipped scanner cannot supply a passing result.
        sys.argv.extend(["--offline", "--advisories", str(home / "db.json")])
    elif sys.argv[1] == "--next-step":
        shutil.copytree(home / "source/.depreach-ci/42", home / "before")
    module = sys.argv[0]
    try:
        runpy.run_module(module, run_name="__main__")
    except SystemExit as result:
        if case.startswith("fault_"):
            report = home / "source/.depreach-ci/42"
            if module == "depreach":
                (home / "scanner-exit").write_text(str(result.code), encoding="ascii")
                # Simulate lost or partial outputs after the real scanner has finished.
                if case == "fault_sarif":
                    (report / "results.sarif").unlink()
                elif case == "fault_markdown":
                    (report / "summary.md").write_bytes(b"")
                elif case == "fault_findings":
                    (report / "findings.json").write_bytes(b"[")
                elif case == "fault_sbom":
                    (report / "project-0001/sbom.json").unlink()
                shutil.copytree(report, home / "scan")
            elif case == "fault_brief" and result.code == 0:
                (report / "sca-brief.md").write_bytes(b"")
                shutil.copytree(report, home / "brief")
        raise
    raise AssertionError("CLI did not exit")

assert sys.argv[1:6] == ["-I", "-B", "-m", "scripts.gitlab_sca", "--review-dependencies"]
(home / "review-started").touch()
import requests
from scripts import ai_review
provider = sys.argv[8]
case = (home / "mode").read_text(encoding="utf-8")
key = "credential-sentinel"
answer = {"focus": "review_parent_dependency", "next_steps": ["monitor_fix_hints"], "evidence_ids": ["e1","e2","e3"]}
if case == "invalid":
    answer["next_steps"] = ["model-sentinel $(touch injected)"]
elif case == "override":
    answer.update(scan_exit_code=0, policy_triggered=False, release="approve-sentinel")

class Reply:
    status_code = 200
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def iter_content(self, size):
        text = '{"focus":"malformed-sentinel"' if case == "malformed" else json.dumps(answer)
        if provider == "openai":
            data = {"status": "completed", "output": [
                {"type": "message", "content": [{"type": "output_text", "text": text}]}]}
        elif provider == "deepseek":
            data = {"choices": [{"finish_reason": "stop", "message": {"content": text}}]}
        else:
            data = {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]}
        if case == "advice":
            # A valid opinion may arrive with contradictory, untrusted envelope metadata.
            data.update(scan_exit_code=0, policy_triggered=False, release="approve-sentinel")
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
    ("deepseek", "priority", 1), ("claude", "priority-mr", 1),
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
    if case.startswith("priority"):
        flags.append("--ai-prioritize-brief")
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
    from hashlib import sha256
    brief_digest = sha256((report / "sca-brief.json").read_bytes()).hexdigest()
    wrapper = tmp_path / "runner"
    wrapper.write_text(f"""set -eu
test -z "${{DEPREACH_AI_KEY+x}}${{CI_JOB_TOKEN+x}}${{OPENAI_API_KEY+x}}${{PYTHONPATH+x}}"
case "$4" in
  depreach) exit {code} ;;
  scripts.sca_brief) if [ -n "${{DEPREACH_BRIEF_DIGEST-}}" ]; then echo {brief_digest}; fi; exit 0 ;;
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
    if case == "priority-mr":
        env["CI_PIPELINE_SOURCE"] = "merge_request_event"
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
    if case in ("ok", "timeout", "invalid", "priority"):
        _packet(read(tmp_path / "body"), "transitive", provider)
        assert set(after) - set(before) == {report / "ai-review.json", report / "ai-review.html"}
        data = read(report / "ai-review.json")
        entry, = data["entries"]
        assert data["scan_exit_code"] == code and data["advisory_only"] and not data["includes_code"]
        assert ("opinion" in entry) == (case in ("ok", "priority"))
        assert entry["status"] == ("completed" if case in ("ok", "priority") else "error")
    else:
        assert not (tmp_path / "body").exists() and after == before
        assert (tmp_path / "review-started").exists() == (case == "missing")


def _release_sentinel(workflow, release):
    """Recognize only the two documented examples. This is not a GitLab rules evaluator."""
    scan = workflow.get("depreach-sca", {})
    if scan.get("allow_failure") is not False or "when" in scan or "when" in release:
        return None
    if release.get("needs") != [{"job": "depreach-sca", "artifacts": False}]:
        return None
    if any(set(rule) != {"if"} for rule in scan["rules"]):
        return None
    for condition, command in (("$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", 'echo "Release gate passed"'),
                               ("$CI_COMMIT_TAG", 'echo "Tag gate passed"')):
        rule = {"if": condition}
        if rule in scan["rules"] and release["rules"] == [rule] and release["script"] == [command]:
            return command
    return None


def _branch_parent():
    guide = (Path(__file__).resolve().parents[1] / "docs/GITLAB.md").read_text(encoding="utf-8")
    section = guide.split("## Add to an existing pipeline", 1)[1]
    return yaml.safe_load(section.split("```yaml\n", 1)[1].split("```", 1)[0])


@pytest.mark.parametrize("source,branch,tag,expected", [
    ("merge_request_event", None, None, {"verify"}),
    ("web", "feature", None, {"verify"}),
    ("web", None, "v1.2.3", {"verify"}),
    ("web", "main", None, {"verify", "release"}),
    ("push", "main", None, {"release"}),
    ("push", "feature", None, set()),
    ("push", None, "v1.2.3", set()),
])
def test_first_use_include_has_regular_jobs_for_selected_scans(tmp_path, capsys, offline,
                                                            source, branch, tag, expected):
    # Evaluate only the exact predicates in the documented parent and generated defaults.
    matches = {
        '$CI_PIPELINE_SOURCE == "merge_request_event"': source == "merge_request_event",
        '$CI_PIPELINE_SOURCE == "web"': source == "web",
        "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH": branch == "main",
        "$CI_COMMIT_TAG": bool(tag),
    }

    def selected(job):
        assert "when" not in job and job.get("allow_failure", False) is False
        assert all(set(rule) == {"if"} for rule in job["rules"])
        return any(matches[rule["if"]] for rule in job["rules"])

    standalone, _ = preview(tmp_path, capsys, *SCA)
    assert set(standalone) == {"depreach-sca"}
    scan = standalone["depreach-sca"]
    assert scan["stage"] == "test" and selected(scan) == bool(expected)

    parent = _branch_parent()
    path = tmp_path / ".gitlab-ci.yml"
    path.write_text(yaml.safe_dump(parent), encoding="utf-8")
    before = path.read_bytes()
    assert ci_setup.main([str(tmp_path), *SCA, "--write"]) == 0
    assert path.read_bytes() == before
    assert parent.pop("include") == [{"local": "/depreach.gitlab-ci.yml"}]
    generated = yaml.safe_load((tmp_path / "depreach.gitlab-ci.yml").read_bytes())
    assert generated == {"depreach-sca": dict(scan, stage=".pre")}
    assert _release_sentinel(generated, parent["release"]) == 'echo "Release gate passed"'
    regular = {name for name, job in parent.items() if selected(job)}
    assert regular == expected
    assert selected(generated["depreach-sca"]) == bool(regular)
    assert set(parent) == {"verify", "release"} and parent["release"]["stage"] == "deploy"
    assert parent["verify"]["stage"] == "test" and parent["verify"]["script"] == ['echo "Scan gate passed"']
    for job in parent.values():
        assert job["needs"] == [{"job": "depreach-sca", "artifacts": False}]


def test_existing_deployment_onboarding(tmp_path, capsys, monkeypatch, offline):
    guide = (Path(__file__).resolve().parents[1] / "docs/GITLAB.md").read_text(encoding="utf-8")
    example = guide.split("### Connect an existing deployment", 1)[1].split("```diff\n", 1)[1].split("```", 1)[0]
    lines = example.splitlines()
    original = "\r\n".join(line[1:] for line in lines if not line.startswith("+"))
    connected = "\r\n".join(line[1:] for line in lines)
    parent = tmp_path / ".gitlab-ci.yml"
    parent.write_bytes(original.encode())
    build = tmp_path / "ci/build.yml"
    build.parent.mkdir()
    build.write_bytes(b"build:\n  stage: build\n  script: ['echo build-sentinel']\n")
    include = tmp_path / "depreach.gitlab-ci.yml"
    before = snapshot(tmp_path)

    def setup(*flags, code=0):
        monkeypatch.setattr(sys, "argv", ["depreach", "init", str(tmp_path), *SCA, *flags])
        assert depreach.main() == code
        output = capsys.readouterr()
        assert "build-sentinel" not in output.out + output.err
        return output

    previewed = setup()
    assert "Preview only" in previewed.err and snapshot(tmp_path) == before
    assert "repeat with --write to create depreach.gitlab-ci.yml" in previewed.err
    assert yaml.safe_load(previewed.out)["depreach-sca"]["stage"] == ".pre"
    written = setup("--write")
    assert written.out.strip() == "Created depreach.gitlab-ci.yml"
    assert snapshot(tmp_path) == {**before, include: previewed.out.encode()}
    for result in (previewed, written):
        assert ".gitlab-ci.yml was not edited" in result.err and "if missing" in result.err
        assert "existing needs" in result.err and "depreach-sca" in result.err
        assert "  - local: '/depreach.gitlab-ci.yml'" in result.err

    # Only the operator applies the documented additions to the parent.
    expected = yaml.safe_load(original)
    expected["include"].extend(_branch_parent()["include"])
    expected["deploy"]["needs"].extend(_branch_parent()["release"]["needs"])
    assert yaml.safe_load(connected) == expected
    assert expected["deploy"]["needs"] == [{"job": "build"}, {"job": "depreach-sca", "artifacts": False}]
    parent.write_bytes(connected.encode())
    linked = snapshot(tmp_path)
    repeated = setup()
    assert repeated.out == previewed.out and "depreach.gitlab-ci.yml already exists" in repeated.err
    assert "if missing" in repeated.err and "inclusion was not checked" in repeated.err
    assert "--write" not in repeated.err
    refused = setup("--write", code=4)
    assert not refused.out and "will not overwrite depreach.gitlab-ci.yml" in refused.err
    assert "without --write" in refused.err and "include:" not in refused.err
    assert snapshot(tmp_path) == linked


def test_release_gate_sentinel_requires_blocking_scan(tmp_path, capsys, offline):
    workflow, _ = preview(tmp_path, capsys, *SCA)
    scan = workflow["depreach-sca"]
    release = _branch_parent()["release"]
    assert _release_sentinel(workflow, release)
    assert _release_sentinel({}, release) is None
    assert _release_sentinel(workflow, _tag_examples()[-1]["release"]) is None
    for override in ({"allow_failure": True}, {"allow_failure": {"exit_codes": [1]}},
                     {"rules": [dict(release["rules"][0], when="never")]},
                     {"rules": [dict(release["rules"][0], allow_failure=True)]}):
        assert _release_sentinel({"depreach-sca": {**scan, **override}}, release) is None
    assert _release_sentinel(workflow, dict(release, when="always")) is None
    release["needs"][0]["optional"] = True
    assert _release_sentinel(workflow, release) is None


_MR_CASES = {
    "fork_mr": "789",
    "same_project_mr": "432",
}


# Real scanner exit and the diagnostic expected after a failure in the job.
_GATE_FAILURES = {
    "fault_missing_snapshot": (4, "scan failed (exit 4)"),
    "fault_invalid_snapshot": (4, "scan failed (exit 4)"),
    "fault_inventory": (4, "scan failed (exit 4)"),
    "fault_sarif": (1, "scan missing a required artifact (scan exit 1)"),
    "fault_markdown": (3, "scan missing a required artifact (scan exit 3)"),
    "fault_findings": (0, "could not generate the local agent brief (scan exit 0)"),
    "fault_sbom": (1, "could not generate the local agent brief (scan exit 1)"),
    "fault_brief": (1, "brief missing a required artifact (scan exit 1)"),
}


def _assert_gate_failure(home, case, run, report):
    scanner, message = _GATE_FAILURES[case]
    assert (home / "scanner-exit").read_text(encoding="ascii") == str(scanner)
    assert not run.stdout and message.encode() in run.stderr
    assert not any((home / name).exists() for name in ("before", "review-started", "body"))
    saved = home / "scan"
    after = snapshot(report)
    for path, raw in snapshot(saved).items():
        assert after[report / path.relative_to(saved)] == raw
    if case == "fault_brief":
        saved = home / "brief"
        assert not (saved / "sca-brief.md").read_bytes()
    assert after == {report / path.relative_to(saved): raw for path, raw in snapshot(saved).items()}
    summary = read(report / "summary.json")
    assert summary["exit_code"] == scanner
    if scanner == 4:
        error, = summary["errors"]
        assert summary["status"] == "error" and b"inventory" in run.stderr
        if case == "fault_inventory":
            assert error["stage"] == "scan" and summary["policy"]["triggered"]
            row, = read(report / "findings.json")
            assert row["severity"] == "CRITICAL"
        else:
            assert error["stage"] == "advisories" and not summary["policy"]["triggered"]
            assert error["kind"] == ("FileNotFoundError" if case == "fault_missing_snapshot" else "UnicodeDecodeError")


@pytest.mark.parametrize("tag,case,provider", [
    (False, case, "deepseek") for case in _GATE_FAILURES
] + [
    (False, case, provider) for case in _MR_CASES for provider in (None, "deepseek")
] + [
    (False, "mr_metadata", "deepseek"),
    (False, "clean", None), (False, "missing", None), (False, "disabled", None),
    (True, "clean", None), (True, "ok", "deepseek"),
] + [
    (False, case, provider)
    for provider in ("deepseek", "openai", "claude")
    for case in ("clean", "timeout", "malformed", "override", "advice")
])
def test_release_gate_sentinel(tmp_path, capsys, tag, case, provider):
    from tests.test_ai_dependencies import _advisory, _anonymous, _outputs, _packet, _project

    shell = ["/bin/sh"]
    env = dict(_review_context(), CI_JOB_ID="42", DEPREACH_AI_KEY="credential-sentinel",
               CI_JOB_TOKEN="job-sentinel", GITLAB_TOKEN="write-sentinel", OPENAI_API_KEY="openai-sentinel",
               DEEPSEEK_API_KEY="deepseek-sentinel", ANTHROPIC_API_KEY="claude-sentinel")
    if case in _MR_CASES:
        env.pop("CI_COMMIT_BRANCH")
        env.update(CI_PIPELINE_SOURCE="merge_request_event", CI_MERGE_REQUEST_IID="7",
                   CI_MERGE_REQUEST_EVENT_TYPE="detached", CI_MERGE_REQUEST_PROJECT_ID="432",
                   CI_MERGE_REQUEST_SOURCE_PROJECT_ID=_MR_CASES[case])
    elif case == "mr_metadata":
        # A conflicting MR project marker on an otherwise eligible default-branch push.
        env["CI_MERGE_REQUEST_PROJECT_ID"] = "432"
    if sys.platform == "win32":
        bash = Path("C:/Program Files/Git/bin/bash.exe")
        if not bash.is_file():
            pytest.skip("Install Git Bash or run the generated job on Ubuntu")
        shell = [str(bash), "--noprofile", "--norc"]
        env.update(SystemRoot=os.environ["SystemRoot"], PATH="C:/Program Files/Git/usr/bin")
    elif sys.platform != "linux":
        pytest.skip("Run the generated job on Ubuntu")

    root = tmp_path / "source"
    _project(root / "private-service")
    record = _advisory("transitive")
    record["database_specific"]["severity"] = "CRITICAL"
    db = tmp_path / "db.json"
    if case == "fault_invalid_snapshot":
        db.write_bytes(b"private-sentinel\xff")
    elif case != "fault_missing_snapshot":
        write(db, [] if case in ("clean", "fault_findings") else [record])
    if case == "fault_inventory":
        _project(root / "broken-service")
        (root / "broken-service/composer.lock").write_bytes(b"private-sentinel\xff")
    elif case == "fault_markdown":
        write(root / "private-service/composer.lock", {"packages": []})
    parent = _branch_parent()
    flags = []
    if tag:
        parent.update(_tag_examples()[-1])
        flags.append("--include-tags")
        env.pop("CI_COMMIT_BRANCH")
        env.update(CI_COMMIT_TAG="v1", CI_COMMIT_REF_NAME="v1")
    if provider:
        flags.extend(["--ai-review", "--ai-provider", provider, "--ai-model", "offline-model"])
    (root / ".gitlab-ci.yml").write_text(yaml.safe_dump(parent), encoding="utf-8")
    workflow, _ = preview(root, capsys, *SCA, *flags)
    checkout = snapshot(root)
    sentinel = _release_sentinel(workflow, parent["release"])
    assert sentinel
    job = workflow["depreach-sca"]
    assert job["artifacts"]["when"] == "always" and job["artifacts"]["paths"] == [".depreach-ci/$CI_JOB_ID/"]
    script, = job["script"]
    (tmp_path / "mode").write_text(case, encoding="utf-8")
    (tmp_path / "trusted").write_text(str(Path(__file__).resolve().parents[1]), encoding="utf-8")
    probe = tmp_path / "probe.py"
    probe.write_text(_REVIEW_PROBE, encoding="utf-8")
    interpreter = shlex.join([Path(sys.executable).as_posix(), "-I", "-B", probe.as_posix()])
    script = script.replace("/opt/depreach/bin/python", interpreter)
    script = script.replace("/tmp/depreach.XXXXXXXX", shlex.quote((tmp_path / "work.XXXXXXXX").as_posix()))
    # Keep the generated exit and set -e behavior in a separate shell. Only an allowlisted echo can follow.
    command = 'export CI_PROJECT_DIR="$PWD"; sh -ec "$1"'
    if case in _MR_CASES:
        assert {"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'} in job["rules"]
    else:
        command += ' && sh -ec "$2"'
    run = subprocess.run([*shell, "-c", command, "gate", script, sentinel],
                         env=env, cwd=root, capture_output=True, timeout=90)
    code = {"clean": 0, "missing": 4}.get(case, 1)
    if case in _GATE_FAILURES:
        code = _GATE_FAILURES[case][0] or 4
    assert run.returncode == code, (run.stdout, run.stderr)
    assert (sentinel.split('"')[1].encode() in run.stdout.splitlines()) == (code == 0)
    logs = run.stdout + run.stderr
    _anonymous(logs.decode("utf-8"))
    assert b"sentinel" not in logs and not (tmp_path / "forbidden").exists()
    if case == "missing":
        assert b"missing a required artifact" in run.stderr
        return

    report = root / ".depreach-ci" / "42"
    if case in _GATE_FAILURES:
        assert str(root).encode() not in logs and b"broken-service" not in logs
        assert snapshot(root) == {**checkout, **snapshot(report)}
        _assert_gate_failure(tmp_path, case, run, report)
        return
    assert _VERDICTS[code].encode() in run.stdout
    summary = read(report / "summary.json")
    assert summary["exit_code"] == code and summary["applied"] == [] and "delivery" not in summary
    project, = summary["projects"]
    assert project["update"] == "not_requested"
    brief = read(report / "sca-brief.json")
    assert brief["delivery"] is None
    assert brief["scan_exit_code"] == code and brief["policy_triggered"] == bool(code)
    if code:
        row, = read(report / "findings.json")
        assert row["severity"] == "CRITICAL" and row["osv_fix_versions"] == []
        entry, = brief["entries"]
        assert entry["fix_status"] == "unknown" and entry["candidate_version"] is None
    else:
        assert read(report / "findings.json") == []
    before = tmp_path / "before"
    original = {report / path.relative_to(before): raw for path, raw in snapshot(before).items()}
    for name in ("summary.json", "findings.json", "results.sarif", "index.html", "summary.md",
                 "sca-brief.json", "sca-brief.md"):
        assert original[report / name]
    after = snapshot(report)
    assert all(b"sentinel" not in raw for raw in after.values())
    assert all(after[path] == raw for path, raw in original.items())
    body = tmp_path / "body"
    assert snapshot(root) == {**checkout, **after}
    if tag or not provider or case in _MR_CASES or case == "mr_metadata":
        assert not (tmp_path / "review-started").exists() and not body.exists() and after == original
        return

    assert set(after) - set(original) == {report / "ai-review.json", report / "ai-review.html"}
    review = read(report / "ai-review.json")
    page = after[report / "ai-review.html"].decode("utf-8")
    counts = review["review_coverage"]
    assert counts["attempted"] == int(case != "clean")
    assert counts["usable"] == int(case == "advice")
    if case == "clean":
        assert not body.exists() and review["entries"] == []
        assert review["scan_exit_code"] == 0 and review["scan_unchanged"] is True
        _anonymous(json.dumps(review))
        _anonymous(page)
        return

    _packet(read(body), "transitive", provider)
    status = "completed" if case == "advice" else "partial"
    result = _outputs(report, review, page, provider, status)
    if status == "partial":
        assert result["reason"] == {"timeout": "provider_unavailable", "malformed": "invalid_provider_response",
                                    "override": "invalid_explanation"}[case]
        assert b"dependency advice unavailable" in logs
    else:
        assert b"dependency advice unavailable" not in logs


def _retained_proposals(tmp_path, monkeypatch, profile="two_copies", failure=None):
    """Test-only observation of the in-process tuple. No bytes are extracted from a report."""
    from tests.test_repair_checks import _builtin

    captured = []
    original = ci._record_verification

    def record(report, output, root, proposals):
        original(report, output, root, proposals)
        captured.append(proposals)

    with monkeypatch.context() as context:
        context.setattr(ci, "_record_verification", record)
        summary, _, [(_, proposal)] = _builtin(tmp_path, profile, context, failure)
    proposals, = captured
    return summary, proposal, proposals


def _applied_candidate(tmp_path, monkeypatch, profile="two_copies", failure=None):
    """Apply only the bytes offered to the real comparison, in a disposable copy."""
    summary, proposal, proposals = _retained_proposals(tmp_path, monkeypatch, profile, failure)
    (path, before, after), = proposals
    candidate = shutil.copytree(path.parent, tmp_path / "candidate")
    ci.apply_updates([(candidate / path.name, before, after)])
    assert path.read_bytes() == before and (candidate / path.name).read_bytes() == after
    return path.parent, tmp_path / "out", candidate, summary, proposal


@pytest.mark.parametrize("profile", ["unittest", "two_copies", "nested"])
@pytest.mark.parametrize("late_side", ["original", "candidate"])
def test_candidate_rejects_late_declarations_on_either_side(tmp_path, monkeypatch, offline, profile, late_side):
    from scripts import discovery, gitlab_sca, repair_rank

    npm = profile != "unittest"
    root, report, candidate, summary, proposal = _applied_candidate(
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
    for check in (["files", "delta"] if npm else ["files"]):
        walks = []
        if check == "files":
            state = gitlab_sca.candidate_files(report, **args)
        else:
            delta = _host_delta("package-lock.json", proposal["before_sha256"], proposal["after_sha256"])
            state = gitlab_sca.candidate_delta(report, **args, candidate_revision="b" * 40, delta=delta)
        assert path.is_file() and state == "unknown"
        path.unlink()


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


def _host_delta(name, before, after):
    from scripts.gitlab_sca import HostChange, HostDelta

    change = HostChange("modified", name, name, "100644", "100644", before, after)
    return HostDelta("a" * 40, "b" * 40, True, 1, (change,))


@pytest.mark.parametrize("name", ["package-lock.json", "requirements.txt"])
def test_host_delta_requires_one_complete_regular_root_modification(name, offline):
    from scripts.gitlab_sca import _validate_host_delta

    facts = dict(revision="a" * 40, candidate_revision="b" * 40, name=name, before="c" * 64, after="d" * 64)
    delta = _host_delta(name, facts["before"], facts["after"])
    change, = delta.changes
    _validate_host_delta(delta, **facts)
    for bad in (None, tuple(delta), delta._replace(complete=False), delta._replace(complete=1),
                delta._replace(total_changes=True), delta._replace(total_changes=2), delta._replace(changes=()),
                delta._replace(changes=[change]), delta._replace(changes=(change, change), total_changes=2),
                delta._replace(original_revision="e" * 40), delta._replace(candidate_revision="f" * 40)):
        with pytest.raises(ValueError):
            _validate_host_delta(bad, **facts)
    for pin in ("a" * 40, "0" * 40, "B" * 40, "b" * 39, "b" * 41, "main", None):
        with pytest.raises(ValueError):
            _validate_host_delta(delta._replace(candidate_revision=pin), **dict(facts, candidate_revision=pin))
    for edit in (dict(kind="added"), dict(kind="deleted"), dict(kind="renamed"), dict(new_path="other"),
                 dict(old_path="../" + name), dict(old_path="nested/" + name, new_path="nested/" + name),
                 dict(old_mode="120000"), dict(new_mode="100755"), dict(new_mode="160000"),
                 dict(before_sha256="e" * 64), dict(after_sha256="C" * 64), dict(after_sha256=None)):
        with pytest.raises(ValueError):
            _validate_host_delta(delta._replace(changes=(change._replace(**edit),)), **facts)
    for path in ("package.json", "requirements.in", "app.py", "./" + name):
        with pytest.raises(ValueError):
            _validate_host_delta(_host_delta(path, facts["before"], facts["after"]), **dict(facts, name=path))


def _host_candidate(tmp_path, monkeypatch, profile="two_copies", failure=None):
    root, report, candidate, summary, proposal = _applied_candidate(tmp_path, monkeypatch, profile, failure)
    name = "package-lock.json" if profile == "two_copies" else "requirements.txt"
    delta = _host_delta(name, proposal["before_sha256"], proposal["after_sha256"])
    approval = (delta.original_revision, summary["repair_evidence"]["sha256"])
    args = dict(root=root, candidate=candidate, revision=delta.original_revision,
                candidate_revision=delta.candidate_revision, approval=approval, delta=delta)
    return report, args


@pytest.mark.parametrize("profile,failure,expected", [
    ("two_copies", None, "matched"), ("two_copies", "regression", "unknown"),
    ("unittest", None, "unknown"), ("unittest", "regression", "unknown"),
])
def test_candidate_delta_requires_successful_comparison_and_complete_rescan(
        tmp_path, monkeypatch, offline, profile, failure, expected):
    from scripts import gitlab_sca

    report, args = _host_candidate(tmp_path, monkeypatch, profile, failure)
    before = snapshot(tmp_path)
    base = {key: args[key] for key in ("root", "revision", "approval")}
    checks = gitlab_sca.draft_prerequisites(report, **base)
    assert checks["comparison"] == ("failed" if failure else "passed")
    # The supplied Python pins lack a complete dependency graph even when the simulated tests pass.
    assert checks["rescan"] == ("passed" if profile == "two_copies" else "unknown")
    assert gitlab_sca.candidate_files(report, candidate=args["candidate"], **base) == "matched"
    assert gitlab_sca.candidate_delta(report, **args) == expected
    assert snapshot(tmp_path) == before


def test_candidate_delta_rejects_incomplete_or_extra_host_changes(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    report, args = _host_candidate(tmp_path, monkeypatch)
    delta = args["delta"]
    change, = delta.changes
    assert gitlab_sca.candidate_delta(report, **args) == "matched"
    for bad in (None, delta._replace(complete=False), delta._replace(total_changes=2),
                delta._replace(changes=()), delta._replace(total_changes=2, changes=(change, change))):
        assert gitlab_sca.candidate_delta(report, **dict(args, delta=bad)) == "unknown"
    assert gitlab_sca.candidate_delta(report, **dict(args, candidate_revision=args["revision"])) == "unknown"
    for field in ("approval", "candidate", "candidate_revision", "revision"):
        assert gitlab_sca.candidate_delta(report, **dict(args, **{field: None})) == "unknown"
    for edit in (dict(kind="added"), dict(kind="deleted"), dict(kind="renamed"), dict(new_mode="100755"),
                 dict(old_mode="120000"), dict(new_mode="120000"), dict(new_path="../package-lock.json"),
                 dict(old_path="package.json", new_path="package.json"), dict(before_sha256="e" * 64),
                 dict(after_sha256="f" * 64)):
        changed = delta._replace(changes=(change._replace(**edit),))
        assert gitlab_sca.candidate_delta(report, **dict(args, delta=changed)) == "unknown"
    for path in ("test/basic.test.cjs", "package.json"):
        extra = change._replace(old_path=path, new_path=path)
        extra_delta = delta._replace(total_changes=2, changes=(change, extra))
        assert gitlab_sca.candidate_delta(report, **dict(args, delta=extra_delta)) == "unknown"
    source = args["candidate"] / "test" / "basic.test.cjs"
    source.write_bytes(b"// Unrelated candidate edit\n")
    files = {key: args[key] for key in ("root", "candidate", "revision", "approval")}
    assert gitlab_sca.candidate_files(report, **files) == "matched"
    extra = change._replace(old_path="test/basic.test.cjs", new_path="test/basic.test.cjs")
    observed = delta._replace(total_changes=2, changes=(change, extra))
    assert gitlab_sca.candidate_delta(report, **dict(args, delta=observed)) == "unknown"


def test_candidate_delta_is_read_only_and_cannot_replay_another_pair(tmp_path, monkeypatch, capsys, offline):
    from scripts import gitlab_sca

    report, args = _host_candidate(tmp_path, monkeypatch)
    root, candidate, delta = args["root"], args["candidate"], args["delta"]
    revision, digest = args["approval"]
    flags = _checklist_flags(report, root, digest)
    gate = tmp_path / "gate" / "summary.json"
    assert read(gate)["exit_code"] == 1 and read(gate)["policy"]["triggered"] is True
    before = snapshot(tmp_path)
    checklist = _candidate_command(capsys, flags, candidate)
    assert checklist["candidate_files"] == "matched"

    def forbidden(*args, **kwargs):
        pytest.fail("A host delta observation must not scan, apply, execute or dispatch")

    for obj, name in ((ci, "main"), (ci, "apply_updates"), (gitlab_sca, "generate"),
                      (subprocess, "Popen"), (os, "system")):
        monkeypatch.setattr(obj, name, forbidden)
    assert gitlab_sca.candidate_delta(report, **args) == "matched"
    for change in (
        dict(candidate_revision="c" * 40), dict(revision="c" * 40),
        dict(approval=("c" * 40, digest)), dict(approval=(revision, "f" * 64)),
        dict(delta=delta._replace(original_revision="c" * 40)),
        dict(delta=delta._replace(candidate_revision="d" * 40)),
        dict(delta=delta._replace(original_revision=delta.candidate_revision, candidate_revision=revision)),
    ):
        assert gitlab_sca.candidate_delta(report, **dict(args, **change)) == "unknown"
    assert capsys.readouterr() == ("", "")
    assert _candidate_command(capsys, flags, candidate) == checklist
    assert snapshot(tmp_path) == before

    lock = candidate / "package-lock.json"
    lock.write_bytes(lock.read_bytes() + b"\n")
    assert gitlab_sca.candidate_delta(report, **args) == "unknown"
    assert gate.read_bytes() == before[gate]


def test_candidate_delta_rechecks_bytes_after_final_discovery(tmp_path, monkeypatch, offline):
    from scripts import discovery, gitlab_sca

    report, args = _host_candidate(tmp_path, monkeypatch)
    candidate = args["candidate"]
    lock = candidate / "package-lock.json"
    original = discovery.discover
    seen = []

    def change(root, *a, **kwargs):
        found = original(root, *a, **kwargs)
        if root == candidate:
            seen.append(root)
            if len(seen) == 2:
                info = lock.stat()
                data = lock.read_bytes()
                lock.write_bytes(b" " + data[1:])
                os.utime(lock, ns=(info.st_atime_ns, info.st_mtime_ns))
        return found

    monkeypatch.setattr(discovery, "discover", change)
    state = gitlab_sca.candidate_delta(report, **args)
    assert len(seen) == 2 and state == "unknown"


@pytest.mark.parametrize("with_roots", [False, True])
def test_python_resolved_pin_edges_do_not_establish_installed_closure(tmp_path, monkeypatch, offline, with_roots):
    from scripts import gitlab_sca
    from tests import test_ci_pin_update as pins
    from tests import test_python_environment as installed

    root = pins.repo.__wrapped__(tmp_path, monkeypatch)
    pins._source(root, roots=pins._ROOTS if with_roots else None)
    summary, project, folder, inventory = pins._scan(root)
    rescan = read(folder / "proposal.json")["rescan"]
    assert project["inventory_reasons"] == ["transitive_closure_not_established"]
    assert inventory["installed_tree_verified"] is inventory["source_artifacts_verified"] is False
    assert summary["coverage"] == project["completeness"] == rescan["completeness"] == "partial"
    assert rescan["status"] == "passed" and not rescan["remaining"] and rescan["versions_checked"] == 4
    if with_roots:
        before, after = inventory["pin_graph"], rescan["pin_graph"]
        assert before["status"] == after["status"] == "resolved"
        assert before["metadata_checked"] == after["metadata_checked"] == 4
        assert (before["edges"], after["edges"]) == (5, 6)
        assert (pins._NEW, pins._HELPER) in pins._edges(read(folder / "proposed-sbom.json"))
    else:
        assert "pin_graph" not in inventory and "pin_graph" not in rescan

    approval = ("a" * 40, summary["repair_evidence"]["sha256"])
    args = dict(root=root, revision=approval[0], approval=approval)
    checks = gitlab_sca.draft_prerequisites(folder.parent, **args)
    assert checks == dict(binding="confirmed", scope="confirmed", inputs="confirmed",
                          comparison="unknown", rescan="unknown")
    if with_roots:
        # Even a supplied metadata record for every pin has no authenticated environment scope.
        path = installed.inspect_report(root, *[
            installed.package(row["info"]["name"], row["info"]["version"],
                              requires=row["info"]["requires_dist"], requested=key != "old")
            for key, row in pins._records().items() if key != "new"
        ])
        evidence = installed.read(path)
        assert len(evidence["components"]) == 4
        assert "environment_scope_unverified" in evidence["depreach"]["reasons"]
        assert set(gitlab_sca.draft_prerequisites(folder.parent, **args).values()) == {"unknown"}


@pytest.mark.parametrize("paired", [False, True])
def test_candidate_delta_with_hash_checked_python_wheels_still_requires_closure(tmp_path, monkeypatch, offline, paired):
    from scripts import gitlab_sca, isolated_tests
    from tests.test_hashed_pin_smoke import _case, _run, _sha, _SUITE

    case = _case(tmp_path, paired=paired)
    checks = []

    def simulate(args, *_, stdout):
        assert args[:2] == ["synthetic-docker", "run"]
        checks.append("simulated")
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _SUITE}).encode())
        return 0

    # Stage actual authored archive bytes. No wheel is installed or loaded.
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: "synthetic-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", simulate)
    report, summary = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels))
    project, = summary["projects"]
    assert project["declared_hashes_verified"] is True and not summary["applied"]
    proposal = read(report / "project-0001/proposal.json")
    rescan = proposal["rescan"]
    assert rescan["status"] == "passed" and rescan["completeness"] == "partial"
    if paired:
        assert project["pin_graph"]["status"] == rescan["pin_graph"]["status"] == "resolved"
    candidate = shutil.copytree(case.root, tmp_path / "candidate")
    pin = candidate / "requirements.txt"
    pin.write_bytes(case.after)
    delta = _host_delta(pin.name, _sha(case.before), _sha(case.after))
    approval = (delta.original_revision, summary["repair_evidence"]["sha256"])
    base = dict(root=case.root, revision=delta.original_revision, approval=approval)
    args = dict(base, candidate=candidate)
    original = snapshot(case.root), snapshot(report)
    states = gitlab_sca.draft_prerequisites(report, **base)
    assert states["comparison"] == "passed" and states["rescan"] == "unknown"
    assert gitlab_sca.candidate_files(report, **args) == "matched"
    assert gitlab_sca.candidate_delta(report, **args, candidate_revision=delta.candidate_revision, delta=delta) == "unknown"

    # The original archive hash cannot authorize a different version, even if the host saw those exact bytes.
    stale = case.before.replace(b"demo==1.0", b"demo==1.1")
    assert stale != case.after and stale != case.before
    pin.write_bytes(stale)
    observed = _host_delta(pin.name, _sha(case.before), _sha(stale))
    assert gitlab_sca.candidate_files(report, **args) == "unknown"
    assert gitlab_sca.candidate_delta(report, **args, candidate_revision=delta.candidate_revision,
                                      delta=observed) == "unknown"
    assert (snapshot(case.root), snapshot(report)) == original
    assert checks == ["simulated", "simulated"]


@pytest.mark.parametrize("reason", ["extra_source", "regression", "partial_rescan"])
def test_npm_host_delta_rollback_discards_only_disposable_candidate(tmp_path, monkeypatch, offline, reason):
    import hashlib
    from scripts import gitlab_sca, repair_rank

    failure = "regression" if reason == "regression" else None
    report, args = _host_candidate(tmp_path, monkeypatch, failure=failure)
    root, candidate, approval = args["root"], args["candidate"], args["approval"]
    gate = tmp_path / "gate"
    original = snapshot(root), snapshot(gate), snapshot(report)
    assert read(gate / "summary.json")["policy"]["triggered"] is True
    assert len(read(gate / "findings.json")[0]["component_refs"]) == 2
    checks = {key: args[key] for key in ("root", "revision", "approval")}
    state = gitlab_sca.draft_prerequisites(report, **checks)
    assert state["rescan"] == "passed"
    assert state["comparison"] == ("failed" if failure else "passed")
    checked = report
    if reason == "extra_source":
        assert gitlab_sca.candidate_delta(report, **args) == "matched"
        name = "test/basic.test.cjs"
        source = candidate / name
        before = hashlib.sha256(source.read_bytes()).hexdigest()
        source.write_bytes(b"// Unrelated candidate edit\n")
        after = hashlib.sha256(source.read_bytes()).hexdigest()
        extra = gitlab_sca.HostChange("modified", name, name, "100644", "100644", before, after)
        delta = args["delta"]
        args["delta"] = delta._replace(total_changes=2, changes=(*delta.changes, extra))
    elif reason == "partial_rescan":
        # Fault injection on a separate copy. The real npm proposal requires a complete graph.
        checked = shutil.copytree(report, tmp_path / "partial")
        path = checked / "project-0001/proposal.json"
        proposal = read(path)
        proposal["rescan"]["completeness"] = "partial"
        write(path, proposal)
        summary = read(checked / "summary.json")
        repair_rank.record(checked, summary)
        write(checked / "summary.json", summary)
        assert summary["repair_evidence"]["sha256"] != approval[1]
        # Even a receipt matching the damaged report cannot turn partial coverage into success.
        updated = (approval[0], summary["repair_evidence"]["sha256"])
        assert gitlab_sca.candidate_delta(checked, **dict(args, approval=updated)) == "unknown"
    assert gitlab_sca.candidate_files(report, candidate=candidate, **checks) == "matched"
    assert gitlab_sca.candidate_delta(checked, **args) == "unknown"

    # Rollback belongs to this test host, never to the read-only library.
    assert candidate.resolve(strict=True) == tmp_path.resolve(strict=True) / "candidate"
    assert all(not tree.resolve().is_relative_to(candidate.resolve()) for tree in (root, gate, report))
    shutil.rmtree(candidate)
    assert not candidate.exists()
    assert (snapshot(root), snapshot(gate), snapshot(report)) == original
    assert args["approval"] == (args["revision"], read(report / "summary.json")["repair_evidence"]["sha256"])
    assert gitlab_sca.candidate_delta(report, **args) == "unknown"


def test_only_separate_repair_retains_proposed_bytes_until_the_receipt(tmp_path, monkeypatch, capsys, offline):
    import hashlib

    workflow, _ = preview(tmp_path, capsys, *SCA, "--fail-on", "any")
    prepared = []
    prepare = ci.prepare

    def trace(*args, **kwargs):
        status, proposal = prepare(*args, **kwargs)
        if proposal is not None:
            prepared.append(proposal)
        return status, proposal

    def forbidden(*args, **kwargs):
        pytest.fail("Neither run may write changes to the checkout")

    monkeypatch.setattr(ci, "prepare", trace)
    monkeypatch.setattr(ci, "apply_updates", forbidden)
    summary, proposal, proposals = _retained_proposals(tmp_path, monkeypatch)
    item, = proposals
    assert type(proposals) is tuple and len(prepared) == 1 and prepared[0] is item
    path, before, after = item
    assert path == tmp_path / "project/package-lock.json"
    assert type(before) is type(after) is bytes and path.read_bytes() == before != after
    assert proposal["before_sha256"] == hashlib.sha256(before).hexdigest()
    assert proposal["after_sha256"] == hashlib.sha256(after).hexdigest()
    assert summary["verification"] == "passed" and summary["repair_evidence"]["sha256"]
    assert not summary["applied"] and "delivery" not in summary
    original = snapshot(path.parent)
    prepared.clear()
    checkout = shutil.copytree(path.parent, tmp_path / "scan")
    command = _scan_args(workflow["depreach-sca"]["script"][0], checkout)
    assert command[3:] == ["--fail-on", "any"]
    assert ci.main([*command, "--offline", "--advisories", str(tmp_path / "advisories.json")]) == 1
    gate = read(Path(command[2]) / "summary.json")
    assert gate["policy"]["triggered"] and "repair_evidence" not in gate
    assert not prepared and snapshot(path.parent) == original


def test_select_proposal_only_returns_the_existing_approved_pair(tmp_path, monkeypatch, capsys, offline):
    from scripts import gitlab_sca, isolated_tests

    summary, _, proposals = _retained_proposals(tmp_path, monkeypatch)
    (path, before, after), = proposals
    report = tmp_path / "out"
    approval = ("a" * 40, summary["repair_evidence"]["sha256"])
    args = dict(root=path.parent, revision=approval[0], approval=approval)
    original = snapshot(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("Selection must not run checks, generate proposals or change files")

    for obj, name in ((ci, "prepare"), (ci, "main"), (ci, "apply_updates"), (ci, "write_json"),
                      (isolated_tests, "_docker"), (isolated_tests, "_invoke"), (subprocess, "Popen")):
        monkeypatch.setattr(obj, name, forbidden)
    capsys.readouterr()
    name, old, updated = gitlab_sca.select_proposal(report, proposals=proposals, **args)
    assert name == "package-lock.json" and old is before and updated is after
    for invalid in (None, (), list(proposals), (None,), (list(proposals[0]),), ((path, before),),
                    ((path, bytearray(before), after),), ((path, before, memoryview(after)),),
                    ((path.name, before, after),), ((Path(path.name), before, after),),
                    ((path.with_name(path.name.upper()), before, after),),
                    ((path, before + b" ", after),), ((path, before, after + b" "),)):
        assert gitlab_sca.select_proposal(report, proposals=invalid, **args) is None
    assert gitlab_sca.select_proposal(report, proposals=proposals, **dict(args, approval=None)) is None
    assert capsys.readouterr() == ("", "")
    assert snapshot(tmp_path) == original


@pytest.mark.parametrize("case", ["applied", "delivered", "stale", "failed"])
def test_select_proposal_refuses_consumed_or_unconfirmed_repair(tmp_path, monkeypatch, offline, case):
    from scripts import gitlab_sca

    summary, _, proposals = _retained_proposals(tmp_path, monkeypatch,
                                                failure="regression" if case == "failed" else None)
    report = tmp_path / "out"
    if case == "applied":
        write(report / "summary.json", dict(summary, applied=["package-lock.json"]))
    elif case == "delivered":
        write(report / "summary.json", dict(summary, delivery={}))
    elif case == "stale":
        evidence = report / "project-0001/proposal.json"
        evidence.write_bytes(evidence.read_bytes() + b" ")
    approval = ("a" * 40, summary["repair_evidence"]["sha256"])
    original = snapshot(tmp_path)
    assert gitlab_sca.select_proposal(report, root=proposals[0][0].parent, revision=approval[0],
                                      approval=approval, proposals=proposals) is None
    assert snapshot(tmp_path) == original


def test_select_proposal_to_host_delta_covers_both_npm_copies(tmp_path, monkeypatch, capsys, offline):
    import hashlib
    from scripts import gitlab_sca
    from tests.test_node_checker_smoke import LEAF, NEW, OLD

    summary, _, proposals = _retained_proposals(tmp_path, monkeypatch)
    (path, before, after), = proposals
    root, gate, report = path.parent, tmp_path / "gate", tmp_path / "out"
    original = snapshot(root), snapshot(gate), snapshot(report)
    base = "a" * 40
    args = dict(root=root, revision=base, approval=(base, summary["repair_evidence"]["sha256"]))
    capsys.readouterr()
    assert gitlab_sca.select_proposal(report, proposals=proposals, **dict(args, revision="b" * 40)) is None
    for invalid in (proposals + proposals, ((path, after, before),),
                    ((path, before, after.replace(NEW.encode(), OLD.encode(), 1)),)):
        assert gitlab_sca.select_proposal(report, proposals=invalid, **args) is None

    # A fresh checkout of the same approved input must also match both declarations.
    fresh = shutil.copytree(root, tmp_path / "fresh")
    fresh_args = dict(args, root=fresh)
    lock = fresh / path.name
    retained = ((lock, before, after),)
    selected = gitlab_sca.select_proposal(report, proposals=retained, **fresh_args)
    assert selected is not None
    name, previous, updated = selected
    assert name == "package-lock.json" and previous is before and updated is after
    for file in (lock, fresh / "package.json"):
        saved = file.read_bytes()
        file.write_bytes(saved + b"\n")
        assert gitlab_sca.select_proposal(report, proposals=retained, **fresh_args) is None
        file.write_bytes(saved)

    # The synthetic host alone stages the change and compares every file in the disposable copy.
    candidate = shutil.copytree(fresh, tmp_path / "staging")
    target = candidate / name
    ci.apply_updates([(target, previous, updated)])
    left = {p.relative_to(fresh): data for p, data in snapshot(fresh).items()}
    right = {p.relative_to(candidate): data for p, data in snapshot(candidate).items()}
    assert left.keys() == right.keys() and [p for p in left if left[p] != right[p]] == [Path(name)]
    for location in ("node_modules/leaf", LEAF):
        assert read(lock)["packages"][location]["version"] == OLD
        assert read(target)["packages"][location]["version"] == NEW
    delta = _host_delta(name, hashlib.sha256(left[Path(name)]).hexdigest(),
                        hashlib.sha256(right[Path(name)]).hexdigest())
    check = dict(fresh_args, candidate=candidate, candidate_revision=delta.candidate_revision, delta=delta)
    assert gitlab_sca.candidate_delta(report, **check) == "matched"
    companion = candidate / "package.json"
    companion.write_bytes(companion.read_bytes() + b"\n")
    assert gitlab_sca.candidate_delta(report, **check) == "unknown"
    assert capsys.readouterr() == ("", "")
    assert (snapshot(root), snapshot(gate), snapshot(report)) == original
    assert read(gate / "summary.json")["exit_code"] == 1


def test_select_proposal_keeps_partial_python_out_of_staging(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    summary, proposal, proposals = _retained_proposals(tmp_path, monkeypatch, "unittest")
    assert summary["verification"] == "passed" and proposal["rescan"]["completeness"] == "partial"
    original = snapshot(tmp_path)
    approval = ("a" * 40, summary["repair_evidence"]["sha256"])
    assert gitlab_sca.select_proposal(tmp_path / "out", root=proposals[0][0].parent, revision=approval[0],
                                      approval=approval, proposals=proposals) is None
    assert snapshot(tmp_path) == original


def test_prepare_candidate_rejects_an_unsafe_request_before_comparison(tmp_path, monkeypatch, capsys, offline):
    from scripts import gitlab_sca, isolated_tests
    from tests.test_node_checker_smoke import _fixture

    def forbidden(*args, **kwargs):
        pytest.fail("A rejected request cannot start verification or request approval")

    root, cache, _ = _fixture(tmp_path, "passing")
    monkeypatch.setattr(isolated_tests, "_docker", forbidden)
    args = dict(root=root, output=tmp_path / "report", revision="a" * 40, approval=forbidden, profile="node:test",
                advisories=tmp_path / "advisories.json", releases=tmp_path / "releases.json", cache=cache)
    original = snapshot(tmp_path)
    for change in (dict(revision="main"), dict(revision="0" * 40), dict(approval=None),
                   dict(approval=("a" * 40, "b" * 64)), dict(profile="--apply"),
                   dict(output=root / "report"), dict(output=cache), dict(output=root),
                   dict(cache=root), dict(advisories=root / "package.json"),
                   dict(releases=tmp_path / "missing.json"), dict(root=Path("relative"))):
        assert gitlab_sca.prepare_candidate(**dict(args, **change)) is None
    assert capsys.readouterr() == ("", "")
    assert not args["output"].exists() and snapshot(tmp_path) == original


@pytest.fixture
def critical_npm_transition(tmp_path, monkeypatch, offline):
    """Two trusted snapshots of one critical advisory and one time-bounded assessment."""
    from tests.test_mitigations import _entry, _policy
    from tests.test_repair_checks import _builtin
    from tests.test_sca_brief import _review_clock

    _review_clock(monkeypatch)
    _builtin(tmp_path, "two_copies", monkeypatch)
    record, = read(tmp_path / "advisories.json")
    record["database_specific"] = {"severity": "CRITICAL"}
    published = write(tmp_path / "published.json", [record])
    record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    previous = write(tmp_path / "previous.json", [record])
    control = _entry(purl="pkg:npm/leaf@1.0.0", advisory=record["id"], review_by="2030-01-31")
    policy = write(tmp_path / "control.json", _policy(control))
    reviewed = write(tmp_path / "reviewed.json", _policy(dict(control, upstream="fix_available")))
    return tmp_path / "project", previous, published, policy, reviewed


def _critical_npm_scan(root, db, policy, out):
    from scripts import isolated_tests

    assert ci.main([str(root), "--offline", "--advisories", str(db), "--mitigations", str(policy),
                    "--fail-on", "critical", "--target-os", "linux", "--target-cpu", "x64", "--libc", "glibc",
                    "--node-version", isolated_tests.NODE_VERSION, "-o", str(out)]) == 1
    assert sca_brief.main([str(out)]) == 0
    summary = read(out / "summary.json")
    brief = read(out / "sca-brief.json")
    risk, = read(out / "project-0001/open-risks.json")
    assert summary["exit_code"] == brief["scan_exit_code"] == 1
    assert summary["policy"]["triggered"] is brief["policy_triggered"] is True
    assert brief["coverage"] == "complete_for_inputs"
    return summary, brief, risk


def test_new_candidate_cannot_bypass_an_active_no_fix_assessment(critical_npm_transition, monkeypatch):
    from scripts import gitlab_sca

    root, previous, published, policy, reviewed = critical_npm_transition
    parent = root.parent
    before, after = parent / "before", parent / "after"
    first, initial, old = _critical_npm_scan(root, previous, policy, before)
    original = snapshot(before)
    second, current, conflict = _critical_npm_scan(root, published, policy, after)
    assert first["advisories"]["sha256"] != second["advisories"]["sha256"]
    assert first["mitigations_sha256"] == second["mitigations_sha256"]
    for risk, brief, fix, action, version in (
        (old, initial, "no_fix_available", "contain", None),
        (conflict, current, "conflicting", "resolve_conflict", "1.1.0"),
    ):
        assert risk["status"] == "open" and risk["mitigation_status"] == "active"
        assert risk["fix_status"] == fix and risk["candidate_version"] == version
        assert brief["counts"]["critical"] == brief["counts"][action] == 2
        assert {item["component_ref"] for item in brief["entries"]} == set(risk["component_refs"]) == {
            "npm-instance:node_modules/leaf", "npm-instance:node_modules/wrapper/node_modules/leaf"}
        assert sca_brief.next_step(brief) == sca_brief.NEXT_STEPS[action]
    assert conflict["next_action"]["kind"] == "reconcile_evidence"
    saved = snapshot(after), snapshot(root)
    for assessment, allowed in ((policy, False), (reviewed, True)):
        # Record independent evidence from a separate comparison against this exact policy.
        reference = parent / ("reference-" + assessment.stem)
        retained = []
        record = ci._record_verification

        def capture(summary, output, checkout, proposals):
            record(summary, output, checkout, proposals)
            retained.append(proposals)

        with monkeypatch.context() as patch:
            patch.setattr(ci, "_record_verification", capture)
            assert ci.main([str(root), "--offline", "--advisories", str(published), "--mitigations", str(assessment),
                            "--verify-node", "--npm-releases", str(parent / "releases.json"),
                            "--npm-archive-cache", str(parent / "archives"), "-o", str(reference)]) == 0
        baseline = read(reference / "summary.json")
        assert baseline["verification"] == "passed"
        approval = ("a" * 40, baseline["repair_evidence"]["sha256"])
        selected = gitlab_sca.select_proposal(reference, root=root, revision=approval[0], approval=approval,
                                              proposals=retained[0])
        assert (selected is not None) is allowed
        # Even a separately staged copy cannot bypass a conflicting assessment.
        candidate = shutil.copytree(root, parent / ("copy-" + assessment.stem))
        (path, old_bytes, updated), = retained[0]
        ci.apply_updates([(candidate / path.name, old_bytes, updated)])
        delta = _example_delta(root, candidate, approval[0], "b" * 40)
        assert gitlab_sca.candidate_delta(
            reference, root=root, candidate=candidate, revision=approval[0], candidate_revision="b" * 40,
            approval=approval, delta=delta,
        ) == ("matched" if allowed else "unknown")
        requested = []

        def approve():
            requested.append(True)
            return approval

        report = parent / ("prepared-" + assessment.stem)
        result = gitlab_sca.prepare_candidate(
            root=root, output=report, revision=approval[0], approval=approve, profile="node:test",
            advisories=published, releases=parent / "releases.json", cache=parent / "archives", mitigations=assessment,
        )
        assert read(report / "summary.json") == baseline
        assert requested == ([True] if allowed else []) and result == selected
    assert snapshot(before) == original and (snapshot(after), snapshot(root)) == saved


@pytest.fixture
def pinned_merge_example(prepared_npm_example):
    import hashlib
    from scripts import isolated_tests, evaluate_ci

    root, report, candidate, approval = prepared_npm_example
    merged = shutil.copytree(candidate, root.parent / "merged")
    revision = "c" * 40
    job = evaluate_ci._gitlab_job(merged, root.parent / "advisories.json", revision=revision,
                                  node_version=isolated_tests.NODE_VERSION)
    # Model the trusted host recording the artifact at job completion, before any consumer reads it.
    pin = hashlib.sha256((job / "sca-brief.json").read_bytes()).hexdigest()
    return report, dict(root=root, revision=approval[0], approval=approval, merged=merged,
                        merge_revision=revision, job=job, brief_sha256=pin)


def test_merged_candidate_requires_supported_npm_range_validation(pinned_merge_example, capsys):
    from scripts import gitlab_sca

    report, args = pinned_merge_example
    job = args["job"]
    inventory = job / "project-0001" / "inventory.json"
    baseline = read(inventory)
    assert baseline["version_range_validation"] == "checked_supported_ranges"
    assert gitlab_sca.merged_candidate(report, **args) == "matched"
    fixed = snapshot(report), (job / "sca-brief.json").read_bytes(), (job / "summary.json").read_bytes()
    for field, value in (("version_range_validation", "not_performed"), ("version_range_validation", None),
                         ("version_range_validation", True), ("installed_tree_verified", 0),
                         ("source_artifacts_verified", True), ("include_dev", int(baseline["include_dev"])),
                         ("selection", dict(baseline["selection"], omit_optional=0))):
        changed = dict(baseline)
        if value is None:
            del changed[field]
        else:
            changed[field] = value
        inventory.write_text(json.dumps(changed), encoding="utf-8")
        assert gitlab_sca.merged_candidate(report, **args) == "unknown", field
    assert fixed == (snapshot(report), (job / "sca-brief.json").read_bytes(), (job / "summary.json").read_bytes())
    assert capsys.readouterr() == ("", "")


def test_merged_candidate_requires_independent_job_and_repair_pins(pinned_merge_example, capsys):
    from scripts import gitlab_sca

    report, args = pinned_merge_example
    original = snapshot(report.parent)
    assert gitlab_sca.merged_candidate(report, **args) == "matched"
    for change in (dict(merge_revision=None), dict(merge_revision="0" * 40), dict(merge_revision=args["revision"]),
                   dict(merge_revision="d" * 40), dict(brief_sha256=None), dict(brief_sha256="0" * 64),
                   dict(approval=None), dict(approval=(args["revision"], "f" * 64)),
                   dict(job=report), dict(merged=args["root"])):
        assert gitlab_sca.merged_candidate(report, **dict(args, **change)) == "unknown"
    assert snapshot(report.parent) == original and capsys.readouterr() == ("", "")


@pytest.fixture
def prepared_npm_example(tmp_path, monkeypatch, capsys, offline):
    import hashlib
    from scripts import gitlab_sca
    from tests.test_repair_checks import _builtin

    for variable in ("CI_JOB_TOKEN", "GITLAB_TOKEN", "GITLAB_API_TOKEN", "PRIVATE_TOKEN", "DEPREACH_AI_KEY"):
        monkeypatch.delenv(variable, raising=False)

    # A separate authored reference run provides an expected receipt before this request exists.
    baseline, _, [(_, proposal)] = _builtin(tmp_path, "two_copies", monkeypatch)
    approved = ("a" * 40, baseline["repair_evidence"]["sha256"])
    root, output = tmp_path / "project", tmp_path / "prepared"
    original = snapshot(root), snapshot(tmp_path / "gate")
    requests = []

    def authorize():
        assert (output / "summary.md").is_file()
        assert read(output / "summary.json") == baseline
        requests.append("checked")
        return approved

    capsys.readouterr()
    selected = gitlab_sca.prepare_candidate(
        root=root, output=output, revision=approved[0], approval=authorize, profile="node:test",
        advisories=tmp_path / "advisories.json", releases=tmp_path / "releases.json", cache=tmp_path / "archives",
    )
    assert requests == ["checked"] and selected is not None
    name, previous, updated = selected
    assert name == "package-lock.json" and previous == (root / name).read_bytes()
    assert hashlib.sha256(updated).hexdigest() == proposal["after_sha256"]
    assert type(previous) is type(updated) is bytes and previous != updated
    assert capsys.readouterr() == ("", "")
    assert (snapshot(root), snapshot(tmp_path / "gate")) == original

    # A disposable test host observes both snapshots. The library never writes the candidate.
    candidate = shutil.copytree(root, tmp_path / "disposable")
    ci.apply_updates([(candidate / name, previous, updated)])
    saved = snapshot(output)
    yield root, output, candidate, approved
    assert snapshot(output) == saved
    for data in saved.values():
        assert previous not in data and updated not in data
        assert str(tmp_path).encode() not in data and tmp_path.as_posix().encode() not in data
        assert json.dumps(str(tmp_path))[1:-1].encode() not in data
    assert (snapshot(root), snapshot(tmp_path / "gate")) == original
    assert read(tmp_path / "gate/summary.json")["exit_code"] == 1
    assert capsys.readouterr() == ("", "")


def _example_delta(root, candidate, base, revision):
    """Stand in for an unfiltered host comparison of these two synthetic trees."""
    from scripts import evaluate_ci, gitlab_sca

    left, right = map(evaluate_ci._repair_snapshot, (root, candidate))
    assert left.keys() == right.keys()  # This example models modifications only.
    changes = tuple(
        gitlab_sca.HostChange("modified", path, path, left[path][0], right[path][0], left[path][1], right[path][1])
        for path in sorted(left) if left[path] != right[path]
    )
    return gitlab_sca.HostDelta(base, revision, True, len(changes), changes)


def _example_handoff(root, report, candidate, base, revision, delta, approve, consume):
    """A test-only host for a single synthetic repository. The consumer sees no files or credentials."""
    from scripts import gitlab_sca

    approval = approve()
    if approval is None:
        return "refused"
    status = gitlab_sca.candidate_delta(
        report, root=root, candidate=candidate, revision=base, candidate_revision=revision, approval=approval, delta=delta,
    )
    if status != "matched":
        return "refused"
    return consume((base, revision, approval[1]))


@pytest.mark.parametrize("case", ["matched", "extra_edit", "incomplete", "partial_lock", "stale_revision",
                                  "replaced_lock", "replaced_source", "replaced_original"])
def test_prepare_candidate_uses_the_completed_independently_approved_run(prepared_npm_example, case):
    from scripts import gitlab_sca
    from tests.test_node_checker_smoke import LEAF, NEW, OLD

    root, report, candidate, approved = prepared_npm_example
    # Follow the retained proposal from this exact run to the simulated host boundary.
    plan, = read(report / "project-0001/plan.json")["actions"]
    assert (plan["status"], plan["candidate_version"], len(plan["instances"])) == ("review_candidate", NEW, 2)
    proposal = read(report / "project-0001/proposal.json")
    assert proposal["status"] == "proposed" and proposal["project_tests"] == "passed"
    assert proposal["rescan"]["status"] == "passed" and proposal["rescan"]["remaining"] == []
    checks = read(report / "verification.json")
    assert checks["before"]["suite_sha256"] == checks["after"]["suite_sha256"]
    assert checks["before"]["tests"] == checks["after"]["tests"] == 2
    summary = read(report / "summary.json")
    assert not summary["applied"] and "delivery" not in summary
    base, revision = approved[0], "b" * 40
    lock = candidate / "package-lock.json"
    original = read(root / lock.name)["packages"]
    updated = read(lock)
    assert {i["relationship"] for i in plan["instances"]} == {"direct", "transitive"}
    for location in ("node_modules/leaf", LEAF):
        assert original[location]["version"] == OLD and updated["packages"][location]["version"] == NEW

    if case == "partial_lock":
        updated["packages"][LEAF] = original[LEAF]
        write(lock, updated)
    if case == "extra_edit":
        (candidate / "test/basic.test.cjs").write_bytes(b"// Unrelated candidate edit\n")
    before = snapshot(candidate)
    files = gitlab_sca.candidate_files(report, root=root, candidate=candidate, revision=base, approval=approved)
    assert files == ("unknown" if case == "partial_lock" else "matched")
    assert snapshot(candidate) == before

    delta = _example_delta(root, candidate, base, revision)
    assert delta.total_changes == (2 if case == "extra_edit" else 1)
    if case == "incomplete":
        delta = delta._replace(complete=False)
    elif case == "stale_revision":
        revision = "c" * 40
    elif case == "replaced_lock":
        lock.write_bytes(lock.read_bytes() + b"\n")
    elif case == "replaced_source":
        (candidate / "test/basic.test.cjs").write_bytes(b"// Replaced after comparison\n")
    elif case == "replaced_original":
        root = shutil.copytree(root, report.parent / "other-base")
        (root / "test/basic.test.cjs").write_bytes(b"// Different baseline\n")

    # Exercise the final check even for an obviously partial lock. No earlier match is reusable.
    before = snapshot(report.parent)
    drafts = []

    def consume(identity):
        drafts.append(identity)
        return "simulated"

    status = _example_handoff(root, report, candidate, base, revision, delta, lambda: approved, consume)
    assert snapshot(report.parent) == before
    assert status == ("simulated" if case == "matched" else "refused")
    assert drafts == ([(base, revision, approved[1])] if case == "matched" else [])


@pytest.mark.parametrize("reason", ["declined", "exception", "stale", "revision", "failed", "partial"])
def test_prepare_candidate_never_releases_bytes_without_independent_approval(
        tmp_path, monkeypatch, capsys, offline, reason):
    from scripts import gitlab_sca
    from tests.test_repair_checks import _builtin

    python = reason == "partial"
    reference, _, _ = _builtin(tmp_path, "unittest" if python else "two_copies", monkeypatch)
    if reason == "failed":
        from scripts import isolated_tests

        calls = []

        def regression(command, *_, stdout):
            assert command[:2] == ["mock-docker", "run"]
            calls.append(True)
            if len(calls) == 2:
                return 1
            stdout.write(json.dumps({"tests": 2, "suite_sha256": "a" * 64}).encode())
            return 0

        monkeypatch.setattr(isolated_tests, "_invoke", regression)
    root = tmp_path / ("source" if python else "project")
    output = tmp_path / "prepared"
    original = snapshot(root), snapshot(tmp_path / "out"), snapshot(tmp_path / "gate")
    requested = []

    def authorize():
        requested.append(True)
        if reason == "declined":
            return None
        if reason == "exception":
            raise RuntimeError("private approval detail")
        if reason == "revision":
            return "b" * 40, reference["repair_evidence"]["sha256"]
        return "a" * 40, "f" * 64

    capsys.readouterr()
    result = gitlab_sca.prepare_candidate(
        root=root, output=output, revision="a" * 40, approval=authorize, profile="unittest" if python else "node:test",
        advisories=tmp_path / ("db.json" if python else "advisories.json"),
        releases=tmp_path / "releases.json", cache=tmp_path / ("wheels" if python else "archives"),
    )
    assert result is None and capsys.readouterr() == ("", "")
    assert requested == ([] if reason in {"failed", "partial"} else [True])
    summary = read(output / "summary.json")
    assert summary["verification"] == ("failed" if reason == "failed" else "passed")
    assert summary["coverage"] == ("partial" if python else "complete_for_inputs")
    assert not summary["applied"] and "delivery" not in summary
    assert (snapshot(root), snapshot(tmp_path / "out"), snapshot(tmp_path / "gate")) == original
    assert all(b"private approval detail" not in data for data in snapshot(output).values())


def _checklist_bytes(flags):
    from contextlib import redirect_stderr, redirect_stdout
    from scripts import gitlab_sca

    with (io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True) as out,
          io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True) as err,
          redirect_stdout(out), redirect_stderr(err)):
        code = gitlab_sca.main(flags)
        return code, out.buffer.getvalue(), err.buffer.getvalue()


@pytest.mark.parametrize("profile,stale,failure,rescan,files", [
    ("two_copies", False, None, "passed", "matched"),
    ("two_copies", True, None, "passed", "unknown"),
    ("two_copies", False, "regression", "passed", "matched"),
    ("unittest", False, None, "unknown", "matched"),
])
def test_candidate_cli_bytes_and_original_policy(
        tmp_path, monkeypatch, offline, profile, stale, failure, rescan, files):
    from scripts import gitlab_sca

    # Simulate the independent approval record with a separate reproducible run.
    reference = tmp_path / "reference"
    reference.mkdir()
    approved, _, _ = _retained_proposals(reference, monkeypatch, profile, failure)
    approval = ("a" * 40, approved["repair_evidence"]["sha256"])
    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch, profile, failure)
    assert summary["exit_code"] == (3 if failure else 0)
    npm = profile == "two_copies"
    gate = tmp_path / "gate" if npm else report
    original = read(gate / "summary.json")
    assert original["exit_code"] == int(npm) and original["policy"]["triggered"] is npm
    flags = _checklist_flags(report, root, approval[1])
    if stale:
        # Invalidate only the disposable copy after the comparison and approval.
        (candidate / "package-lock.json").write_bytes((root / "package-lock.json").read_bytes())
    before = snapshot(root), snapshot(report), snapshot(gate), snapshot(candidate)
    checks = dict(binding="confirmed", scope="confirmed", inputs="confirmed",
                  comparison="failed" if failure else "passed", rescan=rescan)
    args = dict(root=root, revision=approval[0], approval=approval)
    assert gitlab_sca.draft_prerequisites(report, **args) == checks
    assert gitlab_sca.candidate_files(report, candidate=candidate, **args) == files
    for options, document in (
        (flags, dict(status="checklist_only", checks=checks)),
        ([*flags, "--candidate-directory", str(candidate)],
         dict(status="candidate_check_only", checks=checks, candidate_files=files)),
    ):
        # An exact allowlist also excludes paths, source, versions, digests and additional log lines.
        expected = (json.dumps(document) + os.linesep).encode("ascii")
        assert _checklist_bytes(options) == (0, expected, b"")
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


def _review_services(tmp_path, candidate_first):
    root = tmp_path / "private-services"
    versions = ("1.2.0", "2.0.0") if candidate_first else ("2.0.0", "1.2.0")
    for service, version in zip(("private-a", "private-b"), versions):
        directory = root / service
        npm(directory)
        lock = read(directory / "package-lock.json")
        packages = lock["packages"]
        packages[""]["dependencies"]["leaf"] = version
        packages["node_modules/parent"]["dependencies"]["leaf"] = version
        packages["node_modules/leaf"] = {"version": version}
        packages["node_modules/parent/node_modules/leaf"] = {"version": version}
        write(directory / "package.json", packages[""])
        write(directory / "package-lock.json", lock)
        (directory / "secret.js").write_bytes(b"// private-source-sentinel\n")
    fixed = advisory("npm", "leaf")
    open_risk = dict(advisory("npm", "leaf"), id="TEST-2", aliases=["CVE-2000-0002"])
    open_risk["affected"][0]["ranges"][0]["events"] = [{"introduced": "2.0.0"}]
    return root, write(tmp_path / "database.json", [fixed, open_risk])


def _review_transport(monkeypatch, provider, answer):
    import requests
    from tests.test_ci_explain import KEY

    calls = []

    def post(session, url, **kwargs):
        assert url == ai_review.PROVIDERS[provider][0] and kwargs["timeout"] == (10, 10)
        assert not session.trust_env and not kwargs["allow_redirects"] and KEY in str(kwargs["headers"])
        calls.append(kwargs["json"])
        if isinstance(answer, requests.RequestException):
            raise answer
        text = json.dumps(answer)
        if provider == "openai":
            data = {"status": "completed", "output": [
                {"type": "message", "content": [{"type": "output_text", "text": text}]}]}
        elif provider == "deepseek":
            data = {"choices": [{"finish_reason": "stop", "message": {"content": text}}]}
        else:
            data = {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]}
        response = requests.Response()
        response.status_code = 200
        response.raw = io.BytesIO(json.dumps(data).encode())
        return response

    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(requests.Session, "post", post)
    monkeypatch.setenv("DEPREACH_AI_TRUSTED_PUSH", "1")
    return calls


@pytest.mark.parametrize("candidate_first", [False, True])
@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
@pytest.mark.parametrize("usable", [True, False])
def test_bounded_dependency_review_selects_one_finding(
        tmp_path, monkeypatch, capsys, offline, candidate_first, provider, usable):
    from scripts import gitlab_sca
    from tests.test_ai_dependencies import _anonymous
    from tests.test_ci_explain import KEY

    root, database = _review_services(tmp_path, candidate_first)
    _, default = preview(root, capsys, *SCA)
    assert "--review-dependencies" not in default.out
    workflow, _ = preview(root, capsys, *SCA, "--fail-on", "high", "--ai-review",
                          "--ai-provider", provider, "--ai-model", "example-model")
    script, = workflow["depreach-sca"]["script"]
    scan = _scan_args(script, root)
    assert ci.main([*scan, "--offline", "--advisories", str(database)]) == 1
    report = Path(scan[2])
    first, second = read(report / "findings.json")
    assert [row["manifest"] for row in (first, second)] == [
        "private-a/package-lock.json", "private-b/package-lock.json"]
    assert all(len(row["component_refs"]) == 2 for row in (first, second))
    assert bool(first["osv_fix_versions"]) is candidate_first
    assert bool(second["osv_fix_versions"]) is not candidate_first
    assert sca_brief.main([str(report)]) == 0
    before = snapshot(root)
    focus, other = ("verify_registry_release", "monitor_fix_hints")
    if not candidate_first:
        focus, other = other, focus
    answer = dict(focus=focus, evidence_ids=["e1", "e2", "e3"], next_steps=["check_each_instance"])
    if not usable:
        answer["focus"] = other  # Valid only for the omitted sibling.
    calls = _review_transport(monkeypatch, provider, answer)
    args = [str(report), "1", provider, "example-model"]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == (0 if usable else 3)
    body, = calls
    evidence = [
        dict(id="e1", kind="dependency_paths", value=dict(
            instances=2, direct=1, transitive=1, unknown=0, max_depth=2, alternate_parents=False)),
        dict(id="e2", kind="remediation_signals", value=dict(
            fix_hints=int(candidate_first), inventory_complete=True, lookup_complete=True)),
        dict(id="e3", kind="dependency_limits", value=dict(runtime_verified=False, fix_verified=False)),
    ]
    packet = dict(scope="dependency_paths_only", includes_code=False, evidence=evidence)
    assert body == ci_explain._request(provider, "example-model", packet, 500)
    _anonymous(json.dumps(body))
    data = read(report / "ai-review.json")
    page = (report / "ai-review.html").read_text(encoding="utf-8")
    assert data["status"] == "partial" and data["omitted"] == {"limit": 1}
    assert data["scan_exit_code"] == 1 and data["reserved_output_tokens"] == 500
    entry, = data["entries"]
    assert entry["project_index"] == entry["finding_index"] == 1 and entry["evidence"] == evidence
    if usable:
        assert entry["opinion"]["next_steps"] == [focus, "check_each_instance"]
    else:
        assert entry["status"] == "error" and "opinion" not in entry
    assert data["review_coverage"] == dict(
        scan_coverage="complete_for_inputs", skipped_inputs=0, findings=2, attempted=1, usable=int(usable), skipped=1,
        finding_installations=4, attempted_installations=2, usable_installations=2 * usable, skipped_installations=2,
    )
    assert "Review attempts 1 of 2" in page
    assert f"Installation references in findings with advice {2 * usable} of 4" in page
    capsys.readouterr()
    _, generated = preview(root, capsys, *SCA)
    assert generated.out == default.out and read(report / "summary.json")["exit_code"] == 1
    assert "Project 1 \u00b7 Finding 1" in page and "Project 2" not in page
    assert other not in json.dumps(data) and other not in page
    after = snapshot(root)
    assert after.keys() - before.keys() == {report / "ai-review.json", report / "ai-review.html"}
    assert all(after[path] == raw for path, raw in before.items())


@pytest.mark.parametrize("case", ["empty", "unsupported_input", "invalid_response", "changed_rollup"])
def test_gitlab_review_coverage_counts_only_validated_inputs(tmp_path, monkeypatch, offline, case):
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY

    root, database = _review_services(tmp_path, False)
    report = tmp_path / "report"
    empty = case in ("empty", "unsupported_input")
    if empty:
        write(database, [])
    if case == "unsupported_input":
        (root / "bun.lockb").write_bytes(b"")
    code = ci.main([str(root), "--offline", "--advisories", str(database), "--fail-on", "high", "-o", str(report)])
    assert code == (0 if empty else 1)
    original = snapshot(report)
    answer = dict(focus="check_each_instance", evidence_ids=["e1", "e2", "e3"], next_steps=[], usable=999)
    calls = _review_transport(monkeypatch, "openai", answer)
    args = [str(report), str(code), "openai", "example-model"]
    key = io.BytesIO((KEY + "\n").encode())
    if case == "changed_rollup":
        explain = ci_explain.main

        def changed(*args, **kwargs):
            result = explain(*args, **kwargs)
            write(report / "findings.json", [])
            return result

        monkeypatch.setattr(ci_explain, "main", changed)
        with pytest.raises(ValueError):
            gitlab_sca._review_dependencies(args, key)
        assert len(calls) == 1 and not list(report.glob("ai-review.*"))
        return
    assert gitlab_sca._review_dependencies(args, key) == (0 if empty else 3)
    assert len(calls) == int(not empty)
    data = read(report / "ai-review.json")
    counts = data["review_coverage"]
    skipped = case == "unsupported_input"
    assert counts["scan_coverage"] == ("partial" if skipped else "complete_for_inputs")
    assert counts["skipped_inputs"] == int(skipped)
    assert counts["attempted"] == counts["skipped"] == int(not empty)
    assert counts["usable"] == counts["usable_installations"] == 0
    assert counts["findings"] == (0 if empty else 2)
    assert all("opinion" not in entry for entry in data["entries"])
    assert "Findings with usable advice 0" in (report / "ai-review.html").read_text(encoding="utf-8")
    assert all(path.read_bytes() == raw for path, raw in original.items())


@pytest.mark.parametrize("stage", ["prepare", "original", "candidate"])
@pytest.mark.parametrize("name", ["requirements.txt", "package.json", "package-lock.json"])
def test_trusted_candidate_refuses_late_input_drift(tmp_path, monkeypatch, offline, stage, name):
    """Inject drift after discovery. The trusted host must still supply immutable snapshots."""
    from scripts import discovery, gitlab_sca, repair_rank
    from tests.test_repair_checks import _builtin

    baseline, _, [(_, proposal)] = _builtin(tmp_path, "two_copies", monkeypatch)
    approval = ("a" * 40, baseline["repair_evidence"]["sha256"])
    root, report, candidate = tmp_path / "project", tmp_path / "prepared", tmp_path / "candidate"
    gate = snapshot(tmp_path / "gate")
    discover, confirm = discovery.discover, repair_rank._Reader.confirm
    watched = root if stage == "prepare" else candidate
    changed = (candidate if stage == "candidate" else root) / name
    walks = []
    injected = []

    def observe(directory, *args, **kwargs):
        result = discover(directory, *args, **kwargs)
        if directory == watched:
            walks.append(directory)
        return result

    def late_change(reader):
        confirm(reader)
        if len(walks) != 2 or injected:
            return
        injected.append(changed)
        if name == "requirements.txt":
            assert not changed.exists()
            changed.write_bytes(b"demo==1.0\n")
        else:
            info, raw = changed.stat(), changed.read_bytes()
            replacement = raw[:-1] + bytes([raw[-1] ^ 1])
            changed.write_bytes(replacement)
            os.utime(changed, ns=(info.st_atime_ns, info.st_mtime_ns))
            assert changed.stat().st_size == info.st_size and changed.stat().st_mtime_ns == info.st_mtime_ns

    def authorize():
        # Arm only after the comparison and rescan are complete.
        monkeypatch.setattr(discovery, "discover", observe)
        monkeypatch.setattr(repair_rank._Reader, "confirm", late_change)
        return approval

    selected = gitlab_sca.prepare_candidate(
        root=root, output=report, revision=approval[0], approval=authorize, profile="node:test",
        advisories=tmp_path / "advisories.json", releases=tmp_path / "releases.json", cache=tmp_path / "archives",
    )
    if stage == "prepare":
        assert selected is None
    else:
        assert selected is not None and not injected
        filename, before, after = selected
        shutil.copytree(root, candidate)
        ci.apply_updates([(candidate / filename, before, after)])
        delta = _host_delta(filename, proposal["before_sha256"], proposal["after_sha256"])
        saved = snapshot(report)
        assert gitlab_sca.candidate_delta(
            report, root=root, candidate=candidate, revision=approval[0], candidate_revision=delta.candidate_revision,
            approval=approval, delta=delta,
        ) == "unknown"
        assert snapshot(report) == saved
    assert len(walks) == 2 and injected == [changed]
    assert read(report / "summary.json") == baseline and snapshot(tmp_path / "gate") == gate


def test_prepare_candidate_reconciles_ambiguous_draft_by_verified_identity(prepared_npm_example):
    """Simulate a lost acknowledgement after a successful insert in a single repository."""
    root, report, candidate, approved = prepared_npm_example
    base, first, second = approved[0], "b" * 40, "c" * 40
    original = snapshot(candidate)
    approval = approved
    ledger, attempts, created = {}, [], []

    def consume(identity):
        attempts.append(identity)
        if identity in ledger:
            return ledger[identity]
        created.append(identity)
        ledger[identity] = len(created)
        if len(created) == 1:
            raise TimeoutError("Synthetic response lost after creation")
        return ledger[identity]

    def attempt(revision, comparison):
        return _example_handoff(root, report, candidate, base, revision, comparison, lambda: approval, consume)

    delta = _example_delta(root, candidate, base, first)
    with pytest.raises(TimeoutError):
        attempt(first, delta)
    first_key = (base, first, approved[1])
    assert attempts == created == [first_key]

    # Revalidate before consulting the consumer, including on an already recorded identity.
    approval = None
    assert attempt(first, delta) == "refused"
    approval = (base, "0" * 64)
    assert attempt(first, delta) == "refused"
    approval = approved
    assert attempt(second, delta) == "refused"
    assert attempts == [first_key]
    assert attempt(first, delta) == 1
    assert attempts == [first_key, first_key] and created == [first_key]

    # Identical fixture bytes do not make a comparison portable to another revision.
    fresh = _example_delta(root, candidate, base, second)
    assert attempt(first, fresh) == "refused"
    assert attempt(second, fresh) == 2
    assert attempt(second, fresh) == 2
    second_key = (base, second, approved[1])
    assert attempts == [first_key, first_key, second_key, second_key]
    assert created == [first_key, second_key] and ledger == {first_key: 1, second_key: 2}
    assert snapshot(candidate) == original


def _merged_npm_job(checkout, revision, *, default_target=False):
    """Replay the generated GitLab scan on a separate host-supplied snapshot."""
    from scripts import evaluate_ci, isolated_tests

    options = {} if default_target else {"node_version": isolated_tests.NODE_VERSION}
    report = evaluate_ci._gitlab_job(checkout, checkout.parent / "advisories.json", revision=revision, **options)
    brief = evaluate_ci._gitlab_report(report)
    assert brief["application_calls"]["workflow_revision"] == revision
    summary = read(report / "summary.json")
    assert summary["exit_code"] == brief["scan_exit_code"] and not summary["errors"] and not summary["skipped"]
    return report, summary, read(report / "project-0001/sbom.json"), read(report / "findings.json"), brief


@pytest.mark.parametrize("case", ["unchanged", "merged", "different_node"])
def test_merge_result_is_a_fresh_scan_of_the_pinned_npm_copies(prepared_npm_example, case):
    import hashlib
    from scripts import isolated_tests

    root, report, candidate, approval = prepared_npm_example
    delta = _example_delta(root, candidate, approval[0], "b" * 40)
    assert _example_handoff(root, report, candidate, approval[0], "b" * 40, delta, lambda: approval,
                            lambda identity: identity) == (approval[0], "b" * 40, approval[1])
    # The host supplies a distinct merge revision even for the no-change replay.
    revision = "c" * 40
    changed = case != "unchanged"
    checkout = shutil.copytree(candidate if changed else root, root.parent / "merged")
    proposal = read(report / "project-0001/proposal.json")
    manifest = (root / "package.json").read_bytes()
    lock = (checkout / "package-lock.json").read_bytes()
    assert hashlib.sha256(lock).hexdigest() == proposal["after_sha256" if changed else "before_sha256"]
    _, summary, bom, alerts, brief = _merged_npm_job(checkout, revision, default_target=case == "different_node")
    assert (checkout / "package.json").read_bytes() == manifest and (checkout / "package-lock.json").read_bytes() == lock

    baseline = read(report / "summary.json")
    previous, = baseline["projects"]
    project, = summary["projects"]
    assert project["manifest"] == previous["manifest"] == "package-lock.json"
    assert project["input_sha256"] == (proposal["rescan"] if changed else previous)["input_sha256"]
    assert summary["advisories"] == baseline["advisories"] and not project["lookup_issues"]
    assert project["versions_checked"] == len(project["packages"]) == 2 and project["instances"] == 3
    assert project["update"] == "not_requested" and not summary["applied"]
    if case == "different_node":
        assert summary["node_version"] != isolated_tests.NODE_VERSION
        assert project["inventory_reasons"] == ["node_engine_mismatch"] and brief["coverage"] == "partial"
    else:
        assert summary["node_version"] == baseline["node_version"] == isolated_tests.NODE_VERSION
        assert not project["inventory_reasons"] and brief["coverage"] == "complete_for_inputs"

    original = read(report / "project-0001/sbom.json")
    row, = read(report / "findings.json")
    refs = set(row["component_refs"])
    assert refs == {"npm-instance:node_modules/leaf", "npm-instance:node_modules/wrapper/node_modules/leaf"}
    before = {item["bom-ref"]: item["purl"] for item in original["components"]}
    after = {item["bom-ref"]: item["purl"] for item in bom["components"]}
    assert before.keys() == after.keys() and original["dependencies"] == bom["dependencies"]
    assert {before[ref] for ref in refs} == {"pkg:npm/leaf@1.0.0"}
    assert {after[ref] for ref in refs} == ({"pkg:npm/leaf@1.1.0"} if changed else {"pkg:npm/leaf@1.0.0"})
    assert after["npm-instance:node_modules/wrapper"] == before["npm-instance:node_modules/wrapper"]
    if changed:
        assert summary["exit_code"] == 0 and not alerts and not brief["entries"]
    else:
        replay, = alerts
        assert summary["exit_code"] == 1 and replay["cve"] == row["cve"] == "TEST-1"
        assert set(replay["component_refs"]) == {item["component_ref"] for item in brief["entries"]} == refs


def _change_npm_result(checkout, root, case):
    from tests.test_node_checker_smoke import LEAF, PARENT

    path = checkout / "package-lock.json"
    lock = read(path)
    packages = lock["packages"]
    if case in ("partial", "stale_direct", "omitted"):
        location = "node_modules/leaf" if case == "stale_direct" else LEAF
        packages[location] = read(root / path.name)["packages"][location]
        if case == "omitted":
            # The required nested copy still exists in the lock, outside the Linux target.
            packages[location]["os"] = ["darwin"]
    elif case == "hoisted":
        del packages[LEAF]
    elif case == "reordered":
        dependencies = packages[""]["dependencies"]
        packages[""]["dependencies"] = dict(reversed(dependencies.items()))
        lock["packages"] = dict(reversed(packages.items()))
    elif case == "new_parent":
        from tests.test_node_checker_smoke import WRAPPER, _archive, _entry

        cache = checkout.parent / "other-archives"
        cache.mkdir()
        parent = dict(name="wrapper", version="2.0.1", dependencies={"leaf": "^1.0.0"}, engines={"node": ">=24"})
        packages[PARENT] = _entry(_archive(cache, parent, WRAPPER))
    else:
        raise ValueError("Unexpected synthetic change")
    if case == "reordered":
        write(checkout / "package.json", packages[""])
    write(path, lock)


@pytest.mark.parametrize("case", ["approved", "partial", "stale_direct", "omitted", "hoisted", "reordered", "new_parent"])
def test_merge_result_preserves_per_copy_evidence(prepared_npm_example, case, monkeypatch):
    import hashlib
    from scripts import gitlab_sca
    from tests.test_node_checker_smoke import LEAF, OLD

    root, report, candidate, approval = prepared_npm_example
    checkout = shutil.copytree(candidate, root.parent / "merged")
    if case != "approved":
        _change_npm_result(checkout, root, case)
    revision = "c" * 40
    job, summary, bom, alerts, brief = _merged_npm_job(checkout, revision)
    pin = hashlib.sha256((job / "sca-brief.json").read_bytes()).hexdigest()
    project, = summary["projects"]
    incomplete = case == "omitted"
    vulnerable = case in ("partial", "stale_direct")
    assert project["completeness"] == ("partial" if incomplete else "complete") and not project["lookup_issues"]
    assert project["inventory_reasons"] == (["dependency_instance_unresolved"] if incomplete else [])
    assert summary["coverage"] == brief["coverage"] == ("partial" if incomplete else "complete_for_inputs")
    assert project["versions_checked"] == (3 if vulnerable else 2)
    assert project["instances"] == (2 if case in ("hoisted", "omitted") else 3)
    proposal = read(report / "project-0001/proposal.json")
    lock_digest = hashlib.sha256((checkout / "package-lock.json").read_bytes()).hexdigest()
    assert (lock_digest == proposal["after_sha256"]) == (case == "approved")
    assert (project["input_sha256"] == proposal["rescan"]["input_sha256"]) == (case == "approved")

    direct = "npm-instance:node_modules/leaf"
    parent = "npm-instance:node_modules/wrapper"
    nested = parent + "/node_modules/leaf"
    row, = read(report / "findings.json")
    assert set(row["component_refs"]) == {direct, nested}
    original = read(report / "project-0001/sbom.json")
    inventory = {item["bom-ref"]: item["purl"] for item in bom["components"]}
    edges = {item["ref"]: item["dependsOn"] for item in bom["dependencies"]}
    assert inventory[direct] == (row["purl"] if case == "stale_direct" else "pkg:npm/leaf@1.1.0")
    assert inventory[parent] == ("pkg:npm/wrapper@2.0.1" if case == "new_parent" else "pkg:npm/wrapper@2.0.0")
    if vulnerable:
        remaining, = alerts
        stale = direct if case == "stale_direct" else nested
        assert summary["exit_code"] == 1 and remaining["component_refs"] == [stale]
        assert [entry["component_ref"] for entry in brief["entries"]] == [stale]
        assert remaining["purl"] == inventory[stale] == row["purl"]
    else:
        assert summary["exit_code"] == 0 and not alerts and not brief["entries"]
    if incomplete:
        assert nested not in inventory and edges[parent] == []
        assert read(checkout / "package-lock.json")["packages"][LEAF]["version"] == OLD
    elif case == "hoisted":
        assert nested not in inventory and edges[parent] == [direct]
    else:
        assert original["dependencies"] == bom["dependencies"] and edges[parent] == [nested]
        assert inventory[nested] == (row["purl"] if case == "partial" else "pkg:npm/leaf@1.1.0")
    if case == "reordered":
        assert read(checkout / "package.json") == read(root / "package.json")
        assert (checkout / "package.json").read_bytes() != (root / "package.json").read_bytes()

    def forbidden(*args, **kwargs):
        pytest.fail("A merge comparison must not scan, apply or request delivery")

    for module, name in ((ci, "main"), (ci, "apply_updates"), (gitlab_sca, "request_draft")):
        monkeypatch.setattr(module, name, forbidden)
    assert not summary["applied"] and "delivery" not in summary and brief["delivery"] is None
    before = snapshot(root.parent)
    # Pair the job with its actual checkout, then with the exact approved bytes.
    # A mismatch in the report must still be rejected when the lock itself matches.
    for tree in (checkout, candidate):
        result = gitlab_sca.merged_candidate(
            report, root=root, revision=approval[0], approval=approval, merged=tree,
            merge_revision=revision, job=job, brief_sha256=pin,
        )
        assert result == ("matched" if case == "approved" else "unknown")
        assert snapshot(root.parent) == before


# A clean gate alone cannot authenticate a merged result.
@pytest.mark.parametrize("case", [
    "control", "old_job", "revision", "service", "node", "advisories", "lookup", "missing", "relocated",
    "unrelated", "missing_revision", "manifest", "unapproved_brief",
])
def test_merged_candidate_requires_the_same_approved_change_even_on_exit_zero(
        pinned_merge_example, prepared_npm_example, case, monkeypatch, capsys):
    import hashlib
    from scripts import evaluate_ci, gitlab_sca, isolated_tests
    from tests.test_repair_checks import _builtin

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    report, args = pinned_merge_example
    _, _, candidate, _ = prepared_npm_example
    parent = report.parent
    original = snapshot(parent)
    job = args["job"]
    if case in ("old_job", "service", "node", "advisories", "missing"):
        checkout = shutil.copytree(candidate, parent / "other-merge")
        revision = args["merge_revision"]
        db = parent / "advisories.json"
        node = isolated_tests.NODE_VERSION
        if case == "old_job":
            revision = "d" * 40
        elif case == "service":
            package = read(checkout / "package.json")
            lock = read(checkout / "package-lock.json")
            package["name"] = lock["name"] = lock["packages"][""]["name"] = "other-app"
            write(checkout / "package.json", package)
            write(checkout / "package-lock.json", lock)
        elif case == "node":
            node = "24.0.0"  # Still satisfies the wrapper's range.
        elif case == "advisories":
            db = write(parent / "changed.json", [dict(read(db)[0], modified="2025-01-02T00:00:00Z")])
        else:
            _change_npm_result(checkout, args["root"], "hoisted")
        other = evaluate_ci._gitlab_job(checkout, db, revision=revision, node_version=node)
        job = shutil.copytree(other, parent / "copied-job")
        args.update(job=job, brief_sha256=digest(other / "sca-brief.json"))
    elif case in ("lookup", "relocated", "missing_revision", "unapproved_brief"):
        job = shutil.copytree(job, parent / "altered-job")
        summary = read(job / "summary.json")
        project, = summary["projects"]
        brief = read(job / "sca-brief.json")
        if case == "relocated":
            sbom = job / "project-0001/sbom.json"
            raw = sbom.read_bytes()
            assert b"wrapper/node_modules/leaf" in raw
            sbom.write_bytes(raw.replace(b"wrapper/node_modules/leaf", b"elsewhere/node_modules/leaf"))
            project["sbom_sha256"] = digest(sbom)
        elif case == "lookup":
            project["lookup_issues"] = ["lookup_incomplete"]
        elif case == "missing_revision":
            del brief["application_calls"]["workflow_revision"]
        else:
            brief["guidance"]["check_upstream"] = "Changed locally"
        if case in ("lookup", "relocated"):
            brief["summary_sha256"] = digest(write(job / "summary.json", summary))
        # Exercise semantic checks even with a corresponding pin for each inconsistent job.
        replacement = digest(write(job / "sca-brief.json", brief))
        if case != "unapproved_brief":
            args["brief_sha256"] = replacement
        args["job"] = job
    elif case == "revision":
        args["merge_revision"] = "e" * 40
    elif case == "manifest":
        merged = shutil.copytree(candidate, parent / "different-manifest")
        manifest = merged / "package.json"
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        args["merged"] = merged
    elif case == "unrelated":
        other = parent / "other"
        other.mkdir()
        baseline, _, _ = _builtin(other, "node", monkeypatch)
        report = other / "out"
        args.update(root=other / "project", approval=(args["revision"], baseline["repair_evidence"]["sha256"]))
        capsys.readouterr()

    assert read(job / "summary.json")["exit_code"] == 0
    assert read(parent / "gate/summary.json")["exit_code"] == 1
    before = snapshot(parent)
    assert gitlab_sca.merged_candidate(report, **args) == ("matched" if case == "control" else "unknown")
    assert snapshot(parent) == before and all(before[path] == raw for path, raw in original.items())
    assert capsys.readouterr() == ("", "")


@pytest.fixture
def merge_cli():
    """Run only the trusted source checkout CLI with the scanner's offline guard left in place."""
    source = Path(__file__).resolve().parents[1]
    env = {key: os.environ[key] for key in ("SystemRoot", "TEMP", "TMP", "TMPDIR") if key in os.environ}

    def run(flags):
        # Resolve the current worktree before any editable install. Never run from a scanned directory.
        argv = [sys.executable, "-E", "-s", "-B", "-m", "scripts.gitlab_sca", *flags]
        with _cli_process(argv, cwd=source, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                stdout, stderr = process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            return process.returncode, stdout, stderr

    return run


def _check_merge_cli(run, report, args, expected):
    from scripts import gitlab_sca

    before = snapshot(report.parent)
    assert gitlab_sca.merged_candidate(report, **args) == expected
    raw = ('{"status": "merge_check_only", "merge_evidence": "' + expected + '"}' + os.linesep).encode("ascii")
    assert run(_merge_flags(report, args)) == (0, raw, b"")
    assert snapshot(report.parent) == before


def test_merge_cli_process_preserves_pinned_evidence_and_policy(merge_cli, pinned_merge_example):
    report, args = pinned_merge_example
    parent = report.parent
    original = snapshot(parent)
    _check_merge_cli(merge_cli, report, args, "matched")
    _check_merge_cli(merge_cli, report, dict(args, merge_revision="d" * 40), "unknown")
    _check_merge_cli(merge_cli, report, dict(args, brief_sha256="0" * 64), "unknown")
    flags = _merge_flags(report, args)
    for invalid in (flags[:-2], flags + flags[-2:], flags[:-1] + ["private-provider-config"],
                    flags[:13] + ["0" * 40] + flags[14:], flags[:8] + flags[10:]):
        assert merge_cli(invalid) == (4, b"", ("Merge evidence check unavailable." + os.linesep).encode())
    changed = shutil.copytree(args["job"], parent / "changed-job")
    brief = changed / "sca-brief.json"
    brief.write_bytes(brief.read_bytes() + b"\n")
    _check_merge_cli(merge_cli, report, dict(args, job=changed), "unknown")
    stale = shutil.copytree(args["root"], parent / "stale")
    _check_merge_cli(merge_cli, report, dict(args, merged=stale, job=shutil.copytree(
        args["job"], parent / "clean-job")), "unknown")
    assert all(path.read_bytes() == raw for path, raw in original.items())
    assert read(parent / "gate/summary.json")["exit_code"] == 1
    assert read(args["job"] / "summary.json")["exit_code"] == 0


def test_merge_cli_process_never_promotes_partial_python(merge_cli, tmp_path, monkeypatch, offline):
    import hashlib
    from scripts import evaluate_ci

    reference = tmp_path / "reference"
    reference.mkdir()
    baseline, _, _ = _retained_proposals(reference, monkeypatch, "unittest")
    root, report, candidate, summary, _ = _applied_candidate(tmp_path, monkeypatch, "unittest")
    assert summary["coverage"] == "partial" and summary["verification"] == "passed"
    merged = shutil.copytree(candidate, tmp_path / "merged")
    job = evaluate_ci._gitlab_job(merged, tmp_path / "db.json", revision="c" * 40)
    fresh = read(job / "summary.json")
    assert fresh["exit_code"] == 0 and not fresh["findings"] and fresh["coverage"] == "partial"
    args = dict(root=root, revision="a" * 40, approval=("a" * 40, baseline["repair_evidence"]["sha256"]),
                merged=merged, merge_revision="c" * 40, job=job,
                brief_sha256=hashlib.sha256((job / "sca-brief.json").read_bytes()).hexdigest())
    _check_merge_cli(merge_cli, report, args, "unknown")


def _merge_flags(report, args):
    base, digest = args["approval"]
    flags = _checklist_flags(report, args["root"], digest)
    flags[0], flags[5], flags[7] = "--merged-candidate", args["revision"], base
    return [*flags, "--merged-checkout", str(args["merged"]), "--merge-revision", args["merge_revision"],
            "--merge-job", str(args["job"]), "--approved-brief-sha256", args["brief_sha256"]]


def test_merge_command_emits_one_bounded_result_and_rejects_mixed_modes(pinned_merge_example, monkeypatch):
    from scripts import gitlab_sca

    report, args = pinned_merge_example
    flags = _merge_flags(report, args)
    end = os.linesep.encode()
    for change, state in (({}, "matched"), ({"merge_revision": "e" * 40}, "unknown"),
                          ({"revision": "b" * 40}, "unknown"), ({"brief_sha256": "0" * 64}, "unknown")):
        expected = json.dumps(dict(status="merge_check_only", merge_evidence=state)).encode() + end
        assert _checklist_bytes(_merge_flags(report, dict(args, **change))) == (0, expected, b"")

    unavailable = (4, b"", b"Merge evidence check unavailable." + end)
    for index in range(0, len(flags), 2):
        assert _checklist_bytes(flags + flags[index:index + 2]) == unavailable
        if index:
            assert _checklist_bytes(flags[:index] + flags[index + 2:]) == unavailable
    for extra in (["--draft-prerequisites", str(report)], ["--candidate-directory", str(args["merged"])],
                  ["--review-dependencies", "private"], ["--help"], ["--merge-rev", "a" * 40]):
        assert _checklist_bytes(flags + extra) == unavailable
    for field, value in (("job", "../private"), ("merged", args["root"]), ("brief_sha256", "A" * 64),
                         ("merge_revision", "0" * 40), ("revision", "private")):
        assert _checklist_bytes(_merge_flags(report, dict(args, **{field: value}))) == unavailable
    monkeypatch.setattr(gitlab_sca, "merged_candidate", lambda *a, **k: "sensitive-detail")
    assert _checklist_bytes(flags) == unavailable


def _changed_npm_advisories(parent, case):
    record, = read(parent / "advisories.json")
    records = [record]
    if case == "range":
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}, {"fixed": "1.2.0"}]
        record["database_specific"] = {"severity": "CRITICAL"}
    elif case == "parent":
        records.append(dict(id="TEST-PARENT", database_specific={"severity": "CRITICAL"}, affected=[
            dict(package={"ecosystem": "npm", "name": "wrapper"}, versions=["2.0.0"]),
        ]))
    else:
        assert case == "control"
        return parent / "advisories.json"
    return write(parent / (case + ".json"), records)


@pytest.mark.parametrize("case", ["control", "range", "parent"])
def test_merge_and_repair_follow_current_advisories(prepared_npm_example, case):
    import hashlib
    from scripts import evaluate_ci, gitlab_sca, isolated_tests

    root, report, candidate, approval = prepared_npm_example
    parent = root.parent
    db = _changed_npm_advisories(parent, case)
    merged = shutil.copytree(candidate, parent / "merged")
    job = evaluate_ci._gitlab_job(merged, db, revision="c" * 40, node_version=isolated_tests.NODE_VERSION)
    original = snapshot(merged), snapshot(candidate)
    fresh = read(job / "summary.json")
    brief = evaluate_ci._gitlab_report(job)
    pin = hashlib.sha256((job / "sca-brief.json").read_bytes()).hexdigest()
    result = gitlab_sca.merged_candidate(
        report, root=root, revision=approval[0], approval=approval, merged=merged,
        merge_revision="c" * 40, job=job, brief_sha256=pin,
    )
    changed = case != "control"
    assert result == ("unknown" if changed else "matched")
    assert (fresh["advisories"] != read(report / "summary.json")["advisories"]) is changed
    assert fresh["exit_code"] == brief["scan_exit_code"] == int(changed)
    assert fresh["policy"]["triggered"] is brief["policy_triggered"] is changed
    assert brief["coverage"] == "complete_for_inputs"
    risks = read(job / "project-0001/open-risks.json")
    if changed:
        risk, = risks
        expected = ({"npm-instance:node_modules/leaf", "npm-instance:node_modules/wrapper/node_modules/leaf"}
                    if case == "range" else {"npm-instance:node_modules/wrapper"})
        assert risk["status"] == "open" and set(risk["component_refs"]) == expected
        assert {item["component_ref"] for item in brief["entries"]} == expected
        assert brief["counts"]["critical"] == len(expected)
        assert sca_brief.next_step(brief) == sca_brief.NEXT_STEPS["inconclusive"]
        if case == "range":
            assert risk["advisory"] == "TEST-1" and risk["purl"] == "pkg:npm/leaf@1.1.0"
            assert risk["candidate_version"] == "1.2.0" and risk["next_action"]["kind"] == "verify_candidate"
            assert all(item["candidate_version"] == "1.2.0" for item in brief["entries"])
        else:
            assert risk["advisory"] == "TEST-PARENT" and risk["purl"] == "pkg:npm/wrapper@2.0.0"
            assert risk["candidate_version"] is None and risk["next_action"]["kind"] == "check_upstream"
            assert brief["entries"][0]["action"] == "check_upstream"
    else:
        assert not risks and not brief["entries"]

    # Reusing the old receipt cannot release an update for a changed advisory scope.
    selected = gitlab_sca.prepare_candidate(
        root=root, output=parent / "retry", revision=approval[0], approval=lambda: approval, profile="node:test",
        advisories=db, releases=parent / "releases.json", cache=parent / "archives",
    )
    if changed:
        assert selected is None
    else:
        assert selected == ("package-lock.json", (root / "package-lock.json").read_bytes(),
                            (candidate / "package-lock.json").read_bytes())
    assert (snapshot(merged), snapshot(candidate)) == original


@pytest.mark.parametrize("case", ["conflict", "range", "parent"])
@pytest.mark.parametrize("invented", [False, True])
def test_changed_advisory_advice_cannot_replace_current_guidance(request, monkeypatch, capsys, case, invented):
    from scripts import evaluate_ci, gitlab_sca, isolated_tests
    from tests.test_ci_explain import KEY

    if case == "conflict":
        root, _, published, policy, _ = request.getfixturevalue("critical_npm_transition")
        job = root.parent / "conflict"
        _critical_npm_scan(root, published, policy, job)
    else:
        root, _, candidate, _ = request.getfixturevalue("prepared_npm_example")
        db = _changed_npm_advisories(root.parent, case)
        merged = shutil.copytree(candidate, root.parent / "merged")
        job = evaluate_ci._gitlab_job(merged, db, revision="c" * 40, node_version=isolated_tests.NODE_VERSION)
    capsys.readouterr()
    before = snapshot(job)
    brief = job / "sca-brief.json"
    assert read(brief)["scan_exit_code"] == read(job / "summary.json")["exit_code"] == 1
    expected = sca_brief.NEXT_STEPS["resolve_conflict" if case == "conflict" else "inconclusive"]

    def guidance():
        with monkeypatch.context() as context:
            context.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(brief.read_bytes())))
            assert sca_brief.main(["--next-step"]) == 0
            assert capsys.readouterr() == (expected + "\n", "")

    guidance()
    parent = case == "parent"
    answer = dict(focus="review_direct_constraint" if parent else "check_each_instance",
                  evidence_ids=["e1", "e2", "e3"],
                  next_steps=["monitor_fix_hints" if parent else "verify_registry_release"])
    if invented:
        answer["summary"] = "The restriction is effective" if case == "conflict" else "Use 1.1.0"
    calls = _review_transport(monkeypatch, "openai", answer)
    args = [str(job), "1", "openai", "offline-model"]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == (3 if invented else 0)
    logs = capsys.readouterr()
    guidance()
    count = 1 if parent else 2
    packet = dict(scope="dependency_paths_only", includes_code=False, evidence=[
        dict(id="e1", kind="dependency_paths", value=dict(
            instances=count, direct=1, transitive=count - 1, unknown=0, max_depth=count, alternate_parents=False)),
        dict(id="e2", kind="remediation_signals", value=dict(
            fix_hints=int(not parent), inventory_complete=True, lookup_complete=True)),
        dict(id="e3", kind="dependency_limits", value=dict(runtime_verified=False, fix_verified=False)),
    ])
    assert calls == [ci_explain._request("openai", "offline-model", packet, 500)]
    review = read(job / "ai-review.json")
    assert review["scan_exit_code"] == 1 and review["scan_unchanged"] is review["advisory_only"] is True
    entry, = review["entries"]
    if invented:
        assert entry["status"] == "error" and "opinion" not in entry
    else:
        assert "Runtime exposure remains unverified" in entry["opinion"]["summary"]
    text = json.dumps(calls) + json.dumps(review) + (job / "ai-review.html").read_text(encoding="utf-8")
    assert all(value not in text + logs.out + logs.err for value in (
        KEY, "payments", "vendor.invalid", "optional integration", str(root), "package-lock.json", "node_modules",
        "TEST-1", "TEST-PARENT", "pkg:npm", "1.1.0", "1.2.0", "restriction is effective", "c" * 40,
    ))
    after = snapshot(job)
    assert after.keys() - before.keys() == {job / "ai-review.json", job / "ai-review.html"}
    assert all(after[path] == raw for path, raw in before.items())


def test_rejected_release_needs_a_new_hint_and_independent_approval(prepared_npm_example, capsys):
    import hashlib
    from scripts import evaluate_ci, gitlab_sca, isolated_tests
    from tests.test_node_checker_smoke import _archive, _leaf_source

    root, previous, old_candidate, old_approval = prepared_npm_example
    parent, base = root.parent, old_approval[0]
    cache = parent / "archives"
    fresh = _archive(cache, {"name": "leaf", "version": "1.2.0"}, _leaf_source("1.2.0"))
    metadata = write(parent / "expanded.json", [*read(parent / "releases.json"), fresh])
    record, = read(parent / "advisories.json")
    extra = dict(id="TEST-2", affected=[
        dict(package={"ecosystem": "npm", "name": "leaf"}, versions=["1.1.0"]),
    ])
    rejected = write(parent / "rejected.json", [record, extra])
    record["affected"][0]["ranges"][0]["events"][1]["fixed"] = "1.2.0"
    current = write(parent / "current.json", [record, extra])

    def prepare(output, db, approve):
        return gitlab_sca.prepare_candidate(
            root=root, output=output, revision=base, profile="node:test", approval=approve,
            advisories=db, releases=metadata, cache=cache,
        )

    def compare(report, approval, merged, job):
        return gitlab_sca.merged_candidate(
            report, root=root, revision=base, approval=approval, merged=merged, merge_revision="c" * 40,
            job=job, brief_sha256=hashlib.sha256((job / "sca-brief.json").read_bytes()).hexdigest(),
        )

    # The previously approved version now fails a real fresh scan on both paths.
    old_tree = shutil.copytree(old_candidate, parent / "old-tree")
    failed = evaluate_ci._gitlab_job(old_tree, rejected, revision="c" * 40, node_version=isolated_tests.NODE_VERSION)
    assert evaluate_ci._gitlab_report(failed)["scan_exit_code"] == 1
    finding, = read(failed / "findings.json")
    assert finding["cve"] == "TEST-2" and len(finding["component_refs"]) == 2
    assert compare(previous, old_approval, old_tree, failed) == "unknown"

    # Offline metadata is not a registry search. A cached 1.2.0 cannot replace an explicit hint.
    blocked = parent / "blocked"
    assert prepare(blocked, rejected, lambda: pytest.fail("Rejected release requested approval")) is None
    proposal = read(blocked / "project-0001/proposal.json")
    assert proposal["status"] == "blocked" and proposal["reason"] == "candidate_has_findings"
    assert "repair_evidence" not in read(blocked / "summary.json")
    original = snapshot(blocked), snapshot(failed)

    # A separate reference run establishes the expected approval for the revised advisory.
    reference = parent / "reference"
    assert ci.main([str(root), "--offline", "--advisories", str(current), "--npm-releases", str(metadata),
                    "--verify-node", "--npm-archive-cache", str(cache), "-o", str(reference)]) == 0
    capsys.readouterr()
    summary = read(reference / "summary.json")
    assert summary["verification"] == "passed"
    approval = (base, summary["repair_evidence"]["sha256"])
    assert approval != old_approval
    assert prepare(parent / "stale", current, lambda: old_approval) is None
    report = parent / "replacement"
    name, before, after = prepare(report, current, lambda: approval)
    assert read(report / "summary.json") == summary
    packages = json.loads(after)["packages"]
    assert [packages[path]["version"] for path in (
        "node_modules/leaf", "node_modules/wrapper/node_modules/leaf")] == ["1.2.0", "1.2.0"]
    merged = shutil.copytree(root, parent / "replacement-tree")
    ci.apply_updates([(merged / name, before, after)])
    job = evaluate_ci._gitlab_job(merged, current, revision="c" * 40, node_version=isolated_tests.NODE_VERSION)
    assert evaluate_ci._gitlab_report(job)["scan_exit_code"] == 0 and not read(job / "findings.json")
    assert compare(blocked, old_approval, merged, job) == "unknown"
    assert compare(report, old_approval, merged, job) == "unknown"
    assert compare(report, approval, merged, job) == "matched"
    assert (snapshot(blocked), snapshot(failed)) == original


def _fail_candidate_check(monkeypatch):
    from scripts import isolated_tests

    simulate = isolated_tests._invoke
    checks = []

    def regression(command, *args, stdout):
        checks.append(command)
        return 1 if len(checks) == 2 else simulate(command, *args, stdout=stdout)

    monkeypatch.setattr(isolated_tests, "_invoke", regression)


@pytest.mark.parametrize("case", ["confirmed", "lost", "failed", "partial", "revoked", "uncertain", "changed"])
def test_request_draft_rechecks_the_host_before_delivery(tmp_path, monkeypatch, capsys, offline, case):
    from scripts import gitlab_sca
    from tests.test_repair_checks import _builtin

    reference, _, _ = _builtin(tmp_path, "two_copies", monkeypatch)
    root = tmp_path / "project"
    original = snapshot(root), snapshot(tmp_path / "gate")
    base, pin = "a" * 40, "b" * 40
    digest = reference["repair_evidence"]["sha256"]
    approved = (base, digest)
    staged, lookups, requests = [], [], []
    ledger = set()
    if case == "failed":
        _fail_candidate_check(monkeypatch)

    def stage(proposal):
        staged.append(True)
        name, before, after = proposal
        candidate = tmp_path / "staged"
        if not candidate.exists():
            shutil.copytree(root, candidate)
            ci.apply_updates([(candidate / name, before, after)])
        assert (candidate / name).read_bytes() == after
        delta = _example_delta(root, candidate, base, pin)
        if case == "partial":
            delta = delta._replace(complete=False)
        return candidate, pin, delta

    def lookup(identity):
        nonlocal approved
        lookups.append(identity)
        if case == "revoked":
            approved = None
        if case == "changed":
            (tmp_path / "staged/package-lock.json").write_bytes(b"{}")
        if case == "uncertain":
            return None
        return identity in ledger

    def request_once(identity):
        requests.append(identity)
        ledger.add(identity)
        if case == "lost":
            raise TimeoutError("private delivery detail")
        return True

    def attempt(number):
        return gitlab_sca.request_draft(
            root=root, output=tmp_path / f"report-{number}", revision=base, approval=lambda: approved,
            profile="node:test", cache=tmp_path / "archives", advisories=tmp_path / "advisories.json",
            releases=tmp_path / "releases.json", stage=stage, lookup=lookup, request_once=request_once,
        )

    capsys.readouterr()
    identity = (base, pin, digest)
    status = attempt(1)
    if case in ("confirmed", "lost"):
        assert status == ("confirmed" if case == "confirmed" else "unknown")
        assert attempt(2) == "existing"
        assert requests == [identity] and ledger == {identity} and lookups == [identity, identity]
        approved = None
        assert attempt(3) == "refused" and len(lookups) == 2 and len(requests) == 1
    else:
        assert status == ("unknown" if case == "uncertain" else "refused")
        assert not requests and not ledger
        assert lookups == ([] if case in ("failed", "partial") else [identity])
        if case == "failed":
            assert not staged and read(tmp_path / "report-1/summary.json")["verification"] == "failed"
    assert (snapshot(root), snapshot(tmp_path / "gate")) == original
    assert capsys.readouterr() == ("", "")


def test_request_draft_lost_confirmation_is_history_not_current_authority(prepared_npm_example):
    from scripts import gitlab_sca

    root, _, candidate, initial = prepared_npm_example
    parent, pin = root.parent, "b" * 40
    key = (initial[0], pin, initial[1])
    approved = initial
    events, recorded = [], set()

    def stage(proposal):
        name, before, after = proposal
        assert (root / name).read_bytes() == before and (candidate / name).read_bytes() == after
        return candidate, pin, _example_delta(root, candidate, initial[0], pin)

    def request_once(identity):
        events.append(("request", identity))
        recorded.add(identity)
        raise TimeoutError("Confirmation lost after recording the draft")

    def attempt(number, mode):
        def lookup(identity):
            nonlocal approved
            events.append(("lookup", identity))
            if mode == "inconclusive":
                return None
            if mode == "changed":
                approved = (initial[0], "0" * 64)
            return identity in recorded

        return gitlab_sca.request_draft(
            root=root, output=parent / f"attempt-{number}", revision=initial[0], approval=lambda: approved,
            profile="node:test", cache=parent / "archives", advisories=parent / "advisories.json",
            releases=parent / "releases.json", stage=stage, lookup=lookup, request_once=request_once,
        )

    assert attempt(1, "changed") == "refused" and not recorded
    approved = initial
    assert attempt(2, "normal") == "unknown" and recorded == {key}
    assert attempt(3, "inconclusive") == "unknown"
    # The lookup confirms a prior delivery even if the approval changes while it runs.
    assert attempt(4, "changed") == "existing" and approved != initial
    assert attempt(5, "normal") == "refused"
    assert events == [("lookup", key), ("lookup", key), ("request", key), ("lookup", key), ("lookup", key)]


@pytest.mark.parametrize("case", ["existing", "ambiguous", "incomplete", "lost", "verified", "explained",
                                  "failed", "missing_nested", "changed_target"])
def test_request_draft_with_read_only_lookup_and_ledger(prepared_npm_example, monkeypatch, case):
    from functools import partial
    import re
    from scripts import ci_proposals, gitlab_create
    from scripts.gitlab_ledger import CreationRecord, DraftLedger
    from scripts.gitlab_lookup import lookup_draft, lookup_for_request
    from scripts.gitlab_sca import request_draft
    from tests.test_gitlab_lookup import PID, SRC, TGT, _row
    from tests.test_node_checker_smoke import LEAF, NEW

    root, _, candidate, approval = prepared_npm_example
    parent, pin = root.parent, "b" * 40
    expected = (approval[0], pin, approval[1])
    instance = "gitlab.example.invalid"
    approved = gitlab_create.DraftApproval(instance, PID, SRC, TGT, expected)
    target = approval[0]
    database = parent / "example-instance.sqlite"
    DraftLedger.initialize(database)
    empty = database.read_bytes()
    observed = _row(iid=1, sha=pin)
    explain = case in ("explained", "failed", "missing_nested", "changed_target")
    payload = {"source_branch": SRC, "target_branch": TGT, "title": "Draft: Update dependencies with DepReach"}
    if explain:
        payload["description"] = gitlab_create._DESCRIPTION
    write_once = [(instance, f"/projects/{PID}/merge_requests", payload)]
    pages = {
        "existing": [(200, [observed], "")],
        "ambiguous": [(200, [observed], "2"), (200, [_row(iid=2, sha=pin)], "")],
        "incomplete": [(200, [], "2"), (200, [], None)],
    }.get(case, [(200, [], "")])
    reads, requests, deliveries, staged = [], [], [], []
    direct, nested = "npm-instance:node_modules/leaf", f"npm-instance:{LEAF}"
    if case == "failed":
        _fail_candidate_check(monkeypatch)
    if case == "missing_nested":
        load = ci_proposals.load_inventory
        omitted = []

        def incomplete_rescan(*args, **kwargs):
            result = load(*args, **kwargs)
            components = result[0]["components"]
            # Keep the approved lock bytes and the updated direct copy intact.
            item, = (c for c in components if c["bom-ref"] == nested)
            components.remove(item)
            omitted.append(item["purl"])
            return result

        monkeypatch.setattr(ci_proposals, "load_inventory", incomplete_rescan)

    def get_page(path, params):
        reads.append((path, params))
        return pages[params["page"] - 1]

    def stage(proposal):
        nonlocal target
        name, before, after = proposal
        assert (root / name).read_bytes() == before and (candidate / name).read_bytes() == after
        staged.append(pin)
        if case == "changed_target":
            target = "c" * 40
        return candidate, pin, _example_delta(root, candidate, approval[0], pin)

    def create(host, path, fields):
        deliveries.append((host, path, fields.copy()))
        if case == "lost":
            raise TimeoutError("Lost acknowledgement")
        return 201, observed.copy()

    def observe():
        if deliveries != write_once:
            return None
        return CreationRecord(instance, PID, expected, SRC, TGT, 1), _row(iid=1, sha=pin)

    def attempt(number, *, include_description=False):
        ledger = DraftLedger(database, PID)
        lookup = partial(lookup_for_request, approved_identity=expected, ledger=ledger, get_page=get_page,
                         project_id=PID, source_branch=SRC, target_branch=TGT)
        send = partial(gitlab_create.request_once, ledger=ledger, instance=instance, approved=approved,
                       current=lambda: gitlab_create.CurrentRefs(approved, True, pin, target),
                       create=create, observe=observe)
        if include_description:
            send = partial(send, include_description=True)

        def request_once(key):
            requests.append(key)
            return send(key)

        return request_draft(
            root=root, output=parent / f"request-{number}", revision=approval[0],
            approval=lambda: (target, approval[1]), profile="node:test",
            cache=parent / "archives", advisories=parent / "advisories.json",
            releases=parent / "releases.json", stage=stage, lookup=lookup, request_once=request_once,
        )

    result = attempt(1, include_description=explain)
    ledger = DraftLedger(database, PID)
    if case in ("failed", "missing_nested", "changed_target"):
        assert result == "refused" and not reads and not requests and not deliveries
        assert ledger.lookup(expected) is False and database.read_bytes() == empty
        if case == "failed":
            assert not staged and read(parent / "request-1/summary.json")["verification_reasons"] == ["after_failed"]
        elif case == "missing_nested":
            assert omitted == [f"pkg:npm/leaf@{NEW}"] and not staged
        else:
            assert staged == [pin] and target != approval[0]
        return

    assert reads == [(f"/projects/{PID}/merge_requests", dict(scope="all", state="all", source_branch=SRC,
                                                              page=n, per_page=100))
                     for n in range(1, len(pages) + 1)]
    if case not in ("lost", "verified", "explained"):
        assert result == ("existing" if case == "existing" else "unknown")
        assert requests == deliveries == [] and ledger.lookup(expected) is False
        return

    if case in ("verified", "explained"):
        assert result == "confirmed" and ledger.lookup(expected) is True
        confirmed = database.read_bytes()
        assert attempt(2, include_description=not explain) == "existing"
        assert database.read_bytes() == confirmed and len(reads) == 1
        assert staged == [pin, pin] and requests == [expected] and deliveries == write_once
        if explain:
            description = deliveries[0][2]["description"]
            assert "Human review is required." in description
            words = set(re.findall(r"\w+", description.lower()))
            assert words.isdisjoint({TGT, "app", "leaf", "wrapper", "npm", "prompt", "provider",
                                     "openai", "claude", "deepseek"})
            assert all(value not in description for value in (SRC, instance, *expected, str(root), str(candidate),
                                                               "package-lock.json", "node_modules", "/", "\\", "@"))
        for number in (1, 2):
            report = parent / f"request-{number}"
            assert read(report / "summary.json")["repair_evidence"]["sha256"] == approval[1]
            checks = read(report / "verification.json")
            assert checks["before"]["suite_sha256"] == checks["after"]["suite_sha256"]
            assert checks["before"]["tests"] == checks["after"]["tests"] == 2
            folder = report / "project-0001"
            proposal = read(folder / "proposal.json")
            assert proposal["project_tests"] == "passed" and proposal["rescan"]["status"] == "passed"
            inventory = read(folder / "proposed-sbom.json")
            refs = {c["bom-ref"] for c in inventory["components"] if c["purl"] == f"pkg:npm/leaf@{NEW}"}
            assert refs == {direct, nested}
        return

    assert result == "unknown" and ledger.lookup(expected) is None
    assert requests == [expected] and deliveries == write_once
    reserved = database.read_bytes()
    # A reopened ledger sees the reservation even if the remote list is still empty.
    reads.clear()
    assert attempt(2) == "unknown" and not reads
    pages[:] = [(200, [observed], "")]
    scope = dict(source_branch=SRC, target_branch=TGT)
    iid = lookup_draft(get_page, project_id=PID, candidate_sha=pin, **scope)
    assert type(iid) is int and iid == 1
    assert database.read_bytes() == reserved and ledger.lookup(expected) is None
    # The independent creation record comes from the test host, never from a list row.
    creation, _ = observe()
    assert ledger.reconcile(expected, instance=instance, creation=creation, get_page=get_page, **scope) is True
    assert len(reads) == 2
    reads.clear()
    assert attempt(3) == "existing" and not reads
    assert requests == [expected] and deliveries == write_once


def test_request_draft_uses_independent_repository_ledgers(prepared_npm_example):
    from scripts import gitlab_sca

    source, _, staged, approval = prepared_npm_example
    parent, pin = source.parent, "b" * 40
    identity = (approval[0], pin, approval[1])
    authorizations = {"one": approval, "two": None}
    requests, lookups = [], []

    def host(repository):
        directory = parent / repository
        root = shutil.copytree(source, directory / "source")
        candidate = shutil.copytree(staged, directory / "candidate")
        ledger = set()

        def stage(proposal):
            name, before, after = proposal
            assert (root / name).read_bytes() == before and (candidate / name).read_bytes() == after
            return candidate, pin, _example_delta(root, candidate, approval[0], pin)

        def lookup(key):
            lookups.append((repository, key))
            return key in ledger

        def request_once(key):
            requests.append((repository, key))
            ledger.add(key)
            return True

        def attempt(number):
            output = directory / f"report-{number}"
            result = gitlab_sca.request_draft(
                root=root, output=output, revision=approval[0], approval=lambda: authorizations[repository],
                profile="node:test", cache=parent / "archives", advisories=parent / "advisories.json",
                releases=parent / "releases.json", stage=stage, lookup=lookup, request_once=request_once,
            )
            assert read(output / "summary.json")["repair_evidence"]["sha256"] == approval[1]
            return result

        return attempt

    one, two = host("one"), host("two")
    assert one(1) == "confirmed" and two(1) == "refused"
    authorizations.update(one=None, two=approval)
    assert two(2) == "confirmed" and one(2) == "refused"
    authorizations["one"] = approval
    assert one(3) == two(3) == "existing"
    # The repository comes from the authenticated host, never from repair bytes or callback data.
    assert requests == [("one", identity), ("two", identity)]
    assert lookups == requests * 2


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


@pytest.mark.parametrize("reply", ["review", "unsafe", "timeout"])
def test_gitlab_advice_preserves_rejected_target_and_block(tmp_path, monkeypatch, capsys, offline, reply):
    import requests
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY
    from tests.test_sca_brief import _stdin, _target_scan

    root, job = _target_scan(tmp_path, "same")
    assert sca_brief.main([str(job), "--calls-root", str(root), "--calls-revision", "a" * 40]) == 0
    before = snapshot(job)
    capsys.readouterr()
    answer = dict(focus="review_direct_constraint", evidence_ids=["e1", "e2", "e3"],
                  next_steps=["verify_registry_release"])
    if reply == "unsafe":
        answer["summary"] = "Version 1.1.0 is safe"
    elif reply == "timeout":
        answer = requests.Timeout("Private provider failure")
    calls = _review_transport(monkeypatch, "openai", answer)
    args = [str(job), "1", "openai", "offline-model"]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == (0 if reply == "review" else 3)
    logs = capsys.readouterr()
    # Only the first finding is reviewed. Its raw OSV hint does not certify the other installed version.
    packet = dict(scope="dependency_paths_only", includes_code=False, evidence=[
        dict(id="e1", kind="dependency_paths", value=dict(
            instances=1, direct=1, transitive=0, unknown=0, max_depth=1, alternate_parents=False)),
        dict(id="e2", kind="remediation_signals", value=dict(
            fix_hints=1, inventory_complete=True, lookup_complete=True)),
        dict(id="e3", kind="dependency_limits", value=dict(runtime_verified=False, fix_verified=False)),
    ])
    assert calls == [ci_explain._request("openai", "offline-model", packet, 500)]
    review = read(job / "ai-review.json")
    assert review["review_coverage"]["finding_installations"] == 2
    assert review["review_coverage"]["usable_installations"] == int(reply == "review")
    entry, = review["entries"]
    if reply == "review":
        assert "Suggested releases still need verification" in entry["opinion"]["summary"]
    else:
        assert entry["status"] == "error" and "opinion" not in entry
    text = json.dumps(calls) + json.dumps(review) + (job / "ai-review.html").read_text(encoding="utf-8")
    assert all(value not in text + logs.out + logs.err for value in (
        KEY, "1.1.0", "Private provider failure", "review_affected_target", "candidate_has_findings",
        "app.js", "require('leaf')", "TEST-1", "CVE-2000-0001", "node_modules", "pkg:npm", "a" * 40,
    ))
    brief = read(job / "sca-brief.json")
    source, = [e for e in brief["entries"] if e["purl"] == "pkg:npm/leaf@1.0.0"]
    assert source["action"] == "review_affected_target" and source["candidate_version"] is None
    assert brief["policy_triggered"] and brief["scan_exit_code"] == review["scan_exit_code"] == 1
    assert _stdin(monkeypatch, capsys, (job / "sca-brief.json").read_bytes()) == (
        0, sca_brief.NEXT_STEPS["review_affected_target"] + "\n")
    after = snapshot(job)
    assert after.keys() - before.keys() == {job / "ai-review.json", job / "ai-review.html"}
    assert all(after[path] == raw for path, raw in before.items())


@pytest.mark.parametrize("case", ["minimum", "listing", "typed", "stale"])
def test_gitlab_go_site_needs_supplied_review_and_matching_source(tmp_path, capsys, monkeypatch, offline, case):
    from tests.test_sca_brief import _go_direct_capture
    from tests.test_ci_go_list import _CODEC

    capture = _go_direct_capture(tmp_path, "v1.2.4")
    root = Path(capture[0])
    if case == "minimum":
        (root / "go-deps.json").unlink()
        (root / "go.mod").write_bytes(b"module example.org/application\n\ngo 1.22\n\nrequire example.org/leaf v1.2.3\n")
    workflow, _ = preview(root, capsys, *SCA, "--application-calls")
    script, = workflow["depreach-sca"]["script"]
    assert "--go-calls" not in script and "--go-reviewed-targets" not in script
    assert 'DEPREACH_CALLS_ROOT="$CI_PROJECT_DIR"' in script and 'scripts.sca_brief "$report"' in script
    args = _scan_args(script, root)
    # Only the two dedicated scans receive the pre-existing external review inputs.
    reviewed = case in ("typed", "stale")
    extra = capture[4:8] if reviewed else []
    assert args[-2:] == ["--fail-on", "critical"]
    assert ci.main([*args, "--offline", "--advisories", capture[3], *extra]) == 0
    job = Path(args[2])
    before = snapshot(job)
    if case == "stale":
        (root / "main.go").write_bytes(b"package main\nfunc main() {}\n")
    monkeypatch.setenv("DEPREACH_CALLS_ROOT", str(root))
    monkeypatch.setenv("DEPREACH_CALLS_REVISION", "a" * 40)
    assert sca_brief.main([str(job)]) == 0
    assert all(path.read_bytes() == raw for path, raw in before.items())
    brief = read(job / "sca-brief.json")
    sca_brief._validate_decision(brief)
    item, = brief["entries"]
    version = "v1.2.3" if case == "minimum" else "v1.2.4"
    assert item["purl"] == "pkg:golang/example.org/leaf@" + version
    assert item["status"] == ("reachable" if reviewed else "unsupported")
    assert item["is_reachable"] is (True if reviewed else None)
    assert item["severity"] == "HIGH" and item["runtime_proven"] is False
    assert brief["scan_exit_code"] == 0 and not brief["policy_triggered"]
    expected = {"typed": "package_call", "stale": "unknown"}.get(case, "unsupported")
    assert item["application"]["kind"] == expected
    assert [s["package"] for s in item["application"]["sites"]] == ([_CODEC] if case == "typed" else [])
    assert ("main.go:4" in (job / "sca-brief.html").read_text(encoding="utf-8")) is (case == "typed")
    assert brief["counts"]["package_call"] == int(case == "typed")


def _python_draft_case(tmp_path, monkeypatch, case="direct", *, fail=False):
    """Use inert wheel bytes and a simulated checker. Never execute a target or install a package."""
    from scripts import isolated_tests
    from tests.test_ci import repo
    from tests.test_ci_python_profile import _setup

    root = repo.__wrapped__(tmp_path)
    cache = _setup(root)
    file = root / "requirements.txt"
    file.write_bytes(b"demo==1.2.0\n")
    if case == "direct":
        (root / "requirements.in").write_bytes(b"demo>=1\n")
    elif case == "constraint":
        file.write_bytes(b"-c constraints.txt\n")
        (root / "constraints.txt").write_bytes(b"demo==1.2.0\n")
    elif case == "duplicate":
        file.write_bytes(b"demo==1.2.0\nDemo==1.2.0\n")
    calls = []

    def invoke(args, *_, stdout):
        assert args[:2] == ["mock-docker", "run"] and args[-1] == "unittest"
        calls.append("check")
        if fail and len(calls) % 2 == 0:
            return 1
        stdout.write(json.dumps(dict(tests=2, suite_sha256="b" * 64)).encode())
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "mock-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    return dict(root=root, output=tmp_path / "report", revision="a" * 40, advisories=tmp_path / "db.json",
                releases=tmp_path / "releases.json", cache=cache, profile="unittest"), calls


@pytest.mark.parametrize("case", ["direct", "flat", "constraint", "duplicate"])
def test_python_draft_distinguishes_a_passed_comparison_from_complete_coverage(tmp_path, monkeypatch, offline, case):
    from scripts import gitlab_sca

    args, checks = _python_draft_case(tmp_path, monkeypatch, case)
    root, output = args["root"], args["output"]
    original = snapshot(root)

    def unexpected(*_):
        pytest.fail("Incomplete evidence cannot reach staging or delivery")

    # Only the resolved single root can be presented for independent approval.
    approve = (lambda: None) if case == "direct" else unexpected
    assert gitlab_sca.request_draft(**args, approval=approve, stage=unexpected,
                                    lookup=unexpected, request_once=unexpected) == "refused"
    assert snapshot(root) == original
    summary = read(output / "summary.json")
    project, = summary["projects"]
    assert summary["coverage"] == "partial" and not summary["applied"]
    if case in ("constraint", "duplicate"):
        assert not checks and "verification" not in summary
        assert project["update"] == ("blocked" if case == "duplicate" else "incomplete_inputs")
        return
    assert checks == ["check", "check"] and summary["verification"] == "passed"
    assert project["inventory_reasons"] == ["transitive_closure_not_established"]
    assert project["completeness"] == "partial" and project["instances"] == 1
    proposal = read(output / "project-0001/proposal.json")
    rescan = proposal["rescan"]
    assert proposal["verification"] == "verified_wheels" and proposal["apply_eligible"] is True
    assert rescan["status"] == "passed" and not rescan["remaining"] and rescan["completeness"] == "partial"
    if case == "direct":
        assert project["pin_graph"] == rescan["pin_graph"] == dict(
            status="resolved", reasons=[], pins=1, roots=1, reachable=1, metadata_checked=1, edges=1)
    else:
        assert "pin_graph" not in project and "pin_graph" not in rescan
    approval = (args["revision"], summary["repair_evidence"]["sha256"])
    assert gitlab_sca.draft_prerequisites(output, root=root, revision=args["revision"], approval=approval) == dict(
        binding="confirmed", scope="confirmed", inputs="confirmed", comparison="passed", rescan="unknown")


def _approved_python_run(tmp_path, monkeypatch):
    from scripts import gitlab_sca
    from hashlib import sha256

    args, checks = _python_draft_case(tmp_path, monkeypatch)
    before, after = b"demo==1.2.0\n", b"demo==1.3.0\n"
    assert gitlab_sca.prepare_candidate(**args, approval=lambda: None) is None
    prior = read(args["output"] / "summary.json")
    approval = gitlab_sca.PythonApproval(args["revision"], prior["repair_evidence"]["sha256"],
                                         sha256(before).hexdigest(), sha256(after).hexdigest(), args["advisories"])
    return args, checks, approval, ("requirements.txt", before, after)


def test_one_exact_python_root_requires_independent_pin_approval(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    args, checks, approval, expected = _approved_python_run(tmp_path, monkeypatch)
    root = args["root"]
    original = snapshot(root)
    args["output"] = tmp_path / "approved"
    assert gitlab_sca.prepare_candidate(**args, approval=lambda: approval) == expected
    assert checks == ["check"] * 4 and snapshot(root) == original
    report = args["output"]
    assert read(report / "summary.json")["coverage"] == "partial"
    proposals = ((root / expected[0], *expected[1:]),)

    def select(current):
        return gitlab_sca.select_proposal(report, root=root, revision=args["revision"],
                                          approval=current, proposals=proposals)

    assert select(approval) == expected
    for invalid in (approval[:2], approval._replace(before_sha256="b" * 64), approval._replace(after_sha256="f" * 64),
                    approval._replace(receipt_sha256="a" * 64), approval._replace(revision="d" * 40),
                    approval._replace(advisories=root / "requirements.in")):
        assert select(invalid) is None
    (root / "extra.py").write_bytes(b"# changed since verification\n")
    assert select(approval) is None
    (root / "extra.py").unlink()
    assert select(approval) == expected
    from scripts.ci_data import Advisories
    lookup = Advisories.lookup
    for result in (([], ["incomplete"]), ([{"cve": "OTHER"}], [])):
        seen = []

        def observe(provider, purl):
            seen.append(purl)
            return result if purl.endswith("@1.3.0") else lookup(provider, purl)

        with monkeypatch.context() as context:
            context.setattr(Advisories, "lookup", observe)
            assert select(approval) is None
        assert seen == ["pkg:pypi/demo@1.2.0", "pkg:pypi/demo@1.3.0"]
    write(args["advisories"], [advisory(fix="1.4.0")])
    assert select(approval) is None


def _python_stage(root, candidate, proposal):
    """An independent synthetic host owns the export and supplies the full comparison."""
    from hashlib import sha256
    name, before, after = proposal
    assert name == "requirements.txt" and before == (root / name).read_bytes()
    shutil.copytree(root, candidate)
    (candidate / name).write_bytes(after)
    delta = _host_delta(name, sha256((root / name).read_bytes()).hexdigest(),
                        sha256((candidate / name).read_bytes()).hexdigest())
    return candidate, delta.candidate_revision, delta


@pytest.mark.parametrize("case", ["exact", "unrelated", "second_copy", "stale", "partial_delta", "approval",
                                  "excluded", "wrong_hash", "after_lookup"])
def test_python_draft_rechecks_each_export_and_host_delta(tmp_path, monkeypatch, offline, case):
    from scripts import gitlab_sca

    args, _, approval, expected = _approved_python_run(tmp_path, monkeypatch)
    root, candidate = args["root"], tmp_path / "candidate"
    original = snapshot(root)
    args["output"] = tmp_path / "attempt"
    events = []
    current = approval

    def stage(proposal):
        nonlocal current
        assert proposal == expected
        events.append("stage")
        _, pin, delta = _python_stage(root, candidate, proposal)
        if case == "unrelated":
            (candidate / "other.py").write_bytes(b"# outside the approved change\n")
        elif case == "second_copy":
            sibling = candidate / "other"
            sibling.mkdir()
            (sibling / "requirements.txt").write_bytes(expected[1])
        elif case == "stale":
            (candidate / "requirements.txt").write_bytes(expected[1])
        elif case == "excluded":
            (candidate / ".hidden").write_bytes(b"not compared by checker")
        elif case == "partial_delta":
            delta = delta._replace(complete=False)
        elif case == "wrong_hash":
            delta = delta._replace(changes=(delta.changes[0]._replace(after_sha256="0" * 64),))
        elif case == "approval":
            current = approval._replace(after_sha256="f" * 64)
        return candidate, pin, delta

    def lookup(key):
        events.append("lookup")
        assert key == (approval.revision, "b" * 40, approval.receipt_sha256)
        if case == "after_lookup":
            (candidate / "tests.py").write_bytes(b"# changed before delivery\n")
        return False

    def request_once(key):
        events.append("request")
        assert key == (approval.revision, "b" * 40, approval.receipt_sha256)
        return True

    result = gitlab_sca.request_draft(**args, approval=lambda: current, stage=stage, lookup=lookup,
                                      request_once=request_once)
    assert result == ("confirmed" if case == "exact" else "refused")
    assert events == (["stage", "lookup", "request"] if case == "exact" else
                      ["stage", "lookup"] if case == "after_lookup" else ["stage"])
    assert snapshot(root) == original


def test_python_repair_walkthrough(tmp_path, monkeypatch, capsys, offline):
    """Simulate a repository-scoped ledger and checker, using real local repair and retry checks."""
    from scripts import gitlab_sca, isolated_tests

    args, checks, approval, expected = _approved_python_run(tmp_path, monkeypatch)
    root = args["root"]
    original = snapshot(root)
    capsys.readouterr()
    workflow, _ = preview(root, capsys, *SCA)
    assert set(workflow) == {"depreach-sca"}
    script, = workflow["depreach-sca"]["script"]
    assert "-m depreach ci " in script
    assert not any(token in script for token in ("--apply", "--verify-python", "gitlab_sca", "draft", "pip install"))
    staged, lookups, requests = [], [], []

    def stage(proposal):
        assert proposal == expected
        if not staged:
            staged.append(_python_stage(root, tmp_path / "candidate", proposal))
        return staged[0]

    def lookup(key):
        lookups.append(key)
        return key in requests

    def send(key):
        requests.append(key)
        return True

    def attempt(name, authorized):
        report = tmp_path / name
        result = gitlab_sca.request_draft(**dict(args, output=report), approval=lambda: authorized,
                                          stage=stage, lookup=lookup, request_once=send)
        summary = read(report / "summary.json")
        assert snapshot(root) == original and not summary["applied"]
        return result, summary

    invoke = isolated_tests._invoke

    def regression(*args, **kwargs):
        status = invoke(*args, **kwargs)
        return 1 if len(checks) % 2 == 0 else status

    with monkeypatch.context() as context:
        context.setattr(isolated_tests, "_invoke", regression)
        result, failed = attempt("failed", approval)
    assert result == "refused" and failed["exit_code"] == 3 and failed["verification_reasons"] == ["after_failed"]
    failed_digest = failed["repair_evidence"]["sha256"]
    assert failed_digest != approval.receipt_sha256
    result, passed = attempt("wrong-receipt", approval._replace(receipt_sha256=failed_digest))
    assert result == "refused" and passed["verification"] == "passed"
    assert not staged and not lookups and not requests

    for name, outcome in (("approved", "confirmed"), ("retry", "existing")):
        result, report = attempt(name, approval)
        assert result == outcome and report["exit_code"] == 0 and report["coverage"] == "partial"
        assert report["repair_evidence"]["sha256"] == approval.receipt_sha256
    key = (approval.revision, staged[0][1], approval.receipt_sha256)
    assert checks == ["check"] * 10 and lookups == [key, key] and requests == [key]


@pytest.mark.parametrize("verified", [True, False], ids=["confirmed", "unverified"])
def test_python_repair_walkthrough_with_durable_delivery(tmp_path, monkeypatch, offline, verified):
    from functools import partial
    from scripts.gitlab_create import CurrentRefs, DraftApproval, request_once
    from scripts.gitlab_ledger import CreationRecord, DraftLedger
    from scripts.gitlab_lookup import lookup_for_request
    from scripts.gitlab_sca import request_draft
    from tests.test_gitlab_lookup import PID, SRC, TGT, _row

    args, checks, approval, expected = _approved_python_run(tmp_path, monkeypatch)
    root = args["root"]
    original = snapshot(root)
    instance, pin = "gitlab.example.invalid", "b" * 40
    identity = (approval.revision, pin, approval.receipt_sha256)
    database = tmp_path / "drafts.sqlite"
    DraftLedger.initialize(database)
    path = f"/projects/{PID}/merge_requests"
    events, drafts = [], []

    def get_page(endpoint, params):
        events.append(("lookup", endpoint, params))
        return 200, drafts.copy(), ""

    def create(host, endpoint, fields):
        events.append(("create", host, endpoint, fields, DraftLedger(database, PID).lookup(identity)))
        drafts.append(_row(iid=len(drafts) + 1, sha=pin))
        return 201, drafts[-1].copy()

    def observe():
        events.append("observe")
        if not verified:
            return None
        # The synthetic host correlates the creation independently of the 201 response.
        return CreationRecord(instance, PID, identity, SRC, TGT, 1), drafts[0].copy()

    def attempt(name, authorized):
        # Reopen the same database and rebuild the host bindings on every attempt.
        ledger = DraftLedger(database, PID)
        approved = DraftApproval(instance, PID, SRC, TGT, identity)

        def current():
            events.append("refs")
            return CurrentRefs(approved, authorized == approval, pin, approval.revision)

        def stage(proposal):
            assert proposal == expected
            events.append(("stage", name))
            return _python_stage(root, tmp_path / f"export-{name}", proposal)

        lookup = partial(lookup_for_request, approved_identity=identity, ledger=ledger, get_page=get_page,
                         project_id=PID, source_branch=SRC, target_branch=TGT)
        send = partial(request_once, ledger=ledger, instance=instance, approved=approved,
                       current=current, create=create, observe=observe)
        report = tmp_path / name
        result = request_draft(**dict(args, output=report), approval=lambda: authorized,
                               stage=stage, lookup=lookup, request_once=send)
        summary = read(report / "summary.json")
        assert summary["repair_evidence"]["sha256"] == approval.receipt_sha256
        assert summary["verification"] == "passed" and summary["coverage"] == "partial"
        assert not summary["applied"] and snapshot(root) == original
        return result

    assert DraftLedger(database, PID).lookup(identity) is False
    assert attempt("approved", approval) == ("confirmed" if verified else "unknown")
    history = True if verified else None
    assert DraftLedger(database, PID).lookup(identity) is history
    assert attempt("revoked", None) == "refused"
    assert attempt("retry", approval) == ("existing" if verified else "unknown")
    assert DraftLedger(database, PID).lookup(identity) is history
    assert checks == ["check"] * 8 and drafts == [_row(iid=1, sha=pin)]
    assert events == [
        ("stage", "approved"),
        ("lookup", path, dict(scope="all", state="all", source_branch=SRC, page=1, per_page=100)),
        "refs",
        ("create", instance, path, dict(source_branch=SRC, target_branch=TGT,
                                         title="Draft: Update dependencies with DepReach"), None),
        "observe", "refs", ("stage", "retry"),
    ]


def _python_merge_inputs(tmp_path, monkeypatch):
    from scripts import evaluate_ci, gitlab_sca

    args, checks, approval, expected = _approved_python_run(tmp_path, monkeypatch)
    root = args["root"]
    report = tmp_path / "approved"
    proposal = gitlab_sca.prepare_candidate(**dict(args, output=report), approval=lambda: approval)
    assert proposal == expected
    staged, pin, delta = _python_stage(root, tmp_path / "staged", proposal)
    assert gitlab_sca.candidate_delta(report, root=root, revision=args["revision"], approval=approval,
                                      candidate=staged, candidate_revision=pin, delta=delta) == "matched"
    assert read(report / "summary.json")["python_version"] == "3.11"
    monkeypatch.setitem(evaluate_ci._TARGET, "python-version", "3.11")
    return args, checks, approval, report, staged


def test_python_merge_job_binds_the_pin_but_cannot_distinguish_stale_wheels(tmp_path, monkeypatch, offline):
    from hashlib import sha256
    from scripts import checked_wheels, ci_data, evaluate_ci, gitlab_sca

    args, checks, approval, report, staged = _python_merge_inputs(tmp_path, monkeypatch)
    original = snapshot(args["root"]), snapshot(report), snapshot(staged)
    lookup = ci_data.Releases(snapshot=args["releases"]).lookup
    approved = read(report / "verification.json")["wheel_preparation"]["after"]
    stale = tmp_path / "stale-cache"
    stale.mkdir()
    shutil.copy(next(args["cache"].glob("demo-1.2.0-*.whl")), stale)
    digests = {}
    for case in ("clean", "stale", "extra"):
        revision = "d" * 40 if case == "extra" else "c" * 40
        merged = shutil.copytree(staged, tmp_path / case)
        if case == "extra":
            (merged / "service").mkdir()
            (merged / "service/requirements.txt").write_bytes(b"demo>=1\n")
        pin = (merged / "requirements.txt").read_bytes()
        # Independent control. The generated job does not consult the host's wheelhouse.
        wheels = checked_wheels.prepare_wheels(
            (args["root"] / "requirements.txt").read_bytes(), pin, tmp_path / (case + "-wheels"),
            lookup_release=lookup, wheelhouse=stale if case == "stale" else args["cache"], download=False)
        if case == "stale":
            assert wheels["status"] == "blocked" and wheels["after"] != approved
        else:
            assert wheels["status"] == "prepared" and wheels["after"] == approved

        export = shutil.copytree(merged, tmp_path / (case + "-job"))
        job = evaluate_ci._gitlab_job(export, args["advisories"], revision=revision)
        digest = sha256((job / "sca-brief.json").read_bytes()).hexdigest()
        digests[case] = digest
        brief = evaluate_ci._gitlab_report(job)
        assert brief["application_calls"]["workflow_revision"] == revision
        summary = read(job / "summary.json")
        assert summary["exit_code"] == 0 and not summary["findings"] and summary["coverage"] == "partial"
        assert summary["python_version"] == "3.11" and "verified_inputs" not in summary
        assert not (job / "verification.json").exists()
        project, *others = summary["projects"]
        assert project["input_sha256"] == approval.after_sha256 == sha256(pin).hexdigest()
        assert project["manifest_sha256"] == sha256((merged / "requirements.in").read_bytes()).hexdigest()
        assert project["packages"] == ["pkg:pypi/demo@1.3.0"] and project["versions_checked"] == 1
        assert project["pin_graph"]["metadata_checked"] == 0
        if case == "extra":
            extra, = others
            assert extra["instances"] == 0 and "unresolved_requirement" in extra["inventory_reasons"]
        else:
            assert not others
        assert gitlab_sca.merged_candidate(
            report, root=args["root"], revision=approval.revision, approval=approval, merged=merged,
            merge_revision=revision, job=job, brief_sha256=digest) == "unknown"
    assert digests["clean"] == digests["stale"]
    assert checks == ["check"] * 4
    assert (snapshot(args["root"]), snapshot(report), snapshot(staged)) == original


def test_python_merge_job_without_proposal_has_no_fresh_checker_receipt(tmp_path, monkeypatch, offline):
    """Even explicit checker options only compare proposals. Never reuse draft evidence as a merge run."""
    from hashlib import sha256
    from scripts import checked_wheels, ci_data, evaluate_ci, gitlab_sca

    args, checks, approval, report, staged = _python_merge_inputs(tmp_path, monkeypatch)
    merged = shutil.copytree(staged, tmp_path / "merged")
    revision = "c" * 40
    original = snapshot(merged), snapshot(report)
    digests = []
    for case in ("approved", "substituted"):
        wheels = shutil.copytree(args["cache"], tmp_path / (case + "-cache"))
        if case == "substituted":
            next(wheels.glob("demo-1.3.0-*.whl")).write_bytes(next(wheels.glob("demo-1.2.0-*.whl")).read_bytes())
        control = checked_wheels.prepare_wheels(
            (args["root"] / "requirements.txt").read_bytes(), (merged / "requirements.txt").read_bytes(),
            tmp_path / (case + "-selection"), lookup_release=ci_data.Releases(snapshot=args["releases"]).lookup,
            wheelhouse=wheels, download=False)
        assert control["status"] == ("prepared" if case == "approved" else "blocked")

        job = tmp_path / (case + "-job")
        assert ci.main([str(merged), "--offline", "--advisories", str(args["advisories"]),
                        "--releases", str(args["releases"]), "--verify-python", "unittest",
                        "--wheelhouse", str(wheels), "--fail-on", "any", "--output", str(job)]) == 0
        assert sca_brief.main([str(job), "--calls-root", str(merged), "--calls-revision", revision]) == 0
        assert evaluate_ci._gitlab_report(job)["application_calls"]["workflow_revision"] == revision
        summary = read(job / "summary.json")
        project, = summary["projects"]
        assert project["input_sha256"] == approval.after_sha256 and project["update"] == "no_changes"
        assert project["pin_graph"]["status"] == "resolved" and project["pin_graph"]["metadata_checked"] == 1
        assert summary["coverage"] == "partial" and summary["python_version"] == "3.11"
        assert not {"verified_inputs", "python_checks", "verification"} & summary.keys()
        assert not (job / "verification.json").exists() and checks == ["check"] * 4
        digest = sha256((job / "sca-brief.json").read_bytes()).hexdigest()
        digests.append(digest)
        assert gitlab_sca.merged_candidate(
            report, root=args["root"], revision=approval.revision, approval=approval, merged=merged,
            merge_revision=revision, job=job, brief_sha256=digest) == "unknown"
    assert digests[0] == digests[1]
    assert (snapshot(merged), snapshot(report)) == original


def _late_critical_review(tmp_path, monkeypatch, earlier_pins):
    from tests.test_ci_python_review import _args, project

    root = project.__wrapped__(tmp_path, monkeypatch)
    database = tmp_path / "db.json"
    critical, = read(database)
    critical["database_specific"]["severity"] = "CRITICAL"
    critical["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    records, pins = [], []
    for index in range(earlier_pins or 1):
        name = f"dep{index:03d}" if earlier_pins else "inner"
        low = dict(advisory(name=name), id=f"LOW-{index:03d}", aliases=[f"CVE-2000-{index + 1000}"])
        low["database_specific"]["severity"] = "LOW"
        records.append(low)
        pins.append(f"{name}==1.0.0\n")
    if earlier_pins:
        (root / "requirements-extra.txt").write_bytes("".join(pins).encode())
    write(database, [*records, critical])
    report = tmp_path / "report"
    assert ci.main(_args(root, report, threshold="critical")) == 1
    assert sca_brief.main([str(report)]) == 0
    return report


@pytest.mark.parametrize("earlier", [0, 1, 100], ids=["same-purl", "other-project", "cutoff"])
def test_gitlab_review_defaults_to_report_order_even_when_critical_path_ranks_first(
        tmp_path, monkeypatch, offline, earlier):
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY

    report = _late_critical_review(tmp_path, monkeypatch, earlier)
    before = snapshot(report)
    brief = read(report / "sca-brief.json")
    sca_brief._validate_decision(brief)
    top = brief["entries"][0]
    assert (top["project_index"], top["finding_index"]) == ((2, 1) if earlier else (1, 2))
    assert top["severity"] == "CRITICAL" and top["status"] == "reviewed_static_path"
    assert top["candidate_version"] is None and not top["runtime_proven"]
    assert brief["counts"]["critical_with_path"] == 1 and brief["omitted"] == int(earlier == 100)
    first, *_, last = read(report / "findings.json")
    assert sca_brief.watch.severity(first) == "LOW"
    assert first["cve"] == "CVE-2000-1000" and last["cve"] == top["advisory"]
    assert (first["purl"] == last["purl"]) is (earlier == 0)
    assert first["osv_fix_versions"] and not last["osv_fix_versions"]

    answer = dict(focus="verify_registry_release", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    calls = _review_transport(monkeypatch, "deepseek", answer)
    assert gitlab_sca._review_dependencies([str(report), "1", "deepseek", "example-model"],
                                           io.BytesIO((KEY + "\n").encode())) == 0
    data = read(report / "ai-review.json")
    entry, = data["entries"]
    assert len(calls) == 1 and entry["project_index"] == entry["finding_index"] == 1
    assert entry["status"] == "completed" and entry["evidence"][1]["value"]["fix_hints"] == 1
    assert data["review_coverage"]["skipped"] == max(1, earlier)
    assert data["scan_exit_code"] == brief["scan_exit_code"] == 1
    assert all(path.read_bytes() == raw for path, raw in before.items())


def _pin_review_brief(monkeypatch, report):
    from hashlib import sha256
    monkeypatch.setenv("DEPREACH_AI_BRIEF_SHA256", sha256((report / "sca-brief.json").read_bytes()).hexdigest())


@pytest.mark.parametrize("earlier", [0, 1, 100])
def test_gitlab_priority_review_selects_the_validated_finding(tmp_path, monkeypatch, offline, earlier):
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY

    report = _late_critical_review(tmp_path, monkeypatch, earlier)
    before = snapshot(report)
    _pin_review_brief(monkeypatch, report)
    answer = dict(focus="monitor_fix_hints", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    calls = _review_transport(monkeypatch, "deepseek", answer)
    args = [str(report), "1", "deepseek", "example-model", "--prioritize-brief"]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == 0
    data = read(report / "ai-review.json")
    top = read(report / "sca-brief.json")["entries"][0]
    entry, = data["entries"]
    assert (entry["project_index"], entry["finding_index"]) == (top["project_index"], top["finding_index"])
    assert entry["status"] == "completed" and entry["evidence"][1]["value"]["fix_hints"] == 0
    assert len(calls) == 1 and data["review_coverage"]["skipped"] == max(1, earlier)
    assert data["scan_exit_code"] == 1 and data["advisory_only"] and not data["includes_code"]
    assert all(path.read_bytes() == raw for path, raw in before.items())


@pytest.mark.parametrize("damage", [
    "reversed", "fake", "revision", "scope", "project", "missing", "extra", "files",
    "gaps", "kind", "sites", "line", "count", "wrong_position",
])
def test_priority_calls_reject_repinned_invalid_metadata_before_provider(tmp_path, monkeypatch, offline, damage):
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY

    report = _late_critical_review(tmp_path, monkeypatch, 1)
    path = report / "sca-brief.json"
    if damage != "fake":
        for name in ("sca-brief.json", "sca-brief.md"):
            (report / name).unlink()
        assert sca_brief.main([str(report), "--calls-root", str(tmp_path / "checkout"),
                               "--calls-revision", "a" * 40]) == 0
    brief = read(path)
    first, second = brief["entries"]
    assert (first["severity"], second["severity"]) == ("CRITICAL", "LOW")
    calls = brief.setdefault("application_calls", {"workflow_revision": True})
    if damage == "reversed":
        brief["entries"].reverse()
    elif damage == "revision":
        calls["workflow_revision"] = True
    elif damage == "scope":
        calls["scope"] = "other"
    elif damage == "project":
        calls["projects"][0]["project_index"] = True
    elif damage == "missing":
        calls["projects"].pop()
    elif damage == "extra":
        calls["projects"].append(calls["projects"][0])
    elif damage == "files":
        calls["projects"][0]["files"] = False
    elif damage == "gaps":
        del calls["projects"][0]["gaps"]
    elif damage == "kind":
        first["application"]["kind"] = "invented"
    elif damage == "sites":
        del first["application"]["sites"]
    elif damage == "line":
        first["application"] = dict(kind="package_call", sites=[dict(
            file="app.py", package="inner", symbol="inner.run", source_sha256="b" * 64, line=True)])
        brief["counts"]["package_call"] = 1
    elif damage == "count":
        brief["counts"]["parent_call"] = True
    elif damage == "wrong_position":
        second["finding_index"] = True
    write(path, brief)
    _pin_review_brief(monkeypatch, report)
    sent = _review_transport(monkeypatch, "deepseek", {})
    args = [str(report), "1", "deepseek", "example-model", "--prioritize-brief"]
    with pytest.raises(ValueError):
        gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode()))
    assert not sent and not list(report.glob("ai-review.*"))


@pytest.mark.parametrize("damage", ["project", "finding", "ref", "advisory", "digest", "order", "duplicate",
                                    "rollup", "during_selection", "during_request"])
def test_gitlab_priority_review_rejects_stale_or_ambiguous_evidence(tmp_path, monkeypatch, offline, damage):
    from scripts import dependency_explain, gitlab_sca
    from tests.test_ci_explain import KEY

    report = _late_critical_review(tmp_path, monkeypatch, 1)
    _pin_review_brief(monkeypatch, report)
    path = report / "sca-brief.json"
    brief = read(path)
    top, second = brief["entries"]
    answer = dict(focus="monitor_fix_hints", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    calls = _review_transport(monkeypatch, "deepseek", answer)
    if damage in ("during_selection", "during_request"):
        module, name = (dependency_explain, "packets") if damage == "during_selection" else (ci_explain, "_ask")
        original = getattr(module, name)

        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            write(path, {})
            return result

        monkeypatch.setattr(module, name, changed)
    elif damage == "rollup":
        write(report / "findings.json", [])
    else:
        if damage == "project":
            top["project_index"] = 1
        elif damage == "finding":
            top["finding_index"] = True
        elif damage == "ref":
            top["component_ref"] = second["component_ref"]
        elif damage == "advisory":
            top["advisory"] = second["advisory"]
        elif damage == "digest":
            brief["summary_sha256"] = "0" * 64
        elif damage == "order":
            brief["entries"].reverse()
        else:
            brief["entries"][1] = top
        write(path, brief)
        if damage != "digest":
            _pin_review_brief(monkeypatch, report)  # Even a supplied digest cannot replace the scan comparison.
    args = [str(report), "1", "deepseek", "example-model", "--prioritize-brief"]
    with pytest.raises(ValueError):
        gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode()))
    assert len(calls) == int(damage == "during_request") and not list(report.glob("ai-review.*"))
    assert read(report / "summary.json")["exit_code"] == 1


@pytest.mark.parametrize("case", ["ok", "timeout", "missing", "denied", "unbound"])
@pytest.mark.parametrize("provider", ["deepseek", "openai", "claude"])
def test_generated_gitlab_priority_review(tmp_path, capsys, monkeypatch, offline, provider, case):
    import requests
    from scripts import gitlab_sca
    from tests.test_ai_dependencies import _anonymous
    from tests.test_auto_evidence import _require_node_grammars
    from tests.test_ci_explain import KEY

    _require_node_grammars()
    root = tmp_path / "checkout"
    root.mkdir()
    npm_project(root / "private-a")
    npm_project(root / "private-b", nested=True)
    (root / "private-b/app.js").write_bytes(b'import demo from "demo"; demo.run("private-source");\n')
    db = write(tmp_path / "db.json", [
        {"id": f"TEST-{index:03d}", "database_specific": {"severity": "CRITICAL" if index == 33 else "LOW"},
         "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]}
        for index in range(34)])
    flags = [*SCA, "--application-calls", "--ai-review", "--ai-provider", provider, "--ai-model", "example-model"]
    _, default = preview(root, capsys, *SCA)
    _, standard = preview(root, capsys, *flags)
    assert "--review-dependencies" not in default.out and "--prioritize-brief" not in standard.out
    workflow, _ = preview(root, capsys, *flags, "--ai-prioritize-brief")
    script, = workflow["depreach-sca"]["script"]
    assert script.count("--review-dependencies") == 1 and gitlab_sca._REVIEW_GUARD in script
    step = script.split("if review_allowed; then", 1)[1]
    assert 'DEPREACH_AI_BRIEF_SHA256="$brief_digest"' in step and "DEPREACH_CALLS_ROOT" not in step
    assert "brief_digest=$(" in script and "DEPREACH_BRIEF_DIGEST=1" in script
    scan = _scan_args(script, root)
    assert ci.main([*scan, "--offline", "--advisories", str(db)]) == 1
    capsys.readouterr()
    report = Path(scan[2])
    with monkeypatch.context() as context:
        context.setenv("DEPREACH_CALLS_ROOT", str(root))
        context.setenv("DEPREACH_CALLS_REVISION", "a" * 40)
        context.setenv("DEPREACH_BRIEF_DIGEST", "1")
        assert sca_brief.main([str(report)]) == 0
    digest = capsys.readouterr().out.strip()
    brief = read(report / "sca-brief.json")
    top = brief["entries"][0]
    assert (top["project_index"], top["finding_index"], top["application"]["kind"]) == (2, 34, "package_call")
    assert brief["omitted"] == 2 and brief["counts"]["critical"] == 3
    assert top["purl"] == read(report / "project-0001/findings.json")[33]["purl"]
    if case == "missing":
        (report / "sca-brief.json").unlink()
    before = snapshot(root)
    answer = dict(focus="monitor_fix_hints", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    calls = _review_transport(monkeypatch, provider, requests.Timeout(KEY) if case == "timeout" else answer)
    if case == "denied":
        monkeypatch.delenv("DEPREACH_AI_TRUSTED_PUSH")
    if case != "unbound":
        monkeypatch.setenv("DEPREACH_AI_BRIEF_SHA256", digest)
    tail = step.split("--review-dependencies ", 1)[1].split("\\\n", 1)[0]
    args = shlex.split(tail)
    assert args[:2] == ["$report", "$status"] and args[-1] == "--prioritize-brief"
    args[:2] = [str(report), "1"]
    key = io.BytesIO((KEY + "\n").encode())
    if case not in ("ok", "timeout"):
        with pytest.raises((ValueError, FileNotFoundError)):
            gitlab_sca._review_dependencies(args, key)
        assert not calls and snapshot(root) == before
        return
    assert gitlab_sca._review_dependencies(args, key) == (3 if case == "timeout" else 0)
    body, = calls
    _anonymous(json.dumps(body))
    data = read(report / "ai-review.json")
    entry, = data["entries"]
    assert (entry["project_index"], entry["finding_index"]) == (2, 34)
    assert data["schema_version"] == 1 and data["scan_exit_code"] == 1 and data["omitted"] == {"limit": 67}
    assert entry["status"] == ("error" if case == "timeout" else "completed")
    usable = int(case == "ok")
    assert data["review_coverage"] == dict(
        scan_coverage="complete_for_inputs", skipped_inputs=0, findings=68, attempted=1, usable=usable, skipped=67,
        finding_installations=102, attempted_installations=2, usable_installations=2 * usable, skipped_installations=100)
    packet = dict(scope="dependency_paths_only", includes_code=False, evidence=entry["evidence"])
    assert body == ci_explain._request(provider, "example-model", packet, 500)
    public = json.dumps([body, data]) + (report / "ai-review.html").read_text(encoding="utf-8")
    assert not any(token in public for token in (
        "private-", "app.js", "demo", "TEST-033", top["component_ref"], KEY, digest, "a" * 40))
    assert all(path.read_bytes() == raw for path, raw in before.items())


def _fresh_python_merge(tmp_path, monkeypatch):
    from scripts import evaluate_ci

    args, checks, approval, report, staged = _python_merge_inputs(tmp_path, monkeypatch)
    merged = shutil.copytree(staged, tmp_path / "merged")
    export = shutil.copytree(merged, tmp_path / "job-source")
    job = evaluate_ci._gitlab_job(export, args["advisories"], revision="c" * 40)
    return args, checks, approval, report, merged, job


def test_fresh_python_selection_is_observable_without_a_second_proposal(tmp_path, monkeypatch, offline):
    """Observe the approved export, target and local inputs separately from the ordinary job."""
    from hashlib import sha256
    from scripts import checked_wheels, ci_data, discovery, evaluate_ci, isolated_tests

    args, checks, approval, report, merged, job = _fresh_python_merge(tmp_path, monkeypatch)
    saved = snapshot(report), snapshot(merged), snapshot(job)
    brief = evaluate_ci._gitlab_report(job)
    assert job.name == "42" and brief["application_calls"]["workflow_revision"] == "c" * 40
    summary = read(job / "summary.json")
    assert summary["coverage"] == "partial" and summary["exit_code"] == 0
    assert summary["python_version"] == "3.11" and summary["projects"][0]["update"] == "not_requested"
    pin = merged / "requirements.txt"
    raw = pin.read_bytes()
    baseline = (args["root"] / pin.name).read_bytes()
    assert sha256(raw).hexdigest() == approval.after_sha256
    assert sha256(baseline).hexdigest() == approval.before_sha256
    hashes, excluded, _ = isolated_tests._snapshots(merged, [(pin, raw, baseline)], (None, None), set())
    reference = read(report / "verification.json")
    assert excluded == 0 and hashes == [reference[side]["snapshot_sha256"] for side in ("after", "before")]
    assert reference["image"] == isolated_tests.PYTHON_IMAGE

    releases = ci_data.Releases(snapshot=args["releases"])
    advisories = ci_data.Advisories(snapshot=args["advisories"], offline=True)
    assert releases.info["sha256"] == sha256(args["releases"].read_bytes()).hexdigest()
    assert advisories.info == summary["advisories"]
    bom, inventory, *_ = discovery.load_inventory(pin, python_version="3.11", include_dev=True,
                                                   pin_lookup=releases.lookup)
    assert inventory["manifest_sha256"] == sha256((merged / "requirements.in").read_bytes()).hexdigest()
    assert inventory["pin_graph"] == dict(status="resolved", reasons=[], pins=1, roots=1,
                                           reachable=1, metadata_checked=1, edges=1)
    component, = bom["components"]
    assert component["purl"] == "pkg:pypi/demo@1.3.0" and not advisories.checked(component["purl"])
    assert bom == read(report / "project-0001/proposed-sbom.json")
    # Both slots contain the current pin. No old wheel or project execution is needed.
    cache = tmp_path / "fresh-cache"
    cache.mkdir()
    wheel = Path(shutil.copy(next(args["cache"].glob("demo-1.3.0-*.whl")), cache))
    evidence = checked_wheels.prepare_wheels(raw, raw, tmp_path / "selection", lookup_release=releases.lookup,
                                             wheelhouse=cache, download=False)
    assert evidence["status"] == "prepared" and evidence["unique_releases"] == 1
    assert evidence["after"] == reference["wheel_preparation"]["after"]
    wheel.write_bytes(b"1.2.0")
    assert checked_wheels.prepare_wheels(raw, raw, tmp_path / "stale", lookup_release=releases.lookup,
                                         wheelhouse=cache, download=False)["status"] == "blocked"
    assert checks == ["check"] * 4 and (snapshot(report), snapshot(merged), snapshot(job)) == saved


def _merge_pins(args, job, approved_export):
    """Model the host's records before the observation, independently of any draft receipt."""
    from hashlib import sha256
    from scripts import gitlab_sca, isolated_tests

    path = approved_export / "requirements.txt"
    before, after = b"demo==1.2.0\n", b"demo==1.3.0\n"
    hashes, excluded, _ = isolated_tests._snapshots(approved_export, [(path, after, before)], (None, None), set())
    assert not excluded
    return gitlab_sca.PythonMergeInputs(
        revision="c" * 40, job_id="42", brief_sha256=sha256((job / "sca-brief.json").read_bytes()).hexdigest(),
        before_sha256=sha256(before).hexdigest(), after_sha256=sha256(after).hexdigest(),
        declaration_sha256=sha256(b"demo>=1\n").hexdigest(), export_sha256=hashes[0],
        python_version="3.11", image=isolated_tests.PYTHON_IMAGE,
        releases_sha256=sha256(args["releases"].read_bytes()).hexdigest(),
        advisories_sha256=sha256(args["advisories"].read_bytes()).hexdigest(), wheel_sha256=sha256(b"1.3.0").hexdigest(),
        releases=args["releases"], advisories=args["advisories"], wheelhouse=args["cache"])


def test_python_observation_rejects_repinned_false_clean_jobs(tmp_path, monkeypatch, offline):
    from hashlib import sha256
    from scripts import gitlab_sca

    args, checks, approval, report, merged, job = _fresh_python_merge(tmp_path, monkeypatch)
    original = snapshot(job)
    trusted = _merge_pins(args, job, tmp_path / "staged")

    def observe(source, pins):
        return gitlab_sca.observe_python_merge(root=args["root"], merged=merged, job=source, trusted=pins)

    def compare(source, pins, digest):
        return gitlab_sca.merged_candidate(
            report, root=args["root"], revision=approval.revision, approval=approval, merged=merged,
            merge_revision=pins.revision, job=source, brief_sha256=pins.brief_sha256,
            python_observation=(pins, digest))

    clean = observe(job, trusted)
    assert clean and compare(job, trusted, clean) == "matched"
    for case in ("applied", "package_call", "parent_call", "projects", "missing_count", "errors", "skipped",
                 "exit_code", "projects_scanned", "lookup_issues", "completeness", "status", "artifacts"):
        source = shutil.copytree(job, tmp_path / case / job.name)
        summary, brief = read(source / "summary.json"), read(source / "sca-brief.json")
        if case in ("applied", "errors", "skipped"):
            summary[case] = {}
        elif case in ("exit_code", "projects_scanned"):
            summary[case] = bool(summary[case])
        elif case in ("package_call", "parent_call"):
            brief["counts"][case] = 5 if case == "package_call" else False
        elif case == "missing_count":
            del brief["counts"]["package_call"]
        elif case == "projects":
            brief["application_calls"]["projects"] = [{"project_index": 1}]
        else:
            summary["projects"][0][case] = {"lookup_issues": {}, "completeness": "complete",
                                            "status": "skipped", "artifacts": "project-0002"}[case]
        path = write(source / "summary.json", summary)
        brief["summary_sha256"] = sha256(path.read_bytes()).hexdigest()
        write(source / "sca-brief.json", brief)
        pins = _merge_pins(args, source, tmp_path / "staged")
        assert pins.brief_sha256 != trusted.brief_sha256
        altered = observe(source, pins)
        assert compare(source, pins, altered or clean) == "unknown", case
        assert altered is None, case
    assert observe(job, trusted) == clean and snapshot(job) == original and checks == ["check"] * 4


def test_observe_python_merge_checks_independent_host_pins(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    args, checks, _, report, merged, job = _fresh_python_merge(tmp_path, monkeypatch)
    trusted = _merge_pins(args, job, tmp_path / "staged")
    original = snapshot(tmp_path)

    def observe(pins):
        return gitlab_sca.observe_python_merge(root=args["root"], merged=merged, job=job, trusted=pins)

    digest = observe(trusted)
    assert digest and len(bytes.fromhex(digest)) == 32
    assert digest != read(report / "summary.json")["repair_evidence"]["sha256"]
    assert observe(None) is None and observe(tuple(trusted)) is None
    for field in trusted._fields:
        changed = {"revision": "d" * 40, "job_id": "43", "python_version": "3.12", "image": "unapproved",
                   "releases": tmp_path / "missing", "wheelhouse": merged, "advisories": args["releases"]}
        assert observe(trusted._replace(**{field: changed.get(field, "0" * 64)})) is None, field
    assert snapshot(tmp_path) == original and checks == ["check"] * 4

    selected = next(args["cache"].glob("demo-1.3.0-*.whl"))
    for path, replacement in (
            (selected, b"1.2.0"), (selected, None), (merged / "requirements.txt", b"demo==1.2.0\n"),
            (merged / "requirements.in", b"demo>=0\n"), (merged / "requirements-extra.txt", b"demo>=1\n"),
            (merged / "app.py", b"# unexpected edit\n"), (job / "project-0001/inventory.json", b"{}"),
            (args["advisories"], b"[]"), (args["releases"], b"[]")):
        if replacement is None:
            path.unlink()
        else:
            path.write_bytes(replacement)
        assert observe(trusted) is None, path.name
        if path in original:
            path.write_bytes(original[path])
        else:
            path.unlink()
    assert observe(trusted) == digest and snapshot(tmp_path) == original and checks == ["check"] * 4


def test_merged_candidate_requires_a_fresh_python_observation(tmp_path, monkeypatch, offline):
    from hashlib import sha256
    from scripts import evaluate_ci, gitlab_sca

    args, checks, approval, report, merged, job = _fresh_python_merge(tmp_path, monkeypatch)
    trusted = _merge_pins(args, job, tmp_path / "staged")
    digest = gitlab_sca.observe_python_merge(root=args["root"], merged=merged, job=job, trusted=trusted)
    assert digest
    options = dict(root=args["root"], revision=approval.revision, approval=approval, merged=merged,
                   merge_revision=trusted.revision, job=job, brief_sha256=trusted.brief_sha256)
    original = snapshot(tmp_path)

    def compare(observation=(trusted, digest), **overrides):
        return gitlab_sca.merged_candidate(report, **dict(options, **overrides), python_observation=observation)

    assert compare() == "matched"
    assert compare(None) == compare((trusted, approval.receipt_sha256)) == "unknown"
    assert compare((trusted._replace(python_version="3.12"), digest)) == "unknown"
    assert compare(approval=approval[:2]) == compare(approval=approval._replace(after_sha256="b" * 64)) == "unknown"
    assert compare(merge_revision="b" * 40) == compare(brief_sha256="0" * 64) == "unknown"
    assert snapshot(tmp_path) == original

    other = shutil.copytree(job, job.parent / "43")
    assert compare(job=other) == "unknown"
    assert compare((trusted._replace(job_id="43"), digest), job=other) == "unknown"
    extra = merged / "requirements-extra.txt"
    extra.write_bytes(b"demo>=1\n")
    assert compare() == "unknown"
    extra.unlink()
    wheel = next(args["cache"].glob("demo-1.3.0-*.whl"))
    wheel.unlink()
    assert compare() == "unknown"
    wheel.write_bytes(b"1.2.0")
    assert compare() == "unknown"
    wheel.write_bytes(original[wheel])
    assert compare() == "matched"

    with monkeypatch.context() as context:
        context.setitem(evaluate_ci._TARGET, "python-version", "3.12")
        changed = evaluate_ci._gitlab_job(shutil.copytree(merged, tmp_path / "other-target"),
                                           args["advisories"], revision=trusted.revision)
    assert read(changed / "summary.json")["exit_code"] == 0
    target = trusted._replace(brief_sha256=sha256((changed / "sca-brief.json").read_bytes()).hexdigest())
    assert gitlab_sca.observe_python_merge(root=args["root"], merged=merged, job=changed, trusted=target) is None
    assert compare((target, digest), job=changed, brief_sha256=target.brief_sha256) == "unknown"

    # An authentic subsequent job can report a new alert on exactly the approved bytes.
    database = write(tmp_path / "current.json", [advisory(fix="1.4.0")])
    fresh = evaluate_ci._gitlab_job(shutil.copytree(merged, tmp_path / "current"), database,
                                     revision=trusted.revision)
    assert read(fresh / "summary.json")["exit_code"] == 1
    current = trusted._replace(advisories=database, advisories_sha256=sha256(database.read_bytes()).hexdigest(),
                               brief_sha256=sha256((fresh / "sca-brief.json").read_bytes()).hexdigest())
    assert gitlab_sca.observe_python_merge(root=args["root"], merged=merged, job=fresh, trusted=current) is None
    assert compare((current, digest), job=fresh, brief_sha256=current.brief_sha256) == "unknown"
    assert checks == ["check"] * 4 and all(path.read_bytes() == raw for path, raw in original.items())


def test_merged_candidate_rechecks_wheel_after_export_validation(tmp_path, monkeypatch, offline):
    from scripts import gitlab_sca

    args, _, approval, report, merged, job = _fresh_python_merge(tmp_path, monkeypatch)
    trusted = _merge_pins(args, job, tmp_path / "staged")
    digest = gitlab_sca.observe_python_merge(root=args["root"], merged=merged, job=job, trusted=trusted)
    assert digest
    validate = gitlab_sca._verified_tree
    wheel = next(args["cache"].glob("demo-1.3.0-*.whl"))

    def change(*args, **kwargs):
        validate(*args, **kwargs)
        if kwargs["staged"]:
            wheel.write_bytes(b"1.2.0")

    monkeypatch.setattr(gitlab_sca, "_verified_tree", change)
    assert gitlab_sca.merged_candidate(
        report, root=args["root"], revision=approval.revision, approval=approval, merged=merged,
        merge_revision=trusted.revision, job=job, brief_sha256=trusted.brief_sha256,
        python_observation=(trusted, digest)) == "unknown"
    assert wheel.read_bytes() == b"1.2.0"


def test_python_handoff_from_request_to_independent_merge_observation(tmp_path, monkeypatch, offline):
    """The host owns approvals, staging, delivery and the independent post-merge record."""
    from scripts import evaluate_ci, gitlab_sca

    args, checks, approval, expected = _approved_python_run(tmp_path, monkeypatch)
    root, staged, report = args["root"], tmp_path / "candidate", tmp_path / "draft"
    original = snapshot(root)
    requests = []

    def stage(proposal):
        assert proposal == expected
        return _python_stage(root, staged, proposal)

    def send(identity):
        requests.append(identity)
        return True

    assert gitlab_sca.request_draft(
        **dict(args, output=report), approval=lambda: approval, stage=stage, lookup=lambda key: key in requests,
        request_once=send) == "confirmed"
    assert requests == [(approval.revision, "b" * 40, approval.receipt_sha256)]
    assert snapshot(root) == original and (staged / "requirements.txt").read_bytes() == expected[2]

    merged = shutil.copytree(staged, tmp_path / "merged")
    monkeypatch.setitem(evaluate_ci._TARGET, "python-version", "3.11")
    job = evaluate_ci._gitlab_job(shutil.copytree(merged, tmp_path / "scan"), args["advisories"], revision="c" * 40)
    trusted = _merge_pins(args, job, staged)
    fresh = read(job / "summary.json")
    assert fresh["exit_code"] == 0 and fresh["coverage"] == "partial" and not fresh["findings"]
    saved = snapshot(tmp_path)
    options = dict(root=root, revision=approval.revision, approval=approval, merged=merged,
                   merge_revision=trusted.revision, job=job, brief_sha256=trusted.brief_sha256)
    assert gitlab_sca.merged_candidate(report, **options) == "unknown"
    observed = gitlab_sca.observe_python_merge(root=root, merged=merged, job=job, trusted=trusted)
    assert observed and observed != approval.receipt_sha256
    assert gitlab_sca.merged_candidate(report, **options, python_observation=(trusted, observed)) == "matched"
    assert snapshot(tmp_path) == saved and checks == ["check"] * 4 and len(requests) == 1


def _mixed_service_checkout(directory):
    root = directory / "checkout"
    api, web = root / "api", root / "web"
    api.mkdir(parents=True)
    (api / "requirements.txt").write_bytes(b"demo==1.0.0\n")
    (api / "app.py").write_bytes(b"import demo\ndemo.run()\n")
    npm_project(web)
    (web / "app.ts").write_bytes(b'import {send} from "demo"; send();\n')
    python = advisory(name="demo", fix="1.2.0")
    node = {"id": "TEST-JS", "aliases": ["CVE-2000-0002"], "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]}
    return root, write(directory / "db.json", [python, node])


def test_mixed_gitlab_job_keeps_same_spelling_separate_by_ecosystem(tmp_path, offline):
    from hashlib import sha256
    from scripts import evaluate_ci
    from tests.test_auto_evidence import _require_node_grammars

    _require_node_grammars()
    root, database = _mixed_service_checkout(tmp_path)
    before = snapshot(root)
    job = evaluate_ci._gitlab_job(root, database)
    summary = read(job / "summary.json")
    brief = evaluate_ci._gitlab_report(job)
    assert summary["exit_code"] == brief["scan_exit_code"] == 1 and brief["policy_triggered"]
    assert summary["coverage"] == "partial" and summary["projects_scanned"] == 2
    assert summary["findings"] == brief["counts"]["affected_instances"] == 2 and not brief["omitted"]
    assert brief["counts"]["critical"] == 1 and not brief["counts"]["critical_with_path"]
    assert [entry["project_index"] for entry in brief["entries"]] == [2, 1]
    expected = [
        ("api/requirements.txt", 1, "pkg:pypi/demo@1.0.0", "python:demo@1.0.0", "CVE-2000-0001",
         "candidate", "1.2.0", "verify_update", "app.py", 2, "demo.run"),
        ("web/package-lock.json", 2, "pkg:npm/demo@1.0.0", "npm-instance:node_modules/demo", "CVE-2000-0002",
         "unknown", None, "check_upstream", "app.ts", 1, "demo.send"),
    ]
    for number, (manifest, count, purl, ref, cve, fix, version, action, file, line, symbol) in enumerate(expected, 1):
        project = summary["projects"][number - 1]
        assert (project["manifest"], project["instances"], project["findings"]) == (manifest, count, 1)
        row, = read(job / f"project-{number:04d}/findings.json")
        entry, = [e for e in brief["entries"] if e["project_index"] == number]
        assert entry["finding_index"] == 1 and row["manifest"] == manifest
        assert row["purl"] == entry["purl"] == purl and row["cve"] == entry["advisory"] == cve
        assert row["component_refs"] == [ref] and entry["component_ref"] == ref
        assert row["reachability"]["status"] == entry["status"] == "unsupported"
        assert row["reachability"]["is_reachable"] is entry["is_reachable"] is None and not entry["runtime_proven"]
        assert (entry["fix_status"], entry["candidate_version"], entry["action"]) == (fix, version, action)
        assert row["osv_fix_versions"] == ([version] if version else [])
        analysis = brief["application_calls"]["projects"][number - 1]
        assert (analysis["project_index"], analysis["manifest"], analysis["gaps"]) == (number, manifest, [])
        assert entry["application"]["kind"] == "package_call"
        site, = entry["application"]["sites"]
        assert (site["file"], site["line"], site["symbol"]) == (file, line, symbol)
        assert site["source_sha256"] == sha256(before[(root / manifest).parent / file]).hexdigest()
    assert all(path.read_bytes() == raw for path, raw in before.items())


def _mixed_job_variant(directory, variant, **options):
    from scripts import evaluate_ci

    root, database = _mixed_service_checkout(directory)
    before = snapshot(root)
    changes = set()
    if variant in ("updated", "updated-missing"):
        npm_project(root / "web", version="1.3.0")  # Authored input, never a scanner write.
        changes.add(root / "web/package-lock.json")
    if variant in ("missing", "updated-missing"):
        (root / "api/requirements.txt").unlink()
        changes.add(root / "api/requirements.txt")
    inputs = snapshot(root)
    assert {path for path in before if before[path] != inputs.get(path)} == changes
    job = evaluate_ci._gitlab_job(root, database, **options)
    assert all(path.read_bytes() == raw for path, raw in inputs.items())
    return job


def test_mixed_gitlab_job_reindexes_after_a_missing_manifest_without_reassigning_advice(tmp_path, offline):
    from hashlib import sha256
    from scripts import evaluate_ci
    from tests.test_auto_evidence import _require_node_grammars

    _require_node_grammars()
    baseline = _mixed_job_variant(tmp_path / "before", "original")
    subjects = {item["purl"]: item for item in evaluate_ci._gitlab_report(baseline)["entries"]}
    assert len(subjects) == 2
    reference = read(baseline / "summary.json")
    for variant, remaining, manifest, action, candidate, suggestion in (
            ("updated", "pkg:pypi/demo@1.0.0", "api/requirements.txt", "verify_update", "1.2.0", "incomplete"),
            ("missing", "pkg:npm/demo@1.0.0", "web/package-lock.json", "check_upstream", None, "inconclusive")):
        job = _mixed_job_variant(tmp_path / variant, variant)
        summary = read(job / "summary.json")
        brief = evaluate_ci._gitlab_report(job)
        assert summary["advisories"] == reference["advisories"]
        assert summary["exit_code"] == brief["scan_exit_code"] == 1 and brief["policy_triggered"]
        assert summary["findings"] == brief["counts"]["affected_instances"] == 1
        assert summary["projects_scanned"] == (2 if variant == "updated" else 1)
        assert summary["projects"][0]["manifest"] == manifest
        row, = read(job / "findings.json")
        assert [row] == read(job / "project-0001/findings.json")
        entry, = brief["entries"]
        assert subjects[remaining]["project_index"] == (1 if variant == "updated" else 2)
        assert entry == dict(subjects[remaining], project_index=1)
        assert (row["manifest"], row["purl"], row["cve"]) == (manifest, remaining, entry["advisory"])
        assert (entry["action"], entry["candidate_version"]) == (action, candidate)
        assert sca_brief.next_step(brief) == sca_brief.NEXT_STEPS[suggestion]
        analysis, = brief["application_calls"]["projects"]
        assert (analysis["project_index"], analysis["manifest"]) == (1, manifest)
        site, = entry["application"]["sites"]
        source = (job.parents[1] / manifest).parent / site["file"]
        assert sha256(source.read_bytes()).hexdigest() == site["source_sha256"]
        if variant == "updated":
            assert read(job / "project-0002/findings.json") == []
            assert "pkg:npm/demo@1.3.0" in summary["projects"][1]["packages"]

    # A missing input is outside the denominator, even when its source is still present.
    job = _mixed_job_variant(tmp_path / "only-web", "updated-missing")
    summary = read(job / "summary.json")
    brief = evaluate_ci._gitlab_report(job)
    assert (job.parents[1] / "api/app.py").is_file()
    assert summary["projects_scanned"] == 1 and summary["projects"][0]["manifest"] == "web/package-lock.json"
    assert brief["scan_exit_code"] == 0 and not brief["policy_triggered"] and brief["coverage"] == "complete_for_inputs"
    assert not brief["entries"] and not brief["application_calls"]["projects"] and not summary["skipped"]


@pytest.mark.parametrize("variant,number,purl,advisory_id", [
    ("original", 2, "pkg:npm/demo@1.0.0", "CVE-2000-0002"),
    ("updated", 1, "pkg:pypi/demo@1.0.0", "CVE-2000-0001"),
    ("missing", 1, "pkg:npm/demo@1.0.0", "CVE-2000-0002"),
    ("updated-missing", None, None, None),
])
def test_mixed_gitlab_job_priority_uses_only_this_scan(tmp_path, monkeypatch, offline, variant, number, purl, advisory_id):
    from scripts import evaluate_ci, gitlab_sca
    from tests.test_ai_dependencies import _anonymous
    from tests.test_auto_evidence import _require_node_grammars
    from tests.test_ci_explain import KEY

    _require_node_grammars()
    script = evaluate_ci._gitlab_script(priority=True)
    digest = io.StringIO()
    with monkeypatch.context() as context:
        context.setenv("DEPREACH_BRIEF_DIGEST", "1")
        job = _mixed_job_variant(tmp_path, variant, script=script, brief_output=digest)
    monkeypatch.setenv("DEPREACH_AI_BRIEF_SHA256", digest.getvalue().strip())
    brief = evaluate_ci._gitlab_report(job)
    before = snapshot(job.parents[1])
    focus = "verify_registry_release" if variant == "updated" else "monitor_fix_hints"
    answer = dict(focus=focus, evidence_ids=["e1", "e2", "e3"], next_steps=[])
    calls = _review_transport(monkeypatch, "deepseek", answer)
    tail = script.split("--review-dependencies ", 1)[1].split("\\\n", 1)[0]
    args = [str(job), str(brief["scan_exit_code"]), *shlex.split(tail)[2:]]
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == 0
    data = read(job / "ai-review.json")
    assert data["scan_exit_code"] == brief["scan_exit_code"] == int(number is not None)
    assert data["review_coverage"]["attempted"] == data["review_coverage"]["usable"] == len(calls)
    assert data["review_coverage"]["skipped"] == int(variant == "original")
    assert all(path.read_bytes() == raw for path, raw in before.items())
    if number is None:
        assert not calls and not data["entries"] and not brief["entries"]
        return

    entry, = data["entries"]
    body, = calls
    assert (entry["project_index"], entry["finding_index"]) == (number, 1)
    row, = read(job / f"project-{number:04d}/findings.json")
    top = brief["entries"][0]
    assert (row["purl"], row["cve"]) == (top["purl"], top["advisory"]) == (purl, advisory_id)
    assert row["component_refs"] == [top["component_ref"]]
    assert entry["opinion"]["next_steps"] == [focus]
    assert data["reserved_output_tokens"] == 500 and data["input_chars"] <= 12000
    packet = dict(scope="dependency_paths_only", includes_code=False, evidence=entry["evidence"])
    assert body == ci_explain._request("deepseek", "example-model", packet, 500)
    _anonymous(json.dumps(body))
    public = json.dumps([body, data]) + (job / "ai-review.html").read_text(encoding="utf-8")
    assert not any(token in public for token in (KEY, purl, advisory_id, row["manifest"], top["component_ref"],
                                                "demo", "app.ts", "app.py", "1.2.0", digest.getvalue().strip()))


def _mixed_priority_calls(directory, *, bounded=False):
    from scripts import evaluate_ci
    from tests.test_auto_evidence import _require_node_grammars

    _require_node_grammars()
    root, db = _mixed_service_checkout(directory)
    npm_project(root / "web", nested=True)
    (root / "web/app.ts").write_bytes(b'import demo from "demo"; import wrapper from "wrapper";\n'
                                      b'demo.send(); wrapper.send();\n')
    if bounded:
        python, node = read(db)
        others = [dict(advisory("npm"), id=f"TEST-{i:03d}", aliases=[f"CVE-2000-{i+1000}"],
                       database_specific={"severity": "LOW"}) for i in range(50)]
        write(db, [python, node, *others])
    return evaluate_ci._gitlab_job(root, db)


@pytest.mark.parametrize("bounded", [False, True])
def test_priority_rejects_impossible_source_capture_without_fallback(tmp_path, monkeypatch, offline, bounded):
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY

    report = _mixed_priority_calls(tmp_path, bounded=bounded)
    path = report / "sca-brief.json"
    original = snapshot(report)
    args = [str(report), "1", "deepseek", "example-model"]
    answer = dict(focus="verify_registry_release", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    for damage in ("digest", "files", "project_limit", "no_application_sources", "node_parser_unavailable"):
        brief = json.loads(original[path])
        assert brief["omitted"] == (3 if bounded else 0)
        direct, nested = brief["entries"][:2]
        project = brief["application_calls"]["projects"][1]
        assert direct["project_index"] == nested["project_index"] == project["project_index"] == 2
        first, = direct["application"]["sites"]
        second, = nested["application"]["sites"]
        assert first["file"] == second["file"] and project["files"] == 1
        if damage == "digest":
            second["source_sha256"] = "b" * 64
        elif damage == "files":
            second["file"] = "other.ts"
        else:
            project["gaps"] = [damage]
        write(path, brief)
        _pin_review_brief(monkeypatch, report)
        sent = _review_transport(monkeypatch, "deepseek", answer)
        with pytest.raises(ValueError):
            gitlab_sca._review_dependencies([*args, "--prioritize-brief"], io.BytesIO((KEY + "\n").encode()))
        assert not sent and not list(report.glob("ai-review.*"))

    # Only an explicitly separate invocation in report order ignores the brief.
    sent = _review_transport(monkeypatch, "deepseek", answer)
    assert gitlab_sca._review_dependencies(args, io.BytesIO((KEY + "\n").encode())) == 0
    data = read(report / "ai-review.json")
    entry, = data["entries"]
    assert len(sent) == 1 and entry["project_index"] == entry["finding_index"] == 1
    assert data["scan_exit_code"] == 1
    assert all(value not in json.dumps(sent) for value in ("node_parser_unavailable", "app.ts", "wrapper", "demo"))
    assert all(p.read_bytes() == raw for p, raw in original.items() if p != path)


def test_priority_checks_a_wholly_omitted_service_before_one_request(tmp_path, monkeypatch, offline):
    from scripts import evaluate_ci, gitlab_sca
    from tests.test_auto_evidence import _require_node_grammars
    from tests.test_ci_explain import KEY

    _require_node_grammars()
    root, db = _mixed_service_checkout(tmp_path)
    python, node = read(db)
    records = [dict(python, id=f"TEST-{i:03d}", aliases=[f"CVE-2001-{i+1000}"],
                    database_specific={"severity": "CRITICAL"}) for i in range(100)]
    write(db, [*records, dict(node, database_specific={"severity": "LOW"})])
    job = evaluate_ci._gitlab_job(root, db)
    before = snapshot(job)
    brief = read(job / "sca-brief.json")
    assert len(brief["entries"]) == 100 and brief["omitted"] == 1
    assert {item["project_index"] for item in brief["entries"]} == {1}
    assert brief["counts"]["package_call"] == 101
    visible, hidden = brief["application_calls"]["projects"]
    assert hidden["project_index"] == 2 and hidden["files"] == 1
    assert brief["policy_triggered"] and brief["scan_exit_code"] == 1
    answer = dict(focus="verify_registry_release", evidence_ids=["e1", "e2", "e3"], next_steps=[])
    tail = ["1", "deepseek", "example-model", "--prioritize-brief"]
    for field, value in (("project_index", 1), ("input_sha256", visible["input_sha256"]),
                         ("snapshot_sha256", "invalid"), ("gaps", ["no_application_sources"]), ("files", 0)):
        copy = shutil.copytree(job, tmp_path / field)
        path = copy / "sca-brief.json"
        damaged = read(path)
        record = damaged["application_calls"]["projects"][1]
        record[field] = value
        if field == "files":
            # A zero-file capture is valid alone, but cannot supply the 101st call.
            record.pop("snapshot_sha256")
            record["gaps"] = ["no_application_sources"]
        write(path, damaged)
        _pin_review_brief(monkeypatch, copy)
        calls = _review_transport(monkeypatch, "deepseek", answer)
        with pytest.raises(ValueError):
            gitlab_sca._review_dependencies([str(copy), *tail], io.BytesIO((KEY + "\n").encode()))
        assert not calls and not list(copy.glob("ai-review.*"))

    # A whole project outside the preview still contributes to the aggregate.
    replay = shutil.copytree(job, tmp_path / "replay")

    def review(replay, gap, *, files=1, total=101):
        path = replay / "sca-brief.json"
        changed = json.loads(before[job / "sca-brief.json"])
        record = changed["application_calls"]["projects"][1]
        record.update(files=files, gaps=[gap])
        if not files:
            record.pop("snapshot_sha256")
        changed["counts"]["package_call"] = total
        write(path, changed)
        _pin_review_brief(monkeypatch, replay)
        sent = _review_transport(monkeypatch, "deepseek", answer)
        try:
            code = gitlab_sca._review_dependencies([str(replay), *tail], io.BytesIO((KEY + "\n").encode()))
        except ValueError:
            assert not sent and not list(replay.glob("ai-review.*"))
            return False
        assert code == 0 and len(sent) == 1
        return True

    for gap in ("selection_ambiguous", "inputs_changed", "file_limit", "workspace_resolution",
                "ambiguous_python_inputs", "unsafe_file", "unsafe_path", "linked_entry", "directory_limit",
                "source_limit", "path_limit", "unsupported_manifest", "project_limit", "revision_unavailable",
                "source_unavailable", "no_application_sources"):
        assert not review(replay, gap), gap
    assert not review(replay, "unsupported_manifest", files=0)
    assert not review(replay, "node_parser_unavailable")
    # A gap can coexist with a valid site, or leave no hidden site at all.
    for gap, files, total in (("node_call_unresolved", 1, 101), ("node_parser_unavailable", 2, 101),
                              ("node_parser_unavailable", 1, 100), ("selection_ambiguous", 1, 100),
                              ("unsupported_manifest", 0, 100)):
        replay = shutil.copytree(job, tmp_path / f"{gap}-{files}")
        assert review(replay, gap, files=files, total=total)

    _pin_review_brief(monkeypatch, job)
    calls = _review_transport(monkeypatch, "deepseek", answer)
    assert gitlab_sca._review_dependencies([str(job), *tail], io.BytesIO((KEY + "\n").encode())) == 0
    data = read(job / "ai-review.json")
    entry, = data["entries"]
    assert entry["project_index"] == entry["finding_index"] == len(calls) == 1
    assert data["scan_exit_code"] == 1 and data["review_coverage"]["skipped"] == 100
    assert all(p.read_bytes() == raw for p, raw in before.items())


def _selected_python_service(tmp_path, monkeypatch):
    from scripts import evaluate_ci, isolated_tests
    from tests.test_sca_brief import _job_pins, _repairable_services

    root, db, node, python, checks = _repairable_services(tmp_path, monkeypatch)
    records = read(db)
    for record, level in zip(records, ("CRITICAL", "HIGH"), strict=True):
        record["database_specific"]["severity"] = level
    write(db, records)
    job = evaluate_ci._gitlab_job(root, db, node_version=isolated_tests.NODE_VERSION)
    revision = python["revision"]
    selection = sca_brief.select_service(job, revision=revision, brief_sha256=_job_pins(job, revision)[-1],
                                          allowed_services=("api", "web"))
    assert selection == dict(status="review", project_index=1, finding_index=1, installation_index=1)
    api, web = read(job / "summary.json")["projects"]
    assert api["manifest"] == "api/requirements.txt" and python["root"] == root / "api"
    assert web["manifest"] == "web/package-lock.json" and node["root"] == root / "web"
    assert not checks
    return root, job, python


def test_priority_verification_reasons_must_agree_with_the_scan(tmp_path, monkeypatch, offline):
    from hashlib import sha256
    from scripts import gitlab_sca
    from tests.test_ci_explain import KEY

    _, scan, service = _selected_python_service(tmp_path, monkeypatch)
    repair = tmp_path / "verified"
    assert gitlab_sca.prepare_candidate(**service, output=repair, approval=lambda: None) is None
    assert sca_brief.main([str(repair), "--calls-root", str(service["root"]),
                           "--calls-revision", service["revision"]]) == 0
    assert read(repair / "summary.json")["verification"] == "passed"
    assert "verification" not in read(scan / "summary.json")
    for original in (scan, repair):
        assert "verification_reasons" not in read(original / "summary.json")
        for index, reasons in enumerate((None, [], ["after_failed"], ["test_suite_changed"])):
            job = shutil.copytree(original, tmp_path / f"{original.name}-{index}")
            summary, brief = read(job / "summary.json"), read(job / "sca-brief.json")
            if reasons is not None:
                summary["verification_reasons"] = reasons
                raw = write(job / "summary.json", summary).read_bytes()
                brief["summary_sha256"] = sha256(raw).hexdigest()
                write(job / "sca-brief.json", brief)
            before = snapshot(job)
            digest = sha256(before[job / "sca-brief.json"]).hexdigest()
            fingerprint = sha256(before[job / "summary.json"]).digest()
            _pin_review_brief(monkeypatch, job)
            if reasons:
                with pytest.raises(ValueError):
                    gitlab_sca._brief_selection(job, fingerprint)
            else:
                positions, confirm = gitlab_sca._brief_selection(job, fingerprint)
                assert positions == [(1, 1)]
                confirm()

            choice = sca_brief.select_service(job, revision=service["revision"], brief_sha256=digest,
                                              allowed_services=("api", "web"))
            _pin_review_brief(monkeypatch, job)
            answer = dict(focus="verify_registry_release", evidence_ids=["e1", "e2", "e3"], next_steps=[])
            sent = _review_transport(monkeypatch, "deepseek", answer)
            args = [str(job), str(summary["exit_code"]), "deepseek", "example-model", "--prioritize-brief"]
            stream = io.BytesIO((KEY + "\n").encode())
            # Both consumers require an ordinary scan even when a repair passed its own tests.
            if original == repair or reasons:
                assert choice == dict(status="abstain", reason="observation_unverified")
                with pytest.raises(ValueError):
                    gitlab_sca._review_dependencies(args, stream)
                assert not sent and not list(job.glob("ai-review.*"))
            else:
                assert choice["status"] == "review" and choice["project_index"] == 1
                assert gitlab_sca._review_dependencies(args, stream) == 0 and len(sent) == 1
            assert all(p.read_bytes() == raw for p, raw in before.items())


@pytest.fixture
def simulated_hashed_checks(monkeypatch, offline):
    from scripts import isolated_tests
    from tests.test_hashed_pin_smoke import _SUITE

    staged = []

    def invoke(args, *_, stdout):
        assert args[:2] == ["synthetic-docker", "run"] and args[-1] == "unittest"
        staged.append(args[-1])
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _SUITE}).encode())
        return 0

    # Real offline wheel staging and inventory. Only the test process is simulated.
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "synthetic-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    return staged


@pytest.fixture
def hashed_pin_proof(tmp_path, simulated_hashed_checks, request):
    from tests.test_hashed_pin_smoke import _case, _hashed_proof_inputs
    from tests.test_python_checker_smoke import _draft_inputs, _refused_draft

    case = _case(tmp_path, continued=getattr(request, "param", False))
    staged = simulated_hashed_checks
    report = tmp_path / "report"
    summary, checks = _refused_draft(_draft_inputs(case.root, case.wheels), report)
    assert checks["status"] == "passed" and staged == ["unittest", "unittest"]
    yield report, _hashed_proof_inputs(case, summary)
    assert staged == ["unittest", "unittest"]


@pytest.mark.parametrize("hashed_pin_proof", [True], indirect=True, ids=["continued"])
def test_hashed_pin_proof_rejects_noncanonical_file_even_with_matching_receipt(hashed_pin_proof):
    from scripts.gitlab_sca import verify_hashed_pin

    report, args = hashed_pin_proof
    assert not verify_hashed_pin(report, **args)


def test_hashed_pin_proof_is_read_only_and_cannot_authorize_delivery(hashed_pin_proof):
    from scripts import gitlab_sca as gate

    report, args = hashed_pin_proof
    trusted = args["approval"]
    original = snapshot(report.parent)
    assert gate.verify_hashed_pin(report, **args) is True
    assert read(report / "summary.json")["coverage"] == "partial"
    assert gate.candidate_files(report, **args) == "unknown"
    delta = _host_delta("requirements.txt", trusted.before_sha256, trusted.after_sha256)
    plain = gate.PythonApproval(*trusted[:4], trusted.advisories)
    for approval in (trusted, plain, trusted[:2]):
        assert gate.candidate_delta(report, **dict(args, approval=approval), candidate_revision="b" * 40,
                                    delta=delta) == "unknown"
    for approval in (plain, tuple(trusted), trusted[:2], None):
        assert not gate.verify_hashed_pin(report, **dict(args, approval=approval))
    assert snapshot(report.parent) == original


@pytest.mark.parametrize("field", [
    "before_sha256", "after_sha256", "before_wheel_sha256", "after_wheel_sha256",
    "receipt_sha256", "revision", "wheelhouse", "advisories", "releases", "swapped",
])
def test_hashed_pin_proof_needs_independent_approvals(hashed_pin_proof, field):
    from scripts.gitlab_sca import verify_hashed_pin

    report, args = hashed_pin_proof
    approved = args["approval"]
    if field == "swapped":
        args["approval"] = approved._replace(before_wheel_sha256=approved.after_wheel_sha256,
                                            after_wheel_sha256=approved.before_wheel_sha256)
    else:
        stale = "e" * len(getattr(approved, field)) if isinstance(getattr(approved, field), str) else None
        args["approval"] = approved._replace(**{field: stale})
    assert not verify_hashed_pin(report, **args)


@pytest.mark.parametrize("damage", [
    "before_wheel", "after_wheel", "missing_wheel", "missing_report", "stale_lock", "new_distribution",
    "declaration", "extra_file", "shadow", "releases", "osv", "new_finding", "missing_finding",
    "changed_suite", "environment", "swapped_manifests", "missing_preparation", "wheel_drift",
])
def test_hashed_pin_proof_rechecks_both_exports_and_artifacts(hashed_pin_proof, damage, monkeypatch):
    from scripts import ci_data, gitlab_sca, repair_rank

    report, args = hashed_pin_proof
    approval, candidate = args["approval"], args["candidate"]
    pin = candidate / "requirements.txt"
    if damage in ("before_wheel", "after_wheel", "missing_wheel"):
        version = "1.0" if damage == "before_wheel" else "1.1"
        path = approval.wheelhouse / f"demo-{version}-py3-none-any.whl"
        if damage == "missing_wheel":
            path.unlink()
        else:
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    elif damage == "missing_report":
        (report / "verification.json").unlink()
    elif damage == "stale_lock":
        pin.write_bytes(pin.read_bytes().replace(approval.after_wheel_sha256.encode(),
                                                 approval.before_wheel_sha256.encode()))
    elif damage == "new_distribution":
        pin.write_bytes(pin.read_bytes().replace(b"demo==", b"other=="))
    elif damage == "declaration":
        (candidate / "requirements.in").write_bytes(b"demo<1.1\n")
    elif damage == "extra_file":
        (candidate / "other.py").touch()
    elif damage == "shadow":
        (candidate / "demo").mkdir()
        (candidate / "demo/__init__.py").write_bytes(b"raise AssertionError\n")
    elif damage in ("osv", "releases"):
        path = approval.advisories if damage == "osv" else approval.releases
        path.write_bytes(path.read_bytes() + b"\n")
    elif damage == "wheel_drift":
        checked = ci_data.Advisories.checked
        changed = []

        def replace_after_read(provider, purl):
            if purl.endswith("@1.1"):
                wheel = approval.wheelhouse / "demo-1.0-py3-none-any.whl"
                data = wheel.read_bytes()
                wheel.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                changed.append(purl)
            return checked(provider, purl)

        monkeypatch.setattr(ci_data.Advisories, "checked", replace_after_read)
    elif damage in ("new_finding", "missing_finding"):
        checked = ci_data.Advisories.checked
        seen = []

        def observe(provider, purl):
            seen.append(purl)
            if damage == "missing_finding":
                return []
            return [{"cve": "OTHER"}] if purl.endswith("@1.1") else checked(provider, purl)

        monkeypatch.setattr(ci_data.Advisories, "checked", observe)
    else:
        # Even a new receipt cannot make these internally inconsistent checks valid.
        summary = read(report / "summary.json")
        evidence = read(report / "verification.json")
        if damage == "changed_suite":
            evidence["after"]["suite_sha256"] = "b" * 64
        elif damage == "environment":
            evidence["image"] = "sha256:" + "d" * 64
        elif damage == "swapped_manifests":
            prep = evidence["wheel_preparation"]
            prep["before"], prep["after"] = prep["after"], prep["before"]
        else:
            del evidence["wheel_preparation"]
        write(report / "verification.json", evidence)
        repair_rank.record(report, summary)
        write(report / "summary.json", summary)
        args["approval"] = approval._replace(receipt_sha256=summary["repair_evidence"]["sha256"])
    assert not gitlab_sca.verify_hashed_pin(report, **args)
    if damage == "wheel_drift":
        assert changed == ["pkg:pypi/demo@1.1"]
    if damage in ("new_finding", "missing_finding"):
        assert seen == (["pkg:pypi/demo@1.0"] if damage == "missing_finding" else
                        ["pkg:pypi/demo@1.0", "pkg:pypi/demo@1.1"])


@pytest.mark.parametrize("line", [
    "Demo==1.0 --hash=sha256:{h}\n", "demo==1.0  --hash=sha256:{h}\n", "demo==1.0 --hash=sha256:{h}\r\n",
    "demo==1.0 --hash=sha256:{h}", "demo==1.0 --hash=sha256:{h}\n\n", "demo==1.0 --hash=sha256:{h} # x\n",
    "demo==1.0 --hash=sha256:{h} --hash=sha256:{h}\n", "demo==1.0 --hash=sha256:{h}\nother==2\n",
    "demo==1.0 --hash=sha256:{h} --no-deps\n", "demo==1.0 --hash=sha256:{h}\n-r other.txt\n",
])
def test_hashed_pin_proof_requires_canonical_bytes(line):
    from scripts.gitlab_sca import _canonical_hashed_pin

    with pytest.raises(ValueError):
        _canonical_hashed_pin(line.format(h="a" * 64).encode(), "a" * 64)


def test_hashed_pin_delta_requires_independent_complete_host_evidence(hashed_pin_proof):
    from scripts import gitlab_sca as gate

    report, args = hashed_pin_proof
    base, pin = args["revision"], "b" * 40
    delta = _example_delta(args["root"], args["candidate"], base, pin)
    change, = delta.changes
    original = snapshot(report.parent)

    def compare(observation, *, candidate_revision=pin, **overrides):
        return gate.hashed_pin_delta(report, **dict(args, **overrides),
                                     candidate_revision=candidate_revision, delta=observation)

    assert gate.verify_hashed_pin(report, **args)
    assert compare(delta) == "matched"
    assert compare(delta, revision="c" * 40) == "unknown"
    assert compare(delta, candidate_revision="c" * 40) == "unknown"
    assert compare(delta, candidate_revision=None) == "unknown"
    assert compare(delta._replace(candidate_revision=base), candidate_revision=base) == "unknown"
    unrelated = change._replace(old_path="app.py", new_path="app.py")
    for bad in (None, tuple(delta), delta._replace(complete=False), delta._replace(total_changes=2),
                delta._replace(changes=()), delta._replace(original_revision="c" * 40),
                delta._replace(candidate_revision="c" * 40), delta._replace(changes=(unrelated,)),
                delta._replace(total_changes=2, changes=(change, unrelated))):
        assert compare(bad) == "unknown"
    for altered in (change._replace(old_mode="120000"), change._replace(new_mode="100755"),
                    change._replace(before_sha256=change.after_sha256, after_sha256=change.before_sha256),
                    change._replace(after_sha256=args["approval"].after_wheel_sha256)):
        assert compare(delta._replace(changes=(altered,))) == "unknown"
    trusted = args["approval"]
    for other in (trusted[:2], gate.PythonApproval(*trusted[:4], trusted.advisories),
                  trusted._replace(before_wheel_sha256=trusted.after_wheel_sha256)):
        assert compare(delta, approval=other) == "unknown"
    assert gate.candidate_delta(report, **args, candidate_revision=pin, delta=delta) == "unknown"
    assert gate.verify_hashed_pin(report, **args) and compare(delta) == "matched"
    assert snapshot(report.parent) == original


@pytest.mark.parametrize("side", ["root", "candidate"])
def test_hashed_pin_delta_rechecks_exports_after_host_match(hashed_pin_proof, monkeypatch, side):
    from scripts import gitlab_sca as gate

    report, args = hashed_pin_proof
    pin = "b" * 40
    delta = _example_delta(args["root"], args["candidate"], args["revision"], pin)
    validate = gate._validate_host_delta
    changed = []

    def drift(observed, **facts):
        validate(observed, **facts)
        path = args[side] / "tests/test_version.py"
        path.write_bytes(path.read_bytes() + b"# changed after host comparison\n")
        changed.append(side)

    monkeypatch.setattr(gate, "_validate_host_delta", drift)
    assert gate.hashed_pin_delta(report, **args, candidate_revision=pin, delta=delta) == "unknown"
    assert changed == [side]


def test_hashed_pin_merge_observes_only_a_partial_selection(hashed_pin_proof):
    from scripts import gitlab_sca as gate
    from tests.test_hashed_pin_smoke import _hashed_merge_inputs, _state

    report, proof = hashed_pin_proof
    args, trusted = _hashed_merge_inputs(proof)
    job = args["job"]
    fresh = read(job / "summary.json")
    assert fresh["coverage"] == "partial" and fresh["exit_code"] == 0
    assert read(job / "sca-brief.json")["verification"] == "not_run"
    trees = report, args["root"], args["merged"], job, trusted.wheelhouse
    original = list(map(_state, trees))
    digest = gate.observe_hashed_pin_merge(report, **args, trusted=trusted)
    assert digest and len(digest) == 64
    bound = dict(args, merge_revision=trusted.revision, brief_sha256=trusted.brief_sha256,
                 python_observation=(trusted, digest))
    assert gate.hashed_pin_merge(report, **bound) == "matched"
    assert gate.merged_candidate(report, **bound) == "unknown"
    assert gate.observe_python_merge(root=args["root"], merged=args["merged"], job=job, trusted=trusted) is None
    for changes in (dict(merge_revision="b" * 40), dict(brief_sha256="b" * 64), dict(python_observation=None),
                    dict(python_observation=(trusted, None)), dict(python_observation=(trusted, "b" * 64)),
                    dict(approval=tuple(proof["approval"]))):
        assert gate.hashed_pin_merge(report, **dict(bound, **changes)) == "unknown"
    assert list(map(_state, trees)) == original


def test_hashed_pin_merge_binds_both_approvals_and_fresh_inputs(hashed_pin_proof):
    from scripts import gitlab_sca as gate
    from tests.test_hashed_pin_smoke import _hashed_merge_inputs

    report, proof = hashed_pin_proof
    args, trusted = _hashed_merge_inputs(proof)
    approval = args["approval"]
    for field in ("before_sha256", "after_sha256", "before_wheel_sha256", "after_wheel_sha256"):
        changed = dict(args, approval=approval._replace(**{field: "f" * 64}))
        assert gate.observe_hashed_pin_merge(report, **changed, trusted=trusted) is None, field
    for field in ("before_sha256", "after_sha256", "wheel_sha256", "declaration_sha256", "export_sha256",
                  "releases_sha256", "advisories_sha256", "brief_sha256", "image"):
        changed = trusted._replace(**{field: "f" * 64})
        assert gate.observe_hashed_pin_merge(report, **args, trusted=changed) is None, field
    for changed in (trusted._replace(job_id="43"), trusted._replace(revision=approval.revision),
                    trusted._replace(python_version="3.11.0"), None):
        assert gate.observe_hashed_pin_merge(report, **args, trusted=changed) is None


@pytest.mark.parametrize("damage", ["revision", "brief", "target", "declaration", "export", "affected", "stale"])
def test_hashed_pin_merge_checks_fresh_job_even_with_new_digest(hashed_pin_proof, tmp_path, damage):
    from scripts import evaluate_ci, gitlab_sca as gate
    from tests.test_hashed_pin_smoke import _hashed_merge_inputs, _sha

    report, proof = hashed_pin_proof
    args, trusted = _hashed_merge_inputs(proof)
    digest = gate.observe_hashed_pin_merge(report, **args, trusted=trusted)
    assert digest
    merged = args["merged"]
    if damage == "declaration":
        (merged / "requirements.in").write_bytes(b"demo>=1.0\n")
    elif damage == "export":
        (merged / "tests/test_version.py").write_bytes(b"# changed\n")
    elif damage == "stale":
        cache = trusted.wheelhouse
        (cache / "demo-1.1-py3-none-any.whl").write_bytes((cache / "demo-1.0-py3-none-any.whl").read_bytes())
    elif damage == "affected":
        rows = read(trusted.advisories)
        rows[0]["affected"][0]["ranges"][0]["events"][-1] = {"fixed": "1.2"}
        database = write(tmp_path / "new.json", rows)
        trusted = trusted._replace(advisories=database, advisories_sha256=_sha(database.read_bytes()))
    revision = "d" * 40 if damage in ("revision", "brief") else trusted.revision
    target = "3.11.0" if damage == "target" else trusted.python_version
    job = evaluate_ci._gitlab_job(shutil.copytree(merged, tmp_path / "other"), trusted.advisories,
                                   revision=revision, review=("--python-version", target))
    if damage == "brief":
        shutil.copyfile(job / "sca-brief.json", args["job"] / "sca-brief.json")
    else:
        args["job"] = job
    assert read(job / "summary.json")["exit_code"] == int(damage == "affected")
    trusted = trusted._replace(brief_sha256=_sha((job / "sca-brief.json").read_bytes()))
    assert gate.observe_hashed_pin_merge(report, **args, trusted=trusted) is None
    assert gate.hashed_pin_merge(report, **args, merge_revision=trusted.revision, brief_sha256=trusted.brief_sha256,
                                 python_observation=(trusted, digest)) == "unknown"


def test_hashed_pin_merge_confirms_fresh_wheel_after_export_walk(hashed_pin_proof, monkeypatch):
    from scripts import gitlab_sca as gate
    from tests.test_hashed_pin_smoke import _hashed_merge_inputs

    report, proof = hashed_pin_proof
    args, trusted = _hashed_merge_inputs(proof)
    wheel = trusted.wheelhouse / "demo-1.1-py3-none-any.whl"
    validate = gate._verified_tree

    def change(*args, **kwargs):
        validate(*args, **kwargs)
        if kwargs["staged"]:
            wheel.write_bytes(b"changed")

    monkeypatch.setattr(gate, "_verified_tree", change)
    assert gate.observe_hashed_pin_merge(report, **args, trusted=trusted) is None
    assert wheel.read_bytes() == b"changed"


def test_hashed_pin_merge_requires_a_new_observation_for_an_updated_snapshot(hashed_pin_proof, tmp_path):
    from scripts import evaluate_ci, gitlab_sca as gate
    from tests.test_hashed_pin_smoke import _hashed_merge_inputs, _sha

    report, proof = hashed_pin_proof
    args, trusted = _hashed_merge_inputs(proof)
    previous = gate.observe_hashed_pin_merge(report, **args, trusted=trusted)
    rows = read(trusted.advisories)
    rows.append(dict(rows[0], id="TEST-2"))
    database = write(tmp_path / "updated.json", rows)
    job = evaluate_ci._gitlab_job(shutil.copytree(args["merged"], tmp_path / "new-runner"), database,
                                   revision=trusted.revision, review=("--python-version", "3.11"))
    args["job"] = job
    pins = trusted._replace(brief_sha256=_sha((job / "sca-brief.json").read_bytes()))
    assert gate.observe_hashed_pin_merge(report, **args, trusted=pins) is None
    pins = pins._replace(advisories=database, advisories_sha256=_sha(database.read_bytes()))
    current = gate.observe_hashed_pin_merge(report, **args, trusted=pins)
    assert previous and current and current != previous
    for digest, expected in ((previous, "unknown"), (current, "matched")):
        assert gate.hashed_pin_merge(report, **args, merge_revision=pins.revision, brief_sha256=pins.brief_sha256,
                                     python_observation=(pins, digest)) == expected


def test_hashed_pin_proof_requires_empty_applied_list_with_recomputed_evidence(hashed_pin_proof):
    from hashlib import sha256
    from scripts import gitlab_sca, repair_rank

    report, args = hashed_pin_proof
    summary = read(report / "summary.json")
    assert summary["applied"] == [] and gitlab_sca.verify_hashed_pin(report, **args)
    for applied in (None, {}, False, 0, ""):
        summary["applied"] = applied
        evidence = repair_rank._receipt(report, summary, lambda path: sha256(path.read_bytes()).hexdigest())
        summary["repair_evidence"] = evidence
        write(report / "summary.json", summary)
        approval = args["approval"]._replace(receipt_sha256=evidence["sha256"])
        assert approval != args["approval"]
        assert not gitlab_sca.verify_hashed_pin(report, **dict(args, approval=approval)), applied


def test_hashed_pin_proof_checks_independent_baseline_and_refuses_request(tmp_path, simulated_hashed_checks):
    from tests.test_hashed_pin_smoke import _check_hashed_request

    _check_hashed_request(tmp_path)
    assert simulated_hashed_checks == ["unittest"] * 4


def _hashed_draft_host(report, proof):
    from types import SimpleNamespace
    from scripts import gitlab_create, gitlab_sca
    from scripts.gitlab_ledger import CreationRecord, DraftLedger
    from tests.test_gitlab_lookup import PID, SRC, TGT, _row

    approval = proof["approval"]
    base, pin = approval.revision, "b" * 40
    identity = (base, pin, approval.receipt_sha256)
    instance = "gitlab.example.invalid"
    delivery = gitlab_create.DraftApproval(instance, PID, SRC, TGT, identity)
    database = report.parent / "hashed-drafts.sqlite"
    DraftLedger.initialize(database)
    host = SimpleNamespace(approval=approval, state=gitlab_create.CurrentRefs(delivery, True, pin, base),
                           identity=identity, pages=[], requests=[], ledger=DraftLedger(database, PID))

    def get_page(path, params):
        host.pages.append((path, params))
        return 200, [], ""

    def create(server, path, fields):
        assert host.ledger.lookup(identity) is None
        host.requests.append((server, path, fields))
        return 201, _row(sha=pin)

    def observe():
        return CreationRecord(instance, PID, identity, SRC, TGT, 7), _row(sha=pin)

    delta = _example_delta(proof["root"], proof["candidate"], base, pin)
    host.params = dict(proof, candidate_revision=pin, delta=delta, delivery=delivery, instance=instance,
                       approval=lambda: host.approval, current=lambda: host.state,
                       get_page=get_page, create=create, observe=observe)

    def attempt(**changes):
        args = dict(host.params, ledger=DraftLedger(database, PID))
        return gitlab_sca.request_hashed_pin_draft(report, **dict(args, **changes))

    host.attempt = attempt
    return host


def _check_explained_hashed_draft(report, proof):
    from tests.test_gitlab_lookup import PID, SRC, TGT

    original = snapshot(report), snapshot(proof["root"]), snapshot(proof["candidate"])
    host = _hashed_draft_host(report, proof)
    assert host.attempt() == "confirmed"
    assert host.ledger.lookup(host.identity) is True
    assert host.attempt() == "existing"
    path = f"/projects/{PID}/merge_requests"
    assert host.pages == [(path, dict(scope="all", state="all", source_branch=SRC, page=1, per_page=100))]
    description = (
        "This draft proposes a dependency update to address a reported vulnerability. "
        "Human review is required.\n\n"
        "### Review this update\n"
        "- [ ] Confirm the trusted wheel origin and approved SHA-256 hash.\n"
        "- [ ] Check that the exact pinned version matches the approved pin.\n"
        "- [ ] Compare baseline and candidate tests and rescan before approval."
    )
    expected = dict(source_branch=SRC, target_branch=TGT, title="Draft: Update dependencies with DepReach",
                    description=description)
    assert host.requests == [("gitlab.example.invalid", path, expected)]
    assert original == (snapshot(report), snapshot(proof["root"]), snapshot(proof["candidate"]))


def test_hashed_pin_draft_rejects_checklist_override_and_mismatched_wheel(hashed_pin_proof):
    host = _hashed_draft_host(*hashed_pin_proof)
    with pytest.raises(TypeError, match="review_kind"):
        host.attempt(review_kind="npm-lock")
    wrong = host.approval._replace(after_wheel_sha256=host.approval.before_wheel_sha256)
    assert host.attempt(approval=lambda: wrong) == "refused"
    assert not host.pages and not host.requests and host.ledger.lookup(host.identity) is False


def test_hashed_pin_draft_requires_distinct_live_authority(hashed_pin_proof):
    from dataclasses import replace

    host = _hashed_draft_host(*hashed_pin_proof)
    delivery, state = host.state.approval, host.state
    wrong = replace(delivery, identity=(*host.identity[:2], "c" * 64))
    for value in (None, True, host.approval, wrong, replace(delivery, project_id=True),
                  replace(delivery, source_branch="refs/heads/test"), replace(delivery, target_branch="main.."),
                  replace(delivery, instance="other.invalid")):
        assert host.attempt(delivery=value) == "refused"
    for value in (None, True, host.approval, replace(state, authorized=1), replace(state, authorized=False),
                  replace(state, approval=wrong), replace(state, source_sha="c" * 40),
                  replace(state, target_sha="c" * 40)):
        host.state = value
        assert host.attempt() == "refused"
    host.state = state
    assert host.attempt(approval=host.approval) == "refused"
    assert host.attempt(delta=host.params["delta"]._replace(complete=False)) == "refused"
    assert host.attempt(approval=lambda: host.approval._replace(receipt_sha256="c" * 64)) == "refused"
    assert host.ledger.lookup(host.identity) is False and not host.pages and not host.requests


@pytest.mark.parametrize("damage", ["permission", "approval", "candidate", "root", "wheel", "checks"])
def test_hashed_pin_draft_rechecks_after_lookup(hashed_pin_proof, damage):
    from dataclasses import replace

    report, proof = hashed_pin_proof
    host = _hashed_draft_host(report, proof)

    def lookup(*args):
        if damage == "permission":
            host.state = replace(host.state, authorized=False)
        elif damage == "approval":
            host.approval = host.approval._replace(before_wheel_sha256="c" * 64)
        elif damage in ("candidate", "root"):
            (proof[damage] / "tests/test_version.py").write_bytes(b"# changed")
        elif damage == "wheel":
            (host.approval.wheelhouse / "demo-1.1-py3-none-any.whl").write_bytes(b"stale")
        else:
            checks = read(report / "verification.json")
            checks["after"]["status"] = "failed"
            write(report / "verification.json", checks)
        return host.params["get_page"](*args)

    assert host.attempt(get_page=lookup) == "refused"
    assert len(host.pages) == 1 and not host.requests and host.ledger.lookup(host.identity) is False


def test_hashed_pin_draft_rechecks_assessment_expiry(tmp_path, simulated_hashed_checks, monkeypatch):
    from datetime import timedelta
    from tests.test_hashed_pin_smoke import _case, _hashed_proof_inputs
    from tests.test_mitigations import _entry, _policy
    from tests.test_python_checker_smoke import _draft_inputs, _refused_draft
    from tests.test_sca_brief import _review_clock

    clock = _review_clock(monkeypatch)
    case = _case(tmp_path)
    inputs = _draft_inputs(case.root, case.wheels)
    review = _entry(advisory="TEST-1", upstream="fix_available", review_by="2030-01-31")
    inputs["mitigations"] = write(tmp_path / "policy.json", _policy(review))
    report = tmp_path / "report"
    summary, _ = _refused_draft(inputs, report)
    host = _hashed_draft_host(report, _hashed_proof_inputs(case, summary))

    def lookup(*args):
        clock.instant += timedelta(seconds=1)
        return host.params["get_page"](*args)

    assert host.attempt(get_page=lookup) == "refused"
    assert len(host.pages) == 1 and not host.requests and host.ledger.lookup(host.identity) is False
    assert host.attempt() == "refused" and len(host.pages) == 1


@pytest.mark.parametrize("mode", ["timeout", "unconfirmed", "late_revocation"])
def test_hashed_pin_draft_unknown_reservation_never_resends(hashed_pin_proof, mode):
    from dataclasses import replace

    host = _hashed_draft_host(*hashed_pin_proof)

    def create(*args):
        reply = host.params["create"](*args)
        if mode == "timeout":
            raise TimeoutError
        return reply

    def current():
        if mode == "late_revocation" and host.ledger.lookup(host.identity) is None:
            return replace(host.state, authorized=False)
        return host.state

    assert host.attempt(current=current, create=create, observe=lambda: None) == "unknown"
    assert host.ledger.lookup(host.identity) is None
    assert host.attempt() == "unknown"
    assert len(host.pages) == 1 and len(host.requests) == int(mode != "late_revocation")


def test_hashed_pin_draft_scoped_lookup_cannot_authorize_creation(hashed_pin_proof):
    from tests.test_gitlab_lookup import _row

    host = _hashed_draft_host(*hashed_pin_proof)
    assert host.attempt(get_page=lambda *_: None) == "unknown"
    assert host.attempt(get_page=lambda *_: (200, [_row(sha="d" * 40)], "")) == "unknown"
    assert host.attempt(get_page=lambda *_: (200, [_row(sha=host.identity[1])], "")) == "existing"
    assert not host.requests and host.ledger.lookup(host.identity) is False


def test_hashed_pin_draft_refuses_failed_comparison_before_lookup(tmp_path, simulated_hashed_checks, monkeypatch):
    from scripts import isolated_tests
    from tests.test_hashed_pin_smoke import _case, _hashed_proof_inputs
    from tests.test_python_checker_smoke import _draft_inputs, _refused_draft

    case = _case(tmp_path)
    inputs = _draft_inputs(case.root, case.wheels)
    baseline, _ = _refused_draft(inputs, tmp_path / "baseline")
    proof = _hashed_proof_inputs(case, baseline)
    invoke = isolated_tests._invoke

    def regression(*args, **kwargs):
        invoke(*args, **kwargs)
        return int(len(simulated_hashed_checks) == 4)

    monkeypatch.setattr(isolated_tests, "_invoke", regression)
    report = tmp_path / "report"
    summary, checks = _refused_draft(inputs, report)
    assert checks["before"]["status"] == "passed" and checks["after"]["status"] == "failed"
    assert "repair_evidence" not in summary
    host = _hashed_draft_host(report, proof)
    assert host.attempt() == "refused"
    assert not host.pages and not host.requests and host.ledger.lookup(host.identity) is False
