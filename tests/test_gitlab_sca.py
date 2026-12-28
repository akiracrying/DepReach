"""Generate a read-only GitLab SCA pipeline from a reviewed scanner image."""
from pathlib import Path
import shlex
import subprocess
import sys

import pytest
import yaml

import depreach
from scripts import ci, ci_setup, sca_brief
from tests.test_ci import read
from tests.test_ci_setup import GL, IMAGE, preview
from tests.test_container import fixture
from tests.test_fleet import offline


SCA = [*GL, "--sca"]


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
    ["--watch", "any"], ["--python-version", "3.11"], ["--node-draft"], ["--ai-preview"],
    ["--reachability"], ["--action-sha", "a" * 40], ["--fetch-kev"], ["--draft-image", IMAGE],
])
def test_sca_rejects_unsupported_options(tmp_path, extra, offline):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *SCA, *extra, "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


def test_sca_brief_contract_and_distribution(tmp_path, capsys, offline):
    workflow, _ = preview(tmp_path, capsys, *SCA)
    script, = workflow["depreach-sca"]["script"]
    assert script.count("env -i HOME=") == script.count("/opt/depreach/bin/python -I -B -m ") == 2
    assert script.count(">/dev/null 2>&1") == 2
    assert script.index("0|1|3)") < script.index("require_reports summary.json") < script.index(
        'scripts.sca_brief "$report"') < script.index("require_reports sca-brief.json sca-brief.md")
    assert script.endswith('exit "$status"\n')
    assert all(word not in script for word in ("--live", "DEPREACH_CALLS", "explain", "cat "))
    plain, _ = preview(tmp_path, capsys, *GL)
    assert "sca_brief" not in plain["depreach-review"]["script"][0]
    root = Path(__file__).resolve().parents[1]
    assert (root / "scripts/sca_brief.py").is_file()
    assert 'packages = ["scripts"]' in (root / "pyproject.toml").read_text(encoding="utf-8")
    assert "recursive-include scripts *.py" in (root / "MANIFEST.in").read_text(encoding="utf-8")
    assert "!scripts/*.py" in (root / ".dockerignore").read_text(encoding="utf-8")
    assert "COPY scripts/*.py" in (root / "Dockerfile").read_text(encoding="utf-8")


@pytest.mark.parametrize("threshold,strict,code", [("never", False, 0), ("high", False, 1), ("never", True, 3)])
def test_offline_brief_preserves_scan_result(fixture, threshold, strict, code, offline):
    source, output, _, db = fixture
    report = output / "report"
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


@pytest.mark.skipif(sys.platform != "linux", reason="Run the generated POSIX job on Linux")
@pytest.mark.parametrize("case,expected", [
    ("pass", 0), ("blocked", 1), ("incomplete", 3), ("scan-error", 7),
    ("no-report", 4), ("brief-error", 4), ("no-brief", 4),
])
def test_generated_shell(fixture, capsys, case, expected):
    source, output, cache, db = fixture
    args = ["--fail-on", "high" if case == "blocked" else "never"]
    if case == "incomplete":
        args.append("--require-complete")
    workflow, _ = preview(source, capsys, *SCA, *args)
    script, = workflow["depreach-sca"]["script"]
    # Replace the image interpreter with the installed CLI and a trusted snapshot.
    # Fail selected steps at the boundary without ever invoking a registry.
    wrapper = output / "python"
    wrapper.write_text(f"""\
set -eu
echo 'scanned-text-sentinel'
echo 'scanned-text-sentinel' >&2
test -z "${{IF_LEAKED-}}" || exit 91
case "$4" in
  depreach)
    case {case} in
      scan-error) exit 7 ;;
      no-report) exit 0 ;;
    esac
    exec {shlex.quote(sys.executable)} "$@" --offline --advisories {shlex.quote(str(db))} ;;
  scripts.sca_brief)
    touch {shlex.quote(str(output / "attempted"))}
    case {case} in
      brief-error) exit 1 ;;
      no-brief) exit 0 ;;
    esac
    exec {shlex.quote(sys.executable)} "$@" ;;
  *) exit 92 ;;
esac
""", encoding="utf-8")
    script = script.replace("/opt/depreach/bin/python", "/bin/sh " + shlex.quote(str(wrapper)))
    script = script.replace("/tmp/depreach.XXXXXXXX", shlex.quote(str(cache / "depreach.XXXXXXXX")))
    env = {"CI_PROJECT_DIR": str(source), "CI_JOB_ID": "42", "IF_LEAKED": "unexpected"}
    result = subprocess.run(["/bin/sh", "-ec", script], env=env, cwd=source, capture_output=True, timeout=90)
    logs = result.stdout + result.stderr
    assert result.returncode == expected, logs
    assert b"scanned-text-sentinel" not in logs and b"TEST-CONTAINER-1" not in logs
    assert (output / "attempted").exists() is (case not in ("scan-error", "no-report"))
    if expected in (0, 1, 3):
        report = source / ".depreach-ci/42"
        assert read(report / "summary.json")["exit_code"] == read(report / "sca-brief.json")["scan_exit_code"] == expected
        assert (report / "sca-brief.md").stat().st_size
    elif case in ("no-report", "no-brief"):
        assert b"missing required artifact" in logs
    elif case == "brief-error":
        assert b"could not generate" in logs
