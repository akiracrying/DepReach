import io
import json
import sys

import pytest

import depreach
from scripts.reachability_result import result
from tests.test_npm_bundle import bundle, launcher


@pytest.mark.parametrize("state, exit_code", [(None, 0), ("no_path_found", 1), ("reachable", 2), ("unknown", 3), ("unsupported", 3)])
def test_pipeline_reports_and_exit_code(tmp_path, monkeypatch, state, exit_code):
    monkeypatch.chdir(tmp_path)
    app = tmp_path / "app"
    app.mkdir()
    (app / "app.py").write_text("def run(): pass\n", encoding="utf-8")
    (app / "requirements.txt").write_text("demo==1\n", encoding="utf-8")

    def bom(_, output):
        with open(output, "w", encoding="utf-8") as stream:
            json.dump({"bomFormat": "CycloneDX", "components": [{"name": "demo", "purl": "pkg:pypi/demo@1"}]}, stream)
        return True

    monkeypatch.setattr(depreach, "generate_sbom_python", bom)
    monkeypatch.setattr(depreach, "_run_with_timed_status", lambda _, fn, **kwargs: fn())
    monkeypatch.setattr(depreach, "show_logo", lambda: True)
    monkeypatch.setattr(depreach, "print_vulns", lambda _: None)
    monkeypatch.setattr(depreach, "prepare_source_context", lambda *a, **kw: {"sources": [], "issues": [], "complete": True, "fingerprint": "fixture"})
    findings = [{"cve": "CVE-X", "package": "demo", "purl": "pkg:pypi/demo@1", "references": []}] if state else []
    monkeypatch.setattr(depreach, "check_vulnerabilities_from_sbom", lambda *args: findings)

    def analyze(*args, **kwargs):
        assert kwargs["project_dir"] == str(app)
        assert kwargs["library_source"] == str(app)
        return result(state)

    monkeypatch.setattr(depreach, "check_reachability", analyze)
    _, actual = depreach.run(str(app), skip_update=True, sarif_path="result.sarif", package_sources={"pkg:pypi/demo@1": str(app)})
    assert actual == exit_code
    assert (tmp_path / "reports/app/report.html").is_file()
    stored = json.loads((tmp_path / "reports/app/report.json").read_text(encoding="utf-8"))
    sarif = json.loads((tmp_path / "result.sarif").read_text(encoding="utf-8"))
    if state:
        assert stored[0]["reachability"]["status"] == state
        assert sarif["runs"][0]["results"][0]["properties"]["reachabilityStatus"] == state


def test_invalid_directory_or_jobs_fails_before_scan(tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        depreach.run(str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="at least 1"):
        depreach.run(str(tmp_path), jobs=0)


def test_next_step_dispatch_and_help_never_start_a_scan(tmp_path, monkeypatch, capsys):
    from scripts import sca_brief

    def forbidden(*args, **kwargs):
        pytest.fail("The review helper must not start a scan")

    monkeypatch.chdir(tmp_path)
    for name in ("run", "init_cache", "update_vdb", "show_logo"):
        monkeypatch.setattr(depreach, name, forbidden)
    stream = io.TextIOWrapper(io.BytesIO(b"private-input"))
    monkeypatch.setattr(sys, "stdin", stream)
    monkeypatch.setattr(sys, "argv", ["depreach", "--help"])
    with pytest.raises(SystemExit) as exc:
        depreach.main()
    assert exc.value.code == 0 and "depreach next-step" in capsys.readouterr().out
    for option in ("-h", "--help"):
        monkeypatch.setattr(sys, "argv", ["depreach", "next-step", option])
        assert depreach.main() == 0
        help_text = capsys.readouterr().out
        assert "depreach next-step" in help_text and "stdin" in help_text and "scan exit code" in help_text
    for extra in ([str(tmp_path)], ["--help", "private"], ["--next-step"], ["--output", "private"]):
        monkeypatch.setattr(sys, "argv", ["depreach", "next-step", *extra])
        assert depreach.main() == 4
        assert capsys.readouterr() == (sca_brief._UNAVAILABLE + "\n", "")
    assert stream.tell() == 0
    monkeypatch.setattr(sys, "argv", ["depreach", "next-step"])
    assert depreach.main() == 4 and stream.tell() > 0
    assert capsys.readouterr() == (sca_brief._UNAVAILABLE + "\n", "")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("args", [["next-step"], ["next-step", "--help"]])
def test_npm_forwards_next_step_with_stdin_and_no_extra_flags(launcher, args):
    # The authored launcher fixture substitutes the child process and denies network access.
    run, _ = launcher
    process = run(*args, offline_env=True)
    assert process.returncode == 37 and not process.stderr
    call = json.loads(process.stdout)
    assert call["stdio"] == "inherit" and call["shell"] is False
    command = call["args"]
    index = command.index("depreach")
    assert "--offline" in command[:index] and "--no-python-downloads" in command[:index]
    assert command[index + 1:] == args
