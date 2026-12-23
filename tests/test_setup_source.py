"""Verify advisory source selection in generated YAML without starting jobs."""
from pathlib import Path

import pytest
import yaml

from scripts import ci_setup
from tests.test_ci_profile import _file, _python
from tests.test_ci_setup import ACTION, COMMIT, GH, GL, IMAGE
from tests.test_component_setup import _preview, repo
from tests.test_mixed_setup import _MOD


_WATCH = "akiracrying/DepReach/watch@" + COMMIT
_OSV = ["--source", "osv"]


def _warning(output):
    assert "package names and versions" in output.err and "OSV API" in output.err
    assert output.err.count("api.osv.dev") == 1 and "api.osv.dev" not in output.out
    assert all(value not in output.err for value in ("private-service", "private-api", "private-worker"))


@pytest.mark.parametrize("flags,expected", [
    ([], 1), (["--new-only", "--ai-preview", "--fetch-kev"], 2),
    (["--python-draft", "pytest"], 1), (["--node-draft"], 1),
    (["--draft-image", IMAGE], 1), (["--cargo-draft", IMAGE], 1),
    (["--watch", "any", "--watch-mitigations", "--watch-registry", "npm", "--require-complete"], 2),
    (["--autofix", "--daily", "--ai-preview"], 3),
    (["--autopilot", "--ai-preview", "--fail-on-supply-chain"], 6),
])
def test_source_reaches_only_scan_and_recheck_steps(repo, capsys, flags, expected):
    _python(repo / "private-api")
    _file(repo, "private-worker/go.mod", _MOD)
    argv = [*GH, *flags]
    original, default = _preview(repo, capsys, argv)
    _, explicit = _preview(repo, capsys, [*argv, "--source", "vdb"])
    assert default == explicit and "api.osv.dev" not in default.err
    workflows, output = _preview(repo, capsys, [*argv, *_OSV])
    _warning(output)
    scans = 0
    for workflow in workflows:
        for job in workflow["jobs"].values():
            for step in job["steps"]:
                inputs = step.get("with", {})
                if step.get("uses") not in {ACTION, _WATCH}:
                    assert "source" not in inputs
                    continue
                assert inputs.pop("source") == "osv"
                scans += 1
                if step["uses"] == _WATCH and "--autopilot" in flags:
                    events = "new_advisory,severity_changed,fix_hints_changed"
                    assert inputs["fail-on-event"] == events + ",go_import_match"
                    inputs["fail-on-event"] = events
    assert scans == expected
    assert workflows == original  # No extra permissions, registry access or other changes.


@pytest.mark.parametrize("included", [False, True])
def test_gitlab_explicit_osv_is_one_cli_option(repo, capsys, included):
    if included:
        _file(repo, ".gitlab-ci.yml", "# private-service")
    args = [*GL, "--fail-on", "high", "--fetch-epss", "--python-version", "3.11"]
    _, default = _preview(repo, capsys, args)
    _, explicit = _preview(repo, capsys, [*args, "--source", "vdb"])
    assert default == explicit and "--source" not in default.out
    (workflow,), output = _preview(repo, capsys, [*args, *_OSV])
    _warning(output)
    script, = workflow["depreach-review"]["script"]
    assert script.count(" --source osv") == 1 and output.out.replace(" --source osv", "") == default.out


@pytest.mark.parametrize("source", [[], ["--source", "vdb"]])
def test_go_import_event_requires_osv_before_writing(repo, capsys, source):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([*GH, "--watch", "new_advisory", "--watch", "go_import_match", *source, "--write"])
    assert exc.value.code == 2 and "--source osv" in capsys.readouterr().err
    assert not (repo / ".github").exists()


def test_standalone_watch_preserves_selected_events(repo, capsys):
    flags = [*GH, *_OSV, "--watch", "go_import_match", "--watch", "new_advisory"]
    (workflow,), output = _preview(repo, capsys, flags)
    _warning(output)
    steps = {step["id"]: step["with"] for step in workflow["jobs"]["monitor"]["steps"] if "id" in step}
    assert steps["scan"] == {"source": "osv", "fail-on": "never"}
    assert steps["watch"]["source"] == "osv" and steps["watch"]["fail-on-event"] == "go_import_match,new_advisory"
    assert "source" not in steps["history"]


def test_actions_accept_the_generated_advisory_source():
    root = Path(__file__).resolve().parents[1]
    for name in ("action.yml", "watch/action.yml"):
        action = yaml.safe_load((root / name).read_bytes())
        assert action["inputs"]["source"]["default"] == "vdb"
        assert any("${{ inputs.source }}" in step.get("env", {}).values() for step in action["runs"]["steps"])
