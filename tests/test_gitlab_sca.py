"""Generate a read-only GitLab SCA pipeline from a reviewed scanner image."""
import sys

import pytest
import yaml

import depreach
from scripts import ci_setup
from tests.test_ci_setup import GL, IMAGE, offline, preview


SCA = [*GL, "--sca"]


def test_sca_dispatch_preview_and_write(tmp_path, capsys, monkeypatch):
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


def test_sca_include_preserves_edits_and_ignores_github_workflows(tmp_path, capsys):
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
def test_sca_rejects_unsupported_options(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *SCA, *extra, "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())
