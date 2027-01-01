"""Exercise the documented first GitLab job with the actual offline CLI."""
from pathlib import Path
import shlex
import sys

import pytest
import yaml

import depreach
from tests.test_gitlab_sca import no_network, offline


ROOT = Path(__file__).resolve().parents[1]
PIN = "docker.io/akiracry/depreach@sha256:285dc0c032c36ce9b83ab506ce928d623c4f9162024e86e48afbf194d91000b4"
GUIDE = (ROOT / "docs/GITLAB.md").read_text(encoding="utf-8")
PREVIEW = GUIDE.split("## Preview your first GitLab job\n", 1)[1].split("\n## ", 1)[0]


def test_public_preview_links_and_pin():
    container = (ROOT / "docs/CONTAINER.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    anchor = "GITLAB.md#preview-your-first-gitlab-job"
    assert anchor in readme and anchor in container
    for doc in (PREVIEW, container):
        assert PIN in doc and "0.3.26" in doc and "Linux amd64" in doc
    assert "non-root UID 10001" in GUIDE
    assert "CONTAINER.md#from-a-verified-wheel-image-to-gitlab" in GUIDE
    assert "## From a verified wheel image to GitLab" in container


@pytest.mark.parametrize("existing", [False, True])
def test_first_job_preview_and_reviewed_write(tmp_path, existing, monkeypatch, capsys, offline):
    monkeypatch.chdir(tmp_path)
    parent = tmp_path / ".gitlab-ci.yml"
    original = b"verify:\n  script: ['echo ready']\n"
    if existing:
        parent.write_bytes(original)

    assignment, command = PREVIEW.split("```bash\n", 1)[1].split("```", 1)[0].splitlines()
    assert shlex.split(assignment) == ["DEPREACH_IMAGE=" + PIN]
    args = shlex.split(command)
    assert args == ["depreach", "init", ".", "--platform", "gitlab", "--sca", "--image", "$DEPREACH_IMAGE"]
    args[-1] = PIN
    monkeypatch.setattr(sys, "argv", args)
    assert depreach.main() == 0
    preview = capsys.readouterr().out
    assert list(tmp_path.iterdir()) == ([parent] if existing else [])
    workflow = yaml.safe_load(preview)
    assert set(workflow) == {"depreach-sca"}
    job = workflow["depreach-sca"]
    assert job["image"] == {"name": PIN, "entrypoint": [""]}
    assert job["stage"] == (".pre" if existing else "test")
    assert not any(word in preview.lower() for word in ("token", "password", "secret", "$depreach_image", ":latest"))

    write = GUIDE.split("## Start a new pipeline", 1)[1].split("```bash\n", 1)[1].split("```", 1)[0]
    assert shlex.split(write) == [*shlex.split(command), "--write"]
    monkeypatch.setattr(sys, "argv", [*args, "--write"])
    assert depreach.main() == 0
    output = tmp_path / "depreach.gitlab-ci.yml" if existing else parent
    assert output.read_text(encoding="utf-8") == preview
    if existing:
        assert parent.read_bytes() == original
