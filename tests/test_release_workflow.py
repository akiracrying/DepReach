"""Run the trusted pre-upload digest gate against authored artifacts only."""
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from scripts import release_check
from tests.test_release_check import checkout, dist, SHA, TAG, TEXT, WHEEL


WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"
JOBS = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_gate_order_and_minimal_authority():
    build = JOBS["build"]
    assert build["outputs"]["manifest-sha256"] == "$" + "{{ steps.seal.outputs.digest }}"
    sequence = "\n".join(step.get("run", "") for step in build["steps"])
    stamp = 'python -I scripts/action_pin.py --sha "$GITHUB_SHA" --repository "$GITHUB_REPOSITORY"'
    assert sequence.index("scripts.release_check --tag") < sequence.index(stamp) < sequence.index("python -m build")
    assert sequence.index("pip install dist/") < sequence.index("depreach init . --daily")
    assert 'grep -F "akiracrying/DepReach@$GITHUB_SHA" pinned.yml' in sequence
    assert sequence.index("release_check.py") < sequence.index("pip install dist/") < sequence.index("cmp ")
    token, oidc = JOBS["publish-token"], JOBS["publish-oidc"]
    assert token["permissions"] == {"contents": "read"}
    assert oidc["permissions"] == {"contents": "read", "id-token": "write"} and oidc["environment"] == "pypi"
    assert token["steps"][1] == oidc["steps"][1]
    for job in (token, oidc):
        download, verify, publish = job["steps"]
        assert download["uses"].startswith("actions/download-artifact@")
        assert "commits/main" in verify["run"] and "commits/$GITHUB_REF_NAME" in verify["run"]
        assert publish["uses"].startswith("pypa/gh-action-pypi-publish@")
        assert job["needs"] == "build"


@pytest.mark.parametrize("change", ["", "wheel", "tag", "sha", "notes", "manifest", "extra"])
def test_verify_before_upload_rejects_mismatched_download(dist, monkeypatch, change):
    manifest = release_check.check_release(TAG, SHA, SHA, dist)
    path = Path("manifest.json")
    path.write_text(json.dumps(manifest), encoding="utf-8")
    Path("notes.md").write_bytes(TEXT)
    monkeypatch.setenv("GITHUB_REF_NAME", TAG)
    monkeypatch.setenv("GITHUB_SHA", SHA)
    monkeypatch.setenv("MANIFEST_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    if change == "wheel":
        (dist / WHEEL).write_bytes(b"other")
    elif change == "tag":
        monkeypatch.setenv("GITHUB_REF_NAME", "v2.0.0")
    elif change == "sha":
        monkeypatch.setenv("GITHUB_SHA", "e" * 40)
    elif change == "notes":
        Path("notes.md").write_bytes(b"unreviewed")
    elif change == "manifest":
        path.write_text(json.dumps(manifest, indent=2))
    elif change == "extra":
        (dist / "old.whl").write_bytes(b"old")
    source = JOBS["publish-token"]["steps"][1]["run"].split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    gate = compile(source, "release.yml:verify", "exec")
    if change:
        with pytest.raises(SystemExit):
            exec(gate, {})
    else:
        exec(gate, {})
