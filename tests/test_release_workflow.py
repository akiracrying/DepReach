"""Run the trusted pre-upload digest gate against authored artifacts only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
import yaml

from scripts import release_check
from tests.test_release_check import checkout, dist, SHA, TAG, TEXT, WHEEL


WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"
JOBS = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_main_runs_one_matrix_and_only_the_verified_commit_can_receive_a_tag():
    release = yaml.safe_load(WORKFLOW.read_bytes())
    tests = yaml.safe_load(WORKFLOW.with_name("tests.yml").read_bytes())
    assert release[True] == {"push": {"branches": ["main"], "tags": ["v*"]}}
    assert tests[True]["push"] == {"branches": ["**", "!main"]}
    assert "workflow_call" in tests[True] and "pull_request" in tests[True]
    assert release["permissions"] == {"contents": "read"}
    assert JOBS["checks"] == {"uses": "./.github/workflows/tests.yml",
                              "permissions": {"contents": "read", "actions": "read"}}
    assert JOBS["build"]["needs"] == "checks" and JOBS["tag"]["needs"] == "build"
    assert JOBS["build"]["if"] == "github.repository == 'akiracrying/DepReach'"
    assert {name for name, job in JOBS.items() if job.get("permissions", {}).get("contents") == "write"} == {
        "tag", "github-release"}
    assert not any("uses" in step for step in JOBS["tag"]["steps"])
    build = JOBS["build"]
    assert build["outputs"]["tag"] == "${{ steps.version.outputs.tag }}"
    assert build["outputs"]["npm-sha256"] == "${{ steps.npm.outputs.digest }}"
    npm = next(step for step in build["steps"] if step.get("id") == "npm")
    assert "--release-archive" in npm["run"] and "npm install --offline --ignore-scripts" in npm["run"]
    assert 'cmp npm.yml "$RUNNER_TEMP/sca.yml"' in npm["run"]
    steps = JOBS["github-release"]["steps"]
    assert "NPM_SHA256" in steps[-3]["env"]
    assert 'npm/depreach-${RELEASE_TAG#v}.tgz' in steps[-1]["run"]


@pytest.mark.skipif(os.name == "nt", reason="Run the tag guard with a fake gh function under Ubuntu Bash")
@pytest.mark.parametrize("event,tip,existing,created,success", [
    ("heads/main", SHA, "", True, True),
    ("heads/main", SHA, SHA, False, True),
    ("tags/v1.2.3", SHA, "", False, False),
    ("heads/other", SHA, "", False, False),
    ("heads/main", "c" * 40, "", False, False),
    ("heads/main", SHA, "b" * 40, False, False),
])
def test_checked_tag_is_never_moved(tmp_path, event, tip, existing, created, success):
    mock = """
    gh() {
      case "$2" in
        */commits/main) echo "$TIP" ;;
        */git/ref/tags/*) [[ -n "$EXISTING" ]] ;;
        */git/refs)
          [[ "$*" == "api repos/example/repo/git/refs -f ref=refs/tags/$RELEASE_TAG -f sha=$GITHUB_SHA --silent" ]]
          echo "$GITHUB_SHA" > created
          EXISTING=$GITHUB_SHA ;;
        */commits/refs/tags/*) echo "$EXISTING" ;;
        *) exit 99 ;;
      esac
    }
    """
    result = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", mock + JOBS["tag"]["steps"][0]["run"]],
                            cwd=tmp_path, env={"GITHUB_REF": "refs/" + event, "TIP": tip, "EXISTING": existing,
                                              "GITHUB_REPOSITORY": "example/repo", "GITHUB_SHA": SHA,
                                              "RELEASE_TAG": "v1.2.3"})
    assert (result.returncode == 0) is success
    assert (tmp_path / "created").exists() is created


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
        assert "commits/main" in verify["run"] and "commits/refs/tags/$RELEASE_TAG" in verify["run"]
        assert publish["uses"].startswith("pypa/gh-action-pypi-publish@")
        assert job["needs"] == ["build", "tag"]


@pytest.mark.parametrize("change", ["", "wheel", "tag", "sha", "notes", "manifest", "extra", "npm", "missing"])
def test_verify_before_upload_rejects_mismatched_download(dist, monkeypatch, change):
    manifest = release_check.check_release(TAG, SHA, SHA, dist)
    path = Path("manifest.json")
    path.write_text(json.dumps(manifest), encoding="utf-8")
    Path("notes.md").write_bytes(TEXT)
    monkeypatch.setenv("GITHUB_REF_NAME", "main")
    monkeypatch.setenv("RELEASE_TAG", TAG)
    monkeypatch.setenv("GITHUB_SHA", SHA)
    monkeypatch.setenv("MANIFEST_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    archive = Path("npm/depreach-1.2.3.tgz")
    archive.parent.mkdir()
    monkeypatch.setenv("NPM_SHA256", hashlib.sha256(b"example").hexdigest())
    if change != "missing":
        archive.write_bytes(b"modified" if change == "npm" else b"example")
    if change == "wheel":
        (dist / WHEEL).write_bytes(b"other")
    elif change == "tag":
        monkeypatch.setenv("RELEASE_TAG", "v2.0.0")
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


def test_release_page_links_use_the_verified_tag(tmp_path, monkeypatch):
    steps = JOBS["github-release"]["steps"]
    render, publish = steps[-2:]
    assert render["env"]["RELEASE_TAG"] == publish["env"]["RELEASE_TAG"] == "${{ needs.build.outputs.tag }}"
    assert "--notes-file github-notes.md" in publish["run"]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/project")
    monkeypatch.setenv("RELEASE_TAG", "v1.2.3")
    examples = (
        "[external](https://example.org/) [local](#details)\n"
        "![image](../GUIDE.md) and ](../GUIDE.md) outside a link\n"
        "``[nested](../GUIDE.md#section)`` and <!-- [hidden](../GUIDE.md) -->\n"
        "~~~md\n[code](../GUIDE.md)\n~~~\n"
        "`[inline](../GUIDE.md)`\n```md\n[code](../GUIDE.md)\n```\n"
    )
    original = (
        "[save](../GITLAB.md#persist-delivery-across-retries) "
        "[guide](../service-maintenance.md) [home](../../README.md)\n" + examples
    )
    Path("notes.md").write_bytes(original.encode())
    script = render["run"].split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
    exec(compile(script, "release.yml:links", "exec"), {})
    base = "https://github.com/example/project/blob/v1.2.3/"
    assert Path("github-notes.md").read_text(encoding="utf-8") == (
        f"[save]({base}docs/GITLAB.md#persist-delivery-across-retries) "
        f"[guide]({base}docs/service-maintenance.md) [home]({base}README.md)\n" + examples
    )
    assert Path("notes.md").read_bytes() == original.encode()
