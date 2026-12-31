"""Exercise the image release gates with local fixtures and a fake Docker client."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request
import zipfile

import pytest
import yaml

from scripts import release_check
from tests.test_container import _image_bash, _local_smoke_record
from tests.test_release_check import SHA, TAG, WHEEL, checkout, dist


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/publish-image.yml").read_bytes())
VERIFY, PUBLISH = (WORKFLOW["jobs"][key] for key in ("verify", "publish"))
RELEASE = next(s for s in VERIFY["steps"] if s.get("id") == "release")
CHECK = next(s for s in VERIFY["steps"] if "git merge-base" in s.get("run", ""))
PUSH = PUBLISH["steps"][-1]
MAIN = "c" * 40
IMAGE = "sha256:" + "ab" * 32
API = "https://api.github.com/repos/akiracrying/DepReach"
DOWNLOAD = f"https://github.com/akiracrying/DepReach/releases/download/{TAG}/"
PYPI = f"https://pypi.org/pypi/depreach/{TAG[1:]}/json"


def test_manual_release_has_one_protected_writer_and_one_build():
    assert list(WORKFLOW[True]) == ["workflow_dispatch"]
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert WORKFLOW["env"]["MANIFEST_SHA256"] == "${{ vars.DEPREACH_GHCR_MANIFEST_SHA256 }}"
    assert VERIFY["if"] == "github.repository == 'akiracrying/DepReach' && github.ref == 'refs/heads/main'"
    assert "permissions" not in VERIFY and "github.token" not in str(VERIFY)
    assert PUBLISH["needs"] == "verify" and PUBLISH["environment"] == "ghcr"
    assert PUBLISH["permissions"] == {"contents": "read", "packages": "write"}
    for job in (VERIFY, PUBLISH):
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch("actions/[a-z-]+@[0-9a-f]{40}", step["uses"])
                if step["uses"].startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] is False
            assert "${{" not in step.get("run", "")
    verify = VERIFY["steps"]
    smoke = next(s for s in verify if s.get("id") == "smoke")
    assert verify.index(RELEASE) < verify.index(CHECK) < verify.index(smoke)
    assert 'git merge-base --is-ancestor "$RELEASE_SHA" "$GITHUB_SHA"' in CHECK["run"]
    assert 'git checkout --detach "$RELEASE_SHA"' in CHECK["run"]
    assert 'verify-wheel-image.sh "$wheel" "$WHEEL_SHA256" "${RELEASE_TAG#v}" "$RELEASE_SHA"' in smoke["run"]
    assert '--export "$RUNNER_TEMP/export"' in smoke["run"]
    assert smoke["env"]["PYTHON_IMAGE"] in (ROOT / "tests/containers/verify-wheel-image.sh").read_text()
    assert verify[-1]["with"]["path"] == "${{ runner.temp }}/export"
    assert VERIFY["outputs"]["receipt"] == "${{ steps.smoke.outputs.receipt }}"
    assert VERIFY["outputs"]["artifact"] == "${{ steps.upload.outputs.artifact-id }}"
    receive, load, recheck, push = PUBLISH["steps"][-4:]
    assert receive["with"]["artifact-ids"] == "${{ needs.verify.outputs.artifact }}"
    assert load["env"] == {"RECEIPT_SHA256": "${{ needs.verify.outputs.receipt }}",
                           "WHEEL_SHA256": "${{ needs.verify.outputs.wheel }}"}
    assert load["run"].index("verify-image-export.py") < load["run"].index("docker image load")
    assert recheck == RELEASE and push["env"]["IMAGE_ID"] == "${{ steps.load.outputs.image }}"
    assert "github.token" not in str(PUBLISH["steps"][:-1])
    assert not any(word in str(PUBLISH) for word in ("docker build ", "pip install", "verify-wheel-image.sh"))


@pytest.fixture
def published(dist, monkeypatch, tmp_path):
    record = release_check.check_release(TAG, SHA, SHA, dist)
    manifest = (json.dumps(record, sort_keys=True) + "\n").encode()
    responses = {
        API + "/releases/tags/" + TAG: {"tag_name": TAG, "draft": False, "prerelease": False, "published_at": "today"},
        API + "/git/ref/tags/" + TAG: {"object": {"sha": SHA}},
        API + "/git/ref/heads/main": {"object": {"sha": MAIN}},
        DOWNLOAD + "manifest.json": manifest,
        PYPI: {"info": {"version": TAG[1:]}, "urls": [
            {"filename": item["name"], "yanked": False, "digests": {"sha256": item["sha256"]}}
            for item in record["artifacts"]]},
    }
    for path in dist.iterdir():
        responses[DOWNLOAD + path.name] = path.read_bytes()

    def fetch(url, timeout):
        data = responses[url]
        return io.BytesIO(data if isinstance(data, bytes) else json.dumps(data).encode())

    monkeypatch.setattr(urllib.request, "urlopen", fetch)
    temp = tmp_path / "runner"
    temp.mkdir()
    for key, value in {"RELEASE_TAG": TAG, "RELEASE_SHA": SHA, "GITHUB_SHA": MAIN, "RUNNER_TEMP": str(temp),
                       "MANIFEST_SHA256": hashlib.sha256(manifest).hexdigest(),
                       "GITHUB_OUTPUT": str(temp / "output")}.items():
        monkeypatch.setenv(key, value)
    return responses, temp


def check_archives():
    body = CHECK["run"].split("<<'PY'\n")[1].split("\nPY")[0]
    exec(body, {})


def test_previous_published_commit_and_archives_must_match(published, monkeypatch):
    responses, temp = published
    monkeypatch.setitem(sys.modules, "release_check", release_check)
    monkeypatch.setattr(sys, "path", list(sys.path))
    exec(RELEASE["run"], {})
    assert (temp / "output").read_text().strip() == "wheel=" + hashlib.sha256(responses[DOWNLOAD + WHEEL]).hexdigest()
    check_archives()
    (temp / "dist" / WHEEL).write_bytes(b"replacement")
    with pytest.raises(zipfile.BadZipFile):
        check_archives()


@pytest.mark.parametrize("change", ["tag", "sha", "approval", "moved", "stale", "draft", "prerelease",
                                    "yanked", "hash", "duplicate", "wheel", "manifest", "other_commit"])
def test_untrusted_or_changed_release_cannot_supply_a_wheel(published, monkeypatch, change):
    responses, temp = published
    if change == "tag":
        monkeypatch.setenv("RELEASE_TAG", "v01.2.3\nother")
    elif change == "sha":
        monkeypatch.setenv("RELEASE_SHA", "0" * 40)
    elif change == "approval":
        monkeypatch.setenv("MANIFEST_SHA256", "")
    elif change == "moved":
        responses[API + "/git/ref/tags/" + TAG]["object"]["sha"] = MAIN
    elif change == "stale":
        responses[API + "/git/ref/heads/main"]["object"]["sha"] = SHA
    elif change in {"draft", "prerelease"}:
        responses[API + "/releases/tags/" + TAG][change] = True
    elif change == "yanked":
        responses[PYPI]["urls"][0]["yanked"] = True
    elif change == "hash":
        responses[PYPI]["urls"][1]["digests"]["sha256"] = "1" * 64
    elif change == "duplicate":
        responses[PYPI]["urls"][1] = responses[PYPI]["urls"][0]
    elif change == "wheel":
        responses[DOWNLOAD + WHEEL] += b"changed"
    elif change == "manifest":
        responses[DOWNLOAD + "manifest.json"] += b" "
    else:
        raw = responses[DOWNLOAD + "manifest.json"].replace(SHA.encode(), MAIN.encode())
        responses[DOWNLOAD + "manifest.json"] = raw
        monkeypatch.setenv("MANIFEST_SHA256", hashlib.sha256(raw).hexdigest())
    with pytest.raises(SystemExit, match="Unverified"):
        exec(RELEASE["run"], {})
    assert not (temp / "output").exists()


def test_image_steps_are_valid_bash():
    for job in (VERIFY, PUBLISH):
        for step in job["steps"]:
            if step.get("shell") == "bash":
                subprocess.run([*_image_bash(), "-n"], input=step["run"].encode(), check=True, timeout=15)

@pytest.mark.parametrize("change", ["valid", "receipt", "archive", "platform"])
def test_verify_before_load_and_require_the_same_linux_image(tmp_path, change):
    load = next(s for s in PUBLISH["steps"] if s.get("id") == "load")
    export = tmp_path / "export"
    export.mkdir()
    raw = b"opaque transfer"
    wheel = "c" * 64
    receipt = json.dumps({
        "schema": "depreach.local-image-export.v1",
        "smoke": _local_smoke_record(TAG[1:], SHA, wheel, IMAGE),
        "archive": {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
    }).encode()
    (export / "receipt.json").write_bytes(receipt + (b" " if change == "receipt" else b""))
    (export / "image.tar").write_bytes(raw[::-1] if change == "archive" else raw)
    mock = """
    python() { "$INTERPRETER" "$@"; }
    docker() {
      case "$1 $2" in
        "image load") [[ $4 == "$RUNNER_TEMP/export/image.tar" ]] && echo load > "$RUNNER_TEMP/loaded" ;;
        "image inspect") [[ $5 == "$IMAGE_ID" ]] && echo "$IMAGE_ID linux/$ARCH" ;;
        *) exit 99 ;;
      esac
    }
    """
    env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {}
    result = subprocess.run([*_image_bash(), "-c", mock + load["run"]], cwd=ROOT, timeout=15, env={
        **env, "INTERPRETER": Path(sys.executable).as_posix(), "RUNNER_TEMP": tmp_path.as_posix(),
        "IMAGE_ID": IMAGE, "RELEASE_TAG": TAG, "RELEASE_SHA": SHA, "WHEEL_SHA256": wheel,
        "RECEIPT_SHA256": hashlib.sha256(receipt).hexdigest(), "GITHUB_OUTPUT": (tmp_path / "output").as_posix(),
        "ARCH": "arm64" if change == "platform" else "amd64",
    })
    assert (tmp_path / "loaded").exists() == (change in {"valid", "platform"})
    assert (result.returncode == 0) == (tmp_path / "output").exists() == (change == "valid")


@pytest.mark.parametrize("change", ["valid", "approval", "tag", "digest", "config", "index", "pull"])
def test_only_the_tested_single_platform_pin_reaches_the_summary(tmp_path, change):
    manifest = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": IMAGE if change != "config" else "sha256:" + "cd" * 32}}
    if change == "index":
        manifest["manifests"] = []
    raw = json.dumps(manifest).encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    (tmp_path / "remote").write_bytes(raw + (b" " if change == "digest" else b""))
    mock = """
    python() { "$INTERPRETER" "$@"; }
    docker() {
      echo "$1" >> calls
      case "$1 $2" in
        "image tag") [[ $3 == "$IMAGE_ID" && $4 == ghcr.io/akiracrying/depreach:v1.2.3-7-1 ]] ;;
        "image inspect")
          if [[ $CHANGE == tag || ($CHANGE == pull && $5 == *@*) ]]; then echo wrong; else echo "$IMAGE_ID"; fi ;;
        "login ghcr.io") cat >/dev/null ;;
        "logout ghcr.io") true ;;
        "push --platform") echo "v1.2.3-7-1: digest: $DIGEST size: 1024" ;;
        "buildx imagetools") [[ $5 == "ghcr.io/akiracrying/depreach@$DIGEST" ]] && cat remote ;;
        "pull --platform") [[ $4 == "ghcr.io/akiracrying/depreach@$DIGEST" ]] ;;
        *) exit 99 ;;
      esac
    }
    """
    env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {}
    result = subprocess.run([*_image_bash(), "-c", mock + PUSH["run"]], cwd=tmp_path, timeout=15, env={
        **env, "PATH": "/usr/bin:/bin", "INTERPRETER": Path(sys.executable).as_posix(),
        "GHCR_TOKEN": "fixture", "GITHUB_ACTOR": "fixture", "RELEASE_TAG": TAG,
        "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1", "IMAGE_ID": IMAGE, "RELEASE_SHA": SHA,
        "DIGEST": digest, "CHANGE": change, "RUNNER_TEMP": ".", "GITHUB_STEP_SUMMARY": "summary",
        "TMPDIR": tmp_path.as_posix(), "APPROVED_WHEEL": "a" * 64, "CURRENT_WHEEL": ("b" if change == "approval" else "a") * 64,
    })
    summary = tmp_path / "summary"
    assert (result.returncode == 0) == summary.exists() == (change == "valid")
    if change == "valid":
        assert f"GitLab image pin: ghcr.io/akiracrying/depreach@{digest}" in summary.read_text()
    if change in {"approval", "tag"}:
        calls = tmp_path / "calls"
        assert not calls.exists() or "login" not in calls.read_text()
