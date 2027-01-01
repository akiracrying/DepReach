"""Run the trusted pre-upload digest gate against authored artifacts only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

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
    install = 'pip install "$RELEASE_WHEEL"'
    assert sequence.index(install) < sequence.index('depreach init "$RUNNER_TEMP/preview-project" --daily')
    assert 'grep -F "akiracrying/DepReach@$GITHUB_SHA" pinned.yml' in sequence
    assert sequence.index("release_check.py") < sequence.index(install) < sequence.index("cmp ")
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


def _build_step(identifier):
    step, = (item for item in JOBS["build"]["steps"] if item.get("id") == identifier)
    return step


def test_release_image_is_mandatory_before_sealing_the_same_artifacts():
    from tests.test_container import _WHEEL_HELPER, _wheel_image_step

    build = JOBS["build"]
    assert build["runs-on"] == "ubuntu-latest" and "permissions" not in build
    assert not build.get("continue-on-error")
    steps = build["steps"]
    bind, smoke = _build_step("wheel"), _build_step("wheel-image")
    for step in (bind, smoke):
        assert step["shell"] == "bash" and step["run"].startswith("set -euo pipefail\n")
        assert "if" not in step and not step.get("continue-on-error")
        assert "GH_TOKEN" not in step.get("env", {})
    assert ' > "$RUNNER_TEMP/preflight.json"' in steps[steps.index(bind) - 1]["run"]
    assert 'pip install "$RELEASE_WHEEL"' in steps[steps.index(bind) + 1]["run"]
    npm = _build_step("npm")
    assert 'scripts.npm_bundle --wheel "$RELEASE_WHEEL"' in npm["run"]
    assert steps.index(bind) < steps.index(npm) < steps.index(smoke) < steps.index(_build_step("seal"))
    assert 'cmp "$RUNNER_TEMP/preflight.json" "$RUNNER_TEMP/manifest.json"' in _build_step("seal")["run"]
    sequence = "\n".join(step.get("run", "") for step in steps)
    assert sequence.count("python -m build ") == sequence.count(_WHEEL_HELPER) == 1
    assert "*.whl" not in sequence and "docker push" not in sequence and "docker login" not in sequence
    _wheel_image_step()
    helper = (WORKFLOW.parents[2] / _WHEEL_HELPER).read_text(encoding="utf-8")
    assert f'readonly PYTHON_IMAGE={smoke["env"]["PYTHON_IMAGE"]}\n' in helper
    assert 'case.find(k) is not None for k in ("skipped", "failure", "error")' in helper


@pytest.mark.parametrize("damage", [
    None, "reordered", "absent", "missing", "duplicate", "extra", "name", "digest", "size",
    "tag", "sha", "changed", "duplicate_key",
])
def test_release_image_binds_only_valid_preflight_wheel(dist, monkeypatch, damage):
    from scripts import offline_install

    record = release_check.check_release(TAG, SHA, SHA, dist)
    rows = record["artifacts"]
    wheel, = (row for row in rows if row["name"] == WHEEL)
    if damage == "reordered":
        rows.reverse()
    elif damage == "absent":
        del record["artifacts"]
    elif damage == "missing":
        rows.remove(wheel)
    elif damage == "duplicate":
        record["artifacts"] = [wheel, wheel]
    elif damage == "extra":
        rows.append(dict(wheel, name="other.whl"))
    elif damage == "name":
        wheel["name"] = "../" + WHEEL
    elif damage == "digest":
        wheel["sha256"] = "d" * 64
    elif damage == "size":
        wheel["size"] += 1
    elif damage == "tag":
        record["tag"] = "v2.0.0"
    elif damage == "sha":
        record["sha"] = "d" * 40
    elif damage == "changed":
        raw = (dist / WHEEL).read_bytes()
        (dist / WHEEL).write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    data = json.dumps(record)
    if damage == "duplicate_key":
        data = '{"artifacts": [], ' + data[1:]
    (dist.parent / "preflight.json").write_text(data, encoding="utf-8")
    output = dist.parent / "environment"
    for key, value in dict(RUNNER_TEMP=dist.parent, RELEASE_TAG=TAG, GITHUB_SHA=SHA, GITHUB_ENV=output).items():
        monkeypatch.setenv(key, str(value))
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setitem(sys.modules, "release_check", release_check)
    monkeypatch.setitem(sys.modules, "offline_install", offline_install)
    code = _build_step("wheel")["run"].split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    gate = compile(code, "release.yml:wheel", "exec")
    if damage not in (None, "reordered"):
        with pytest.raises(SystemExit, match="Invalid release wheel evidence"):
            exec(gate, {})
        assert not output.exists()
    else:
        exec(gate, {})
        assert output.read_text(encoding="utf-8").splitlines() == [
            f"RELEASE_WHEEL={dist / WHEEL}", f'RELEASE_WHEEL_SHA256={wheel["sha256"]}']


def test_release_image_transfer_is_separate_from_sealed_packages():
    build = JOBS["build"]
    assert build["outputs"]["image-receipt-sha256"] == "${{ steps.wheel-image.outputs.receipt }}"
    assert build["outputs"]["image-artifact-id"] == "${{ steps.image-transfer.outputs.artifact-id }}"
    steps = build["steps"]
    packages, transfer = [s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")]
    assert packages["with"]["name"] == "release-artifacts"
    assert packages["with"]["path"].splitlines() == [
        "${{ runner.temp }}/" + name for name in ("dist", "npm", "notes.md", "manifest.json")]
    assert steps.index(_build_step("seal")) < steps.index(transfer)
    assert transfer == _build_step("image-transfer")
    assert transfer["uses"] == packages["uses"]
    assert "if" not in transfer and "continue-on-error" not in transfer
    assert transfer["with"] == {
        "name": "release-linux-amd64-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/image-export", "if-no-files-found": "error",
        "retention-days": 2, "compression-level": 0,
    }
    for job in ("publish-token", "publish-oidc", "github-release"):
        assert JOBS[job]["steps"][0]["with"] == {"name": "release-artifacts"}
        assert "image-export" not in str(JOBS[job])


@pytest.mark.parametrize("failure,events", [
    ("", ["tools", "base", "helper", "seal"]), ("tools", ["tools"]),
    ("missing", ["tools", "base", "helper"]), ("skip", ["tools", "base", "helper"]),
    ("archive", ["tools", "base", "helper"]), ("receipt", ["tools", "base", "helper"]),
    ("base", ["tools", "base"]), ("helper", ["tools", "base", "helper"]),
])
def test_release_image_failure_stops_before_seal(tmp_path, failure, events):
    from tests.test_container import _image_bash, _local_smoke_record

    step = _build_step("wheel-image")
    wheel = "d" * 64
    smoke = _local_smoke_record(TAG[1:], SHA, wheel, "sha256:" + "ab" * 32)
    if failure == "skip":
        smoke["smoke"] = "skipped"
    receipt = json.dumps({
        "schema": "depreach.local-image-export.v1", "smoke": smoke,
        "archive": {"size": 6, "sha256": hashlib.sha256(b"opaque").hexdigest()},
    }).encode()
    scratch = tmp_path / "scratch dir"
    scratch.mkdir()
    (scratch / "fixture.json").write_bytes(receipt)
    for code in (_build_step("wheel")["run"], step["run"]):
        subprocess.run([*_image_bash(), "-n"], input=code.encode(), check=True, timeout=15)
    stub = r"""
RUNNER_TEMP="$(cd "$TEMP_ROOT" && pwd)"
GITHUB_OUTPUT="$RUNNER_TEMP/output"
GITHUB_STEP_SUMMARY="$RUNNER_TEMP/summary"
source() { test "$1" = "$RUNNER_TEMP/release-env/bin/activate"; }
python() {
  if [[ $2 == -S ]]; then
    test "$1 $2 $3 $4" = "-I -S -B tests/containers/verify-image-export.py"
    "$INTERPRETER" "$@" > /dev/null
    return
  fi
  test "$*" = "-I -m pip install pytest>=7.0"
  echo tools
  test "$FAILURE" != tools
}
docker() {
  test "$*" = "pull --platform linux/amd64 $PYTHON_IMAGE"
  echo base
  test "$FAILURE" != base
}
bash() {
  test "$#" = 7
  test "$1" = tests/containers/verify-wheel-image.sh
  test "$2" = "$RELEASE_WHEEL"
  test "$3" = "$RELEASE_WHEEL_SHA256"
  test "$4" = 1.2.3
  test "$5" = "$GITHUB_SHA"
  echo helper
  test "$6" = --export
  test "$7" = "$RUNNER_TEMP/image-export"
  test "$FAILURE" != helper
  if [[ $FAILURE == missing ]]; then return 0; fi
  mkdir "$7"
  if [[ $FAILURE != receipt ]]; then cp "$RUNNER_TEMP/fixture.json" "$7/receipt.json"; fi
  if [[ $FAILURE != archive ]]; then printf opaque > "$7/image.tar"; fi
}
"""
    env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {}
    env.update(step["env"], FAILURE=failure, TEMP_ROOT=scratch.as_posix(), RELEASE_TAG=TAG, GITHUB_SHA=SHA,
               INTERPRETER=Path(sys.executable).as_posix(), PATH="/usr/bin:/bin",
               RELEASE_WHEEL="scratch dir/dist/" + WHEEL, RELEASE_WHEEL_SHA256=wheel)
    result = subprocess.run([*_image_bash(), "-c", stub + step["run"] + "\necho seal\n"],
                            cwd=WORKFLOW.parents[2], env=env, capture_output=True, timeout=15)
    assert (result.returncode == 0) is (not failure), result.stderr
    assert result.stdout.decode().splitlines() == events
    if failure:
        assert not (scratch / "output").exists() and not (scratch / "summary").exists()
    else:
        digest = hashlib.sha256(receipt).hexdigest()
        assert (scratch / "output").read_text().splitlines() == [f"receipt={digest}"]
        summary = (scratch / "summary").read_text()
        assert all(value in summary for value in (TAG, SHA, wheel, digest))


@pytest.mark.parametrize("case", ["match", "extra_newline", "wrong_pin"])
def test_release_previews_share_one_read_only_project(tmp_path, case):
    from tests.test_container import _image_bash

    steps = JOBS["build"]["steps"]
    install = steps[steps.index(_build_step("wheel")) + 1]
    npm = _build_step("npm")
    assert install["working-directory"] == "${{ runner.temp }}" and "working-directory" not in npm
    runner, checkout_dir = tmp_path / "runner temp", tmp_path / "checkout"
    runner.mkdir()
    checkout_dir.mkdir()
    project = runner / "preview-project"
    output = tmp_path / "step output"
    env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {}
    env.update(PATH="/usr/bin:/bin", RUNNER_TEMP=runner.as_posix(), GITHUB_SHA=SHA, RELEASE_TAG=TAG,
               RELEASE_WHEEL=(runner / "dist" / WHEEL).as_posix(), GITHUB_OUTPUT=output.as_posix(), CASE=case)

    # Replay both complete steps with synthetic installers and CLI output. Keep
    # their real working-directory changes, redirections, pin checks and cmp.
    stub = r"""
RUNNER_TEMP="$(cd "$RUNNER_TEMP" && pwd)"
python() {
  if [[ $2 == venv ]]; then
    mkdir "$3"
    echo 'unrelated==1' > "$3/requirements.txt"
  elif [[ $2 == scripts.npm_bundle ]]; then
    echo archive > "$6"
  fi
}
source() { test "$1" = release-env/bin/activate; }
depreach-review() { :; }
npm() {
  test "$1" = install
  echo '{}' > package.json
}
preview() {
  test "$#" = 3
  test "$1" = init
  test "$2" = "$RUNNER_TEMP/preview-project"
  test "$(cat "$2/requirements.txt")" = demo==1.0
  echo "$client $3" >> "$RUNNER_TEMP/events"
  local pin="$GITHUB_SHA"
  if [[ $CASE == wrong_pin && $3 == --sca ]]; then pin=wrong; fi
  echo "uses: akiracrying/DepReach@$pin"
}
depreach() {
  if [[ $1 == init && $2 != --help ]]; then
    test "$PWD" = "$RUNNER_TEMP"
    local client=python
    preview "$@"
  fi
}
function ./node_modules/.bin/depreach {
  test "$PWD" = "$RUNNER_TEMP/consumer"
  test "$DEPREACH_PYTHON" = "$RUNNER_TEMP/release-env/bin/python"
  if [[ $1 != --help ]]; then
    local client=npm
    preview "$@"
    if [[ $CASE == extra_newline ]]; then echo; fi
  fi
}
"""

    def run(step, cwd):
        assert step["shell"] == "bash" and not step.get("continue-on-error")
        subprocess.run([*_image_bash(), "-n"], input=step["run"].encode(), check=True, timeout=15)
        return subprocess.run([*_image_bash(), "-c", stub + step["run"]], cwd=cwd, env=env,
                              capture_output=True, timeout=20)

    requirements = project / "requirements.txt"
    try:
        result = run(install, runner)
        assert (runner / "events").read_text().splitlines() == ["python --daily", "python --sca"]
        if case == "wrong_pin":
            assert result.returncode != 0 and not (runner / "sample").exists()
            return
        assert result.returncode == 0, result.stderr
        if os.name == "posix":
            assert all(path.stat().st_mode & 0o222 == 0 for path in (project, requirements))
        before = requirements.stat()
        result = run(npm, checkout_dir)
        assert (runner / "events").read_text().splitlines() == ["python --daily", "python --sca", "npm --sca"]
        assert list(project.iterdir()) == [requirements] and requirements.read_bytes() == b"demo==1.0\n"
        assert os.path.samestat(before, requirements.stat()) and before.st_mtime_ns == requirements.stat().st_mtime_ns
        original = (runner / "sca.yml").read_bytes()
        assert original == f"uses: akiracrying/DepReach@{SHA}\n".encode()
        assert (runner / "consumer/npm.yml").read_bytes() == original + (b"\n" if case == "extra_newline" else b"")
        if case == "extra_newline":
            assert result.returncode != 0 and not output.exists()
        else:
            assert result.returncode == 0 and output.read_text().startswith("digest="), result.stderr
    finally:
        if project.exists():
            project.chmod(0o700)
        if requirements.exists():
            requirements.chmod(0o600)
