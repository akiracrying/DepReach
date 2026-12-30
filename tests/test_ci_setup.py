"""Parse generated workflows as data. Never run a workflow, a package manager or Docker."""
import socket
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts import ci_setup


COMMIT = "abcd1234" * 5
ACTION = "akiracrying/DepReach@" + COMMIT
CHECKOUT = "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803"
IMAGE = "registry.example:5000/org/depreach@sha256:" + "ab" * 32
GH = ["--action-sha", COMMIT]
GL = ["--platform", "gitlab", "--image", IMAGE]
GH_PATH = ".github/workflows/depreach.yml"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("CI generation cannot use the network or run programs")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def preview(root, capsys, *args):
    assert ci_setup.main([str(root), *args]) == 0
    output = capsys.readouterr()
    assert str(root) not in output.out + output.err
    return yaml.safe_load(output.out), output


def test_paired_scan_passes_target_and_explicit_release_snapshot_to_both_branches(tmp_path, capsys):
    workflow, _ = preview(tmp_path, capsys, *GH, "--new-only", "--python-version", "3.12.1",
                          "--pypi-releases", ".github/depreach/pypi.json")
    steps = [s for s in workflow["jobs"]["scan"]["steps"] if s.get("uses") == ACTION]
    assert len(steps) == 2
    for step in steps:
        assert step["with"]["python-version"] == "3.12.1"
        assert step["with"]["pypi-releases"] == ".github/depreach/pypi.json"
        assert not {"allow-pypi", "github-draft"} & step["with"].keys()
    assert workflow["permissions"] == {"contents": "read"}


def test_python_target_in_gitlab(tmp_path, capsys):
    data, _ = preview(tmp_path, capsys, *GL, "--python-version", "3.10")
    assert "--python-version 3.10\n" in data["depreach-review"]["script"][0]


@pytest.mark.parametrize("value", ["", "/tmp/file.json", "D:/x", ".", "..", ".github/../data", "x//file", "-h",
                                  "a/b/", ".github/-file", "x\\y", "x\ninclude:", "x' && bash", "$X", "x" * 256])
def test_snapshot_is_a_plain_relative_workspace_path(tmp_path, value):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *GH, "--pypi-releases=" + value])
    assert exc.value.code == 2


@pytest.mark.parametrize("options", [[*GL, "--pypi-releases", "data.json"],
                                     [*GH, "--pypi-releases", "data.json", "--autofix"],
                                     [*GH, "--pypi-releases", "data.json", "--python-draft", "pytest"],
                                     [*GH, "--pypi-releases", "data.json", "--draft-image", IMAGE],
                                     [*GH, "--python-version", "3.12", "--python-draft", "pytest"],
                                     [*GL, "--python-version", "3.12\nbad"], [*GH, "--python-version", "v3"]])
def test_python_options_must_fit_the_worker(tmp_path, options):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *options])
    assert exc.value.code == 2


def test_default_github_preview_does_not_read_project_or_write_files(tmp_path, monkeypatch, capsys):
    root = tmp_path / "private-token and $name"
    root.mkdir()
    (root / "setup.py").write_text("raise SystemExit(90)")
    monkeypatch.chdir(root)
    assert ci_setup.main(["--action-sha", COMMIT.upper()]) == 0
    output = capsys.readouterr()
    assert not output.err and "private-token" not in output.out
    workflow = yaml.safe_load(output.out)
    assert workflow["on"] == {"pull_request": {}, "workflow_dispatch": {}}
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["jobs"]["scan"]["steps"] == [
        {"uses": CHECKOUT, "with": {"persist-credentials": False}},
        {"uses": ACTION, "with": {"fail-on": "never"}},
    ]
    assert [p.name for p in root.iterdir()] == ["setup.py"]


def test_dispatch_prints_one_document_without_writing_files(tmp_path, monkeypatch, capsys):
    import depreach
    monkeypatch.setattr(sys, "argv", ["depreach", "init", str(tmp_path), *GL])
    assert depreach.main() == 0
    output = capsys.readouterr()
    assert yaml.safe_load(output.out)["depreach-review"]["image"]["name"] == IMAGE
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("threshold", ["never", "any", "high", "critical"])
def test_new_only_is_pr_specific_and_manual_dispatch_still_scans(tmp_path, capsys, threshold):
    workflow, output = preview(tmp_path, capsys, *GH, "--new-only", "--fail-on", threshold)
    assert workflow["permissions"] == {"contents": "read"}
    assert set(workflow["jobs"]) == {"scan"}
    head, guard, base, scan, manual = workflow["jobs"]["scan"]["steps"]
    assert head == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
    assert guard["if"] == base["if"] == scan["if"] == "github.event_name == 'pull_request'"
    assert 'test ! -e "$GITHUB_WORKSPACE/.depreach-base"' in guard["run"]
    assert 'test ! -L "$GITHUB_WORKSPACE/.depreach-base"' in guard["run"]
    assert base["uses"] == CHECKOUT
    assert base["with"] == {"ref": "${{ github.event.pull_request.base.sha }}", "path": ".depreach-base",
                            "persist-credentials": False}
    assert scan["uses"] == manual["uses"] == ACTION
    assert scan["with"] == {"fail-on": threshold, "new-only": "true",
                            "base-root": "${{ github.workspace }}/.depreach-base"}
    assert manual["if"] == "github.event_name == 'workflow_dispatch'"
    assert manual["with"] == {"fail-on": threshold}
    for fragment in ("write", "token", "allow-pypi", "allow-npm", "pull_request_target", "docker", "schedule"):
        assert fragment not in output.out
    assert not list(tmp_path.iterdir())


def test_draft_is_a_dedicated_manual_workflow_on_default_branch(tmp_path, capsys):
    workflow, output = preview(tmp_path, capsys, *GH, "--draft-image", IMAGE)
    assert workflow["on"] == {"workflow_dispatch": {}}
    assert workflow["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert workflow["concurrency"] == {"group": "depreach-verified-updates", "cancel-in-progress": False}
    assert set(workflow["jobs"]) == {"propose"}
    job = workflow["jobs"]["propose"]
    assert job["if"] == ("github.event_name == 'workflow_dispatch' && github.ref_type == 'branch' && "
                         "github.ref_name == github.event.repository.default_branch")
    assert job["env"] == {"CHECK_IMAGE": IMAGE}
    checkout, pull, draft = job["steps"]
    assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
    assert pull["shell"] == "bash" and 'docker pull "$CHECK_IMAGE"' in pull["run"]
    assert "${{" not in pull["run"] and IMAGE not in pull["run"] and "token" not in str([checkout, pull])
    assert draft["uses"] == ACTION
    assert draft["with"] == {"fail-on": "never", "allow-npm": "true", "allow-pypi": "true",
                             "search-alternatives": "true",
                             "verify-image": "${{ env.CHECK_IMAGE }}", "github-draft": "true",
                             "github-token": "${{ github.token }}"}
    assert all(value not in output.out for value in ("schedule", "pull_request", "--apply", "secrets.", "new-only"))
    assert not list(tmp_path.iterdir())


def test_github_new_file_only_and_preview_identical(tmp_path, capsys):
    _, output = preview(tmp_path, capsys, *GH)
    assert ci_setup.main([str(tmp_path), *GH, "--write"]) == 0
    destination = tmp_path / GH_PATH
    assert destination.read_text(encoding="utf-8") == output.out
    destination.write_bytes(b"existing private workflow")
    assert ci_setup.main([str(tmp_path), *GH, "--write"]) == 4
    assert ci_setup.main([str(tmp_path), *GH, "--draft-image", IMAGE, "--write"]) == 0
    draft = destination.with_name("depreach-updates.yml")
    assert "workflow_dispatch" in draft.read_text(encoding="utf-8")
    assert ci_setup.main([str(tmp_path), *GH, "--draft-image", IMAGE, "--write"]) == 4
    assert destination.read_bytes() == b"existing private workflow"
    assert set(destination.parent.iterdir()) == {destination, draft}


def test_gitlab_standalone_nonroot_isolated_scanner_and_job_artifacts(tmp_path, capsys):
    workflow, output = preview(tmp_path, capsys, *GL, "--fail-on", "critical")
    assert not output.err and not list(tmp_path.iterdir())
    job = workflow["depreach-review"]
    assert job["stage"] == "test"
    assert job["inherit"] == {"default": False, "variables": False}
    assert job["dependencies"] == []
    assert job["image"] == {"name": IMAGE, "entrypoint": [""]}
    assert job["variables"] == {"GIT_STRATEGY": "clone", "FF_DISABLE_UMASK_FOR_DOCKER_EXECUTOR": "true"}
    assert job["artifacts"] == {"when": "always", "paths": [".depreach-ci/$CI_JOB_ID/"], "expire_in": "7 days"}
    script, = job["script"]
    assert 'if [ ! -w "$CI_PROJECT_DIR" ]' in script and 'cd "$work"' in script
    assert 'env -i HOME="$work"' in script and 'VDB_HOME="$work/vdb"' in script
    assert '/opt/depreach/bin/python -I -B -m depreach ci "$CI_PROJECT_DIR"' in script
    assert script.endswith('--output "$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID" --fail-on critical\n')
    assert all(value not in script for value in (IMAGE, "sudo", "docker", "token", "--apply", "|| true"))
    assert any("merge_request_event" in r["if"] for r in job["rules"])
    assert ci_setup.main([str(tmp_path), *GL, "--fail-on", "critical", "--write"]) == 0
    assert (tmp_path / ".gitlab-ci.yml").read_text(encoding="utf-8") == output.out


@pytest.mark.parametrize("layout,stage", [("standalone", "test"), ("include", ".pre")])
def test_gitlab_sca_preview_layout_never_reads_or_replaces_parent(tmp_path, capsys, monkeypatch, layout, stage):
    parent = tmp_path / ".gitlab-ci.yml"
    parent.write_bytes(b"private-sentinel\xff")
    with monkeypatch.context() as blocked:
        blocked.setattr(Path, "open", lambda *a, **k: pytest.fail("Opened a project file"))
        workflow, output = preview(tmp_path, capsys, *GL, "--sca", "--gitlab-layout", layout)
    assert set(workflow) == {"depreach-sca"}
    assert workflow["depreach-sca"]["stage"] == stage
    assert ("local: '/depreach.gitlab-ci.yml'" in output.err) is (layout == "include")
    assert list(tmp_path.iterdir()) == [parent] and parent.read_bytes() == b"private-sentinel\xff"


@pytest.mark.parametrize("options", [[], GH, [*GH, "--sca"], GL, [*GL, "--sca", "--write"]])
def test_gitlab_layout_misuse_stops_before_path_checks(tmp_path, monkeypatch, options):
    monkeypatch.setattr(ci_setup, "check_path", lambda *a, **k: pytest.fail("Checked project path"))
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *options, "--gitlab-layout", "standalone"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("flags", [[], GL, GH, [*GH, "--sca"], [*GH, "--autopilot"]])
def test_application_calls_requires_gitlab_sca_before_path_checks(tmp_path, monkeypatch, flags):
    monkeypatch.setattr(ci_setup, "check_path", lambda *a, **k: pytest.fail("Checked project path"))
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *flags, "--application-calls", "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("image", [[], ["--image", "registry.example/org/depreach:latest"]])
def test_gitlab_sca_requires_pin_before_include_conflict(tmp_path, capsys, monkeypatch, image):
    parent = tmp_path / ".gitlab-ci.yml"
    include = tmp_path / "depreach.gitlab-ci.yml"
    parent.write_bytes(b"# private-sentinel\n")
    include.write_bytes(b"# local edits\n")
    monkeypatch.setattr(ci_setup, "check_path", lambda *a, **k: pytest.fail("Checked project path"))
    for extra in ([], ["--write"]):
        with pytest.raises(SystemExit) as exc:
            ci_setup.main([str(tmp_path), "--platform", "gitlab", "--sca", *image, *extra])
        output = capsys.readouterr()
        assert exc.value.code == 2 and not output.out
        assert "requires --image registry/name@sha256:" in output.err
        assert "private-sentinel" not in output.err and "include:" not in output.err
    assert parent.read_bytes() == b"# private-sentinel\n" and include.read_bytes() == b"# local edits\n"


def test_gitlab_custom_pipeline_is_not_parsed_or_modified(tmp_path, capsys):
    original = tmp_path / ".gitlab-ci.yml"
    original.write_bytes(b"private-sentinel\xff")
    include = tmp_path / "depreach.gitlab-ci.yml"
    workflow, output = preview(tmp_path, capsys, *GL)
    assert workflow["depreach-review"]["stage"] == ".pre"
    assert "private-sentinel" not in output.out + output.err
    assert "include:\n  - local: '/depreach.gitlab-ci.yml'" in output.err
    assert not include.exists()
    assert ci_setup.main([str(tmp_path), *GL, "--write"]) == 0
    assert include.read_text(encoding="utf-8") == output.out
    assert "include:" in capsys.readouterr().err
    include.write_bytes(b"keep")
    assert ci_setup.main([str(tmp_path), *GL, "--write"]) == 4
    assert original.read_bytes() == b"private-sentinel\xff"
    assert include.read_bytes() == b"keep"


@pytest.mark.parametrize("args", [
    [], ["--action-sha", "main"], ["--action-sha", COMMIT[:-1]], ["--action-sha", "0" * 40],
    ["--action-sha", COMMIT + "\n"], [*GH, "--image", IMAGE], [*GH, "--draft-image", "sha256:" + "a" * 64],
    [*GH, "--new-only", "--draft-image", IMAGE], [*GH, "--fail-on", "medium"],
    ["--platform", "gitlab"], ["--platform", "gitlab", "--sca"], [*GL, *GH], [*GL, "--new-only"], [*GL, "--draft-image", IMAGE],
])
def test_invalid_or_mixed_platform_inputs(tmp_path, args, monkeypatch):
    # This case represents a source checkout even when run from a stamped sdist.
    monkeypatch.setattr("scripts.action_pin.read_pin", lambda: None)
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *args, "--write"])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("repository", [
    "registry.example:5000/group/subgroup/security/depreach-cli",
    "localhost:5000/tools/depreach",
    "127.0.0.1:5001/local/depreach",
    "registry:5000/local/depreach",
])
@pytest.mark.parametrize("included", [False, True])
def test_gitlab_manifest_reference_survives_preview_and_write(tmp_path, capsys, repository, included):
    parent = tmp_path / ".gitlab-ci.yml"
    target = tmp_path / "depreach.gitlab-ci.yml" if included else parent
    if included:
        parent.write_bytes(b"# keep this pipeline\n")
    image = repository + "@sha256:" + "0123456789abcdef" * 4
    options = ["--platform", "gitlab", "--sca", "--image", image]
    workflow, result = preview(tmp_path, capsys, *options)
    assert not target.exists() and workflow["depreach-sca"]["image"]["name"] == image
    assert ci_setup.main([str(tmp_path), *options, "--write"]) == 0
    assert target.read_bytes() == result.out.encode()
    assert target.read_bytes().count(image.encode("ascii")) == 1
    if included:
        assert parent.read_bytes() == b"# keep this pipeline\n"


@pytest.mark.parametrize("image", [
    IMAGE.split("@")[1], IMAGE.split("/org")[0] + "@sha256:" + "ab" * 32,
    IMAGE.replace("org/depreach", ""), IMAGE.replace("org/depreach", "org//depreach"),
    IMAGE.replace("ab" * 32, "AB" * 32), IMAGE.replace("ab" * 32, "f" * 64),
    IMAGE.replace("ab" * 32, "<manifest-digest>"), IMAGE.replace("@sha256:", "@sha512:"),
    IMAGE + "?token=private-sentinel", IMAGE + "#private-sentinel",
    IMAGE.replace("org", "$CI_PROJECT_PATH"), IMAGE.replace("ab" * 32, "${DIGEST}"),
    IMAGE.replace("org", "$[[ inputs.group ]]"),
])
def test_gitlab_manifest_rejects_unresolved_or_invalid_references(tmp_path, capsys, image):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), "--platform", "gitlab", "--sca", "--image", image, "--write"])
    output = capsys.readouterr()
    assert exc.value.code == 2 and not output.out and not list(tmp_path.iterdir())
    assert "GitLab requires --image" in output.err and "private-sentinel" not in output.err


@pytest.mark.parametrize("first", [IMAGE, IMAGE.replace(":5000/", ":5001/"), "$CI_REGISTRY_IMAGE"])
@pytest.mark.parametrize("options", [[], ["--sca", "--write"]])
def test_gitlab_manifest_rejects_duplicate_image_options(tmp_path, capsys, first, options):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), "--image=" + first, *GL, *options])
    output = capsys.readouterr()
    assert exc.value.code == 2 and not output.out and not list(tmp_path.iterdir())
    assert "exactly once" in output.err and first not in output.err and IMAGE not in output.err


@pytest.mark.parametrize("image", [
    "registry/name:latest", "registry/name:stable@sha256:" + "a" * 64,
    "user:private-sentinel@host/x@sha256:" + "a" * 64, "x@sha256:" + "a" * 64,
    "registry/../x@sha256:" + "a" * 64, "host:65536/x@sha256:" + "a" * 64, IMAGE[:-1],
    IMAGE + "\nrun: bad", IMAGE + "; echo private-sentinel", IMAGE.replace("/org/", "/$(cmd)/"),
    "registry/name@sha256:" + "0" * 64,
])
def test_image_is_never_an_expression_tag_or_credential(tmp_path, capsys, image):
    for option in (["--platform", "gitlab", "--image"], ["--platform", "gitlab", "--sca", "--image"],
                   [*GH, "--draft-image"]):
        with pytest.raises(SystemExit) as exc:
            ci_setup.main([str(tmp_path), *option, image, "--write"])
        output = capsys.readouterr()
        assert exc.value.code == 2 and "private-sentinel" not in output.err and not output.out
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("target", ["root", "parent", "file", "gitlab", "include", "hardlink"])
def test_never_follow_links_or_windows_reparse_points(tmp_path, monkeypatch, target):
    root = tmp_path / "repo"
    (root / ".github/workflows").mkdir(parents=True)
    (root / ".gitlab-ci.yml").write_bytes(b"original")
    blocked = {"root": root, "parent": root / ".github", "file": root / GH_PATH, "hardlink": root / GH_PATH,
               "gitlab": root / ".gitlab-ci.yml", "include": root / "depreach.gitlab-ci.yml"}[target]
    original = Path.lstat

    def info(path):
        if path != blocked:
            return original(path)
        if target == "parent":
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if target == "hardlink":
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        return SimpleNamespace(st_mode=stat.S_IFLNK)

    monkeypatch.setattr(Path, "lstat", info)
    monkeypatch.setattr(ci_setup, "_save_new", lambda *a: pytest.fail("unsafe destination"))
    args = GL if target in {"gitlab", "include"} else GH
    assert ci_setup.main([str(root), *args, "--write"]) == 4


def test_another_writer_wins_without_overwrite(tmp_path, monkeypatch):
    save = ci_setup._save_new

    def concurrent(path, data):
        path.parent.mkdir(parents=True)
        path.write_bytes(b"created by another writer")
        save(path, data)

    monkeypatch.setattr(ci_setup, "_save_new", concurrent)
    assert ci_setup.main([str(tmp_path), *GH, "--write"]) == 4
    assert (tmp_path / GH_PATH).read_bytes() == b"created by another writer"
