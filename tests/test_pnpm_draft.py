"""Exercise pnpm draft delivery with real scans and entirely in-memory external services."""
import base64
import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil

import pytest

from scripts import checked_modules, checked_pnpm, ci, ci_data, github_pr, isolated_tests
from tests import test_github_pr as model
from tests.test_ci import read
from tests.test_github_components import _blob, _branch, _tree
from tests.test_github_pr import forbid_network, job
from tests.test_node_checker_smoke import _digest
from tests.test_pnpm_node_smoke import _MANAGER, _fixture, _sha


_COMPONENT = "services/frontend"
_CUSTOM = "example.invalid/checker@sha256:" + "f" * 64


@pytest.fixture(autouse=True)
def forbid_programs(forbid_network, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No shell, Docker, pnpm or Git is allowed in this test")

    monkeypatch.setattr("subprocess.Popen", forbidden)


def _checkout(workspace):
    return {path.relative_to(workspace).as_posix(): (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
            for path in workspace.rglob("*") if path.is_file()}


def _scenario(job, tmp_path, monkeypatch, directory=None):
    case = _fixture(tmp_path / "input", "passing")
    case.github = job[0]
    case.directory = directory
    case.workspace = tmp_path / "workspace" if directory else case.root
    if directory:
        # A second valid service must not be sent to the checker or modified in the PR.
        shutil.copytree(case.root, case.workspace / "services/backend")
        (case.workspace / "README.md").write_bytes(b"private-sibling-data")
        case.root = shutil.copytree(case.root, case.workspace / directory)
        case.lock = case.root / "pnpm-lock.yaml"
        monkeypatch.setattr(model, "BRANCH", _branch(directory))
    monkeypatch.setenv("GITHUB_WORKSPACE", str(case.workspace))
    case.original = _checkout(case.workspace)
    case.lock_path = case.lock.relative_to(case.workspace).as_posix()
    case.github.files = [_tree(p.relative_to(case.workspace).as_posix())
                         for p in case.workspace.rglob("*") if p.is_dir()]
    case.github.files.extend(_blob(name, raw) for name, (raw, _, _) in case.original.items())
    case.metadata, case.downloads, case.staged = [], [], {}
    case.reject_after = False
    case.flags = [str(case.workspace), "--advisories", str(tmp_path / "input/osv.json"),
                  "--allow-npm", "--github-draft"]
    if directory:
        case.flags += ["--project-directory", directory]

    # Keep the real release selection, validation, archive hashing and
    # materialization. Only the CLI bytes and the transport are synthetic.
    cli = b"fixture-cli-is-never-executed"
    sri = "sha512-" + base64.b64encode(hashlib.sha512(cli).digest()).decode()
    tool = replace(checked_pnpm.CLI, integrity=sri)
    monkeypatch.setattr(checked_pnpm, "CLI", tool)
    (case.cache / tool.filename()).write_bytes(cli)
    registry = {f"https://registry.npmjs.org/{r['name']}/{r['version']}": r for r in case.records.values()}

    def metadata(url):
        assert not case.github.calls and url in registry
        case.metadata.append(url)
        return copy.deepcopy(registry[url])

    def download(release, limit, deadline):
        assert not case.github.calls
        case.downloads.append(release.url)
        raw = (case.cache / release.filename()).read_bytes()
        assert len(raw) <= limit
        return raw

    def invoke(args, cwd, timeout, *, stdout):
        assert not case.github.calls and len(case.staged) < 2
        assert args[:2] == ["fixture-docker", "run"] and isolated_tests.NODE_IMAGE in args
        assert "--pull=never" in args and args[args.index("--network") + 1] == "none"
        assert "/checker/pnpm.cjs" in args[-1] and "unset DEPREACH_PNPM_REGISTRY_SHA256" in args[-1]
        mounts = [args[i + 1] for i, flag in enumerate(args) if flag == "--mount"]
        assert len(mounts) == 3 and all(m.endswith(",readonly") for m in mounts)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in mounts}
        modules, project = paths["/modules"], paths["/input"]
        side, raw = ("after", case.after) if case.staged else ("before", case.before)
        assert modules.name == side and (modules / "pnpm.tgz").read_bytes() == cli
        assert (project / "pnpm-lock.yaml").read_bytes() == raw and case.lock.read_bytes() == case.before
        assert not (project / "services").exists() and not (project / "README.md").exists()
        registry_file = modules / "registry.json"
        digest = _sha(registry_file.read_bytes())
        assert "DEPREACH_PNPM_REGISTRY_SHA256=" + digest in args
        data = read(registry_file)
        assert data["lock_sha256"] == _sha(raw)
        assert data["manifest_sha256"] == _sha((case.root / "package.json").read_bytes())
        assert len(data["packages"]) == 3
        case.staged[side] = digest
        if side == "after" and case.reject_after:
            return 1
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _digest("contract")}).encode())
        return 0

    monkeypatch.setattr(ci_data, "_fetch_json", metadata)
    monkeypatch.setattr(checked_modules, "_download", download)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    return case


def _run(case, *, code=0, output="result", flags=None):
    if flags is None:
        flags = ["--verify-node", "--download-npm-archives"]
    out = case.out.parent / output
    case.metadata.clear()
    case.downloads.clear()
    case.staged.clear()
    result = ci.main([*case.flags, *flags, "-o", str(out)])
    summary = read(out / "summary.json")
    assert result == summary["exit_code"] == code, summary
    assert not summary["applied"] and _checkout(case.workspace) == case.original
    for path in out.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert all(value not in contents for value in (model.TOKEN.encode(), b"private-js-output",
                                                           b"fixture-cli-is-never-executed", b"private-sibling-data"))
    if code:
        assert not case.github.writes
    return summary, out


@pytest.mark.parametrize("directory", [None, _COMPONENT])
def test_only_the_frozen_lock_is_submitted_and_a_verified_repeat_is_read_only(job, tmp_path, monkeypatch, directory):
    case = _scenario(job, tmp_path, monkeypatch, directory)
    api = case.github
    for status in ("created", "unchanged"):
        api.calls.clear()
        summary, out = _run(case, output=status)
        assert summary.get("project_directory") == directory and summary["verification"] == "passed"
        assert summary["delivery"] == read(out / "delivery.json") == {
            "status": status, "pull_request": 7, "head_sha": api.tip, "base_sha": model.BASE}
        assert len(case.metadata) == len(set(case.metadata)) == 4
        assert len(case.downloads) == len(set(case.downloads)) == 5
        assert list(case.staged) == ["before", "after"] and len(set(case.staged.values())) == 2
        evidence = read(out / "verification.json")
        checks = summary["node_checks"]
        assert checks["profile"] == "node:test" and checks["manager"] == _MANAGER
        assert checks["tests"] == 1 and checks["suite_sha256"] == _digest("contract")
        assert checks["pnpm_checker_sha256"] == evidence["pnpm_checker_sha256"]
        assert checks["registry_sha256"] == case.staged == {
            side: evidence["module_preparation"][side]["manifest_sha256"] for side in ("before", "after")}
        assert checks["lock_sha256"] == {"before": _sha(case.before), "after": _sha(case.after)}
        proposal = read(out / "project-0001/proposal.json")
        assert proposal["verification"] == "verified_tarballs" and proposal["project_tests"] == "passed"
        assert proposal["transitive_resolution"] == "pnpm_frozen_install"
        assert api.pr["draft"] and api.pr["head"]["ref"] == model.BRANCH
        assert api.commits[api.tip]["commit"]["parents"] == [model.BASE]
        assert model.TOKEN not in str(api.calls) and "private-js-output" not in str(api.calls)
        if directory:
            assert f"Tests covered only `{directory}`" in api.pr["body"]
        if status == "created":
            assert [path for _, path, _ in api.writes] == [
                "/git/blobs", "/git/trees", "/git/commits", "/git/refs", "/pulls"]
            assert base64.b64decode(api.writes[0][2]["content"], validate=True) == case.after
            assert api.writes[1][2]["tree"] == [_blob(case.lock_path, case.after)]
        else:
            assert not api.writes


@pytest.mark.parametrize("issue", ["missing_lock", "changed_lock", "changed_manifest", "extra_file", "moving_base"])
def test_remote_snapshot_drift_prevents_even_the_first_blob(job, tmp_path, monkeypatch, issue):
    case = _scenario(job, tmp_path, monkeypatch, _COMPONENT)
    api = case.github
    files = {f["path"]: f for f in api.files}
    if issue == "missing_lock":
        api.files.remove(files[case.lock_path])
    elif issue == "changed_lock":
        files[case.lock_path]["sha"] = model.OTHER
    elif issue == "changed_manifest":
        files[_COMPONENT + "/package.json"]["sha"] = model.OTHER
    elif issue == "extra_file":
        api.files.append(_blob(_COMPONENT + "/unexpected.js", b"unverified"))
    else:
        def move(method, path):
            if method == "GET" and path == "/git/trees/" + model.TREE:
                api.base = model.OTHER

        api.hook = move
    summary, _ = _run(case, code=4)
    assert summary["verification"] == "passed" and summary["delivery"]["status"] == "blocked"
    assert api.calls and not api.tip and not api.pr


@pytest.mark.parametrize("directory, path", [
    (None, ".npmrc"), (None, ".pnpmfile.cjs"), (None, ".PNPMRC."),
    (_COMPONENT, ".npmrc"), (_COMPONENT, "services/pnpm-workspace.yaml"),
    (_COMPONENT, "services/package.json"), (_COMPONENT, _COMPONENT + "/.pnpmfile.mjs"),
    (_COMPONENT, "services/pnpm-lock.main.yaml"),
])
def test_hidden_or_inherited_config_in_git_prevents_delivery(job, tmp_path, monkeypatch, directory, path):
    case = _scenario(job, tmp_path, monkeypatch, directory)
    case.github.files.append(_blob(path, b"private"))
    summary, out = _run(case, code=4)
    assert summary["delivery"]["status"] == "blocked" and not case.github.writes
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["project_tests"] == "passed" and proposal["apply_eligible"] is False


def test_a_failed_second_install_never_contacts_github(job, tmp_path, monkeypatch):
    case = _scenario(job, tmp_path, monkeypatch)
    case.reject_after = True
    summary, _ = _run(case, code=3)
    assert list(case.staged) == ["before", "after"] and summary["verification"] == "failed"
    assert not case.github.calls and "delivery" not in summary


@pytest.mark.parametrize("profile", [[], ["--verify-node", "--download-npm-archives"]])
def test_custom_image_may_not_create_pnpm_drafts(job, tmp_path, monkeypatch, profile):
    case = _scenario(job, tmp_path, monkeypatch)
    summary, _ = _run(case, flags=[*profile, "--verify-image", _CUSTOM], code=3)
    assert not case.github.calls and not case.staged and not case.downloads and "delivery" not in summary


@pytest.mark.parametrize("damage", ["registry_before", "registry_after", "missing_stage", "checker", "unconfirmed"])
def test_invalid_confirmation_stops_before_delivery(job, tmp_path, monkeypatch, damage):
    case = _scenario(job, tmp_path, monkeypatch)
    original = isolated_tests.confirm
    confirmations = []

    def confirm(root, proposals, evidence, **kwargs):
        assert evidence["status"] == "passed"
        confirmations.append(True)
        if damage == "unconfirmed" and len(confirmations) == 2:
            return None
        if damage.startswith("registry_"):
            side = damage.removeprefix("registry_")
            evidence["module_preparation"][side]["manifest_sha256"] = "0" * 64
        elif damage == "missing_stage":
            evidence.pop("module_preparation")
        elif damage == "checker":
            evidence["pnpm_checker_sha256"] = "0" * 64
        return original(root, proposals, evidence, **kwargs)

    monkeypatch.setattr(isolated_tests, "confirm", confirm)
    summary, _ = _run(case, code=4 if damage == "unconfirmed" else 3)
    assert len(confirmations) == (2 if damage == "unconfirmed" else 1)
    assert not case.github.calls and "delivery" not in summary


@pytest.mark.parametrize("damage", [
    "proof", "node_checks", "manager", "pnpm_checker_sha256", "suite_sha256", "checker",
    "registry_sha256.before", "registry_sha256.after", "lock_sha256.before", "lock_sha256.after",
])
def test_similar_looking_summary_is_not_proof_of_two_frozen_installs(job, tmp_path, monkeypatch, damage):
    case = _scenario(job, tmp_path, monkeypatch)
    submit = github_pr.submit

    def tamper(root, proposals, report, *, pnpm_proof=None):
        assert pnpm_proof is not None and report["verification"] == "passed"
        # Preserve the CI report for the caller. Only corrupt the copy received
        # by delivery, after CI confirmed both registry and checkout hashes.
        altered = copy.deepcopy(report)
        if damage == "proof":
            pnpm_proof = None
        elif damage == "node_checks":
            del altered["node_checks"]
        elif damage == "checker":
            altered["projects"][0]["checker"] = "custom_image"
        elif "." in damage:
            key, side = damage.split(".")
            pair = altered["node_checks"][key]
            pair[side] = pair["after" if side == "before" else "before"]
        else:
            altered["node_checks"][damage] = "pnpm@11.25.1" if damage == "manager" else "0" * 64
        return submit(root, proposals, altered, pnpm_proof=pnpm_proof)

    monkeypatch.setattr(github_pr, "submit", tamper)
    summary, _ = _run(case, code=4)
    assert summary["delivery"]["status"] == "blocked" and not case.github.calls


@pytest.mark.parametrize("damage", ["manifest", "lock", "lost_lock", "test", "extra"])
def test_checkout_changed_after_ci_confirmation_is_not_deliverable(job, tmp_path, monkeypatch, damage):
    case = _scenario(job, tmp_path, monkeypatch, _COMPONENT)
    submit = github_pr.submit

    def drift(root, proposals, report, **kwargs):
        assert report["verification"] == "passed" and root == case.root
        if damage == "manifest":
            with (root / "package.json").open("ab") as stream:
                stream.write(b"\n")
        elif damage == "lock":
            case.lock.write_bytes(case.before + b"\n")
        elif damage == "lost_lock":
            case.lock.rename(tmp_path / "removed.yaml")
        elif damage == "test":
            (root / "test/basic.test.cjs").write_bytes(b"// test changed\n")
        else:
            (root / "unexpected.js").write_bytes(b"// added after tests\n")
        case.original = _checkout(case.workspace)
        return submit(root, proposals, report, **kwargs)

    monkeypatch.setattr(github_pr, "submit", drift)
    summary, _ = _run(case, code=4)
    assert summary["delivery"]["status"] == "blocked" and not case.github.calls
