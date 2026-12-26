"""Reproduce the two-runner TypeScript artifact check with offline fixtures."""
from hashlib import sha256
import shutil

import pytest

from scripts import ci, review_provenance, shadow
from scripts.inventory import target_environment
from tests import typescript_example as example
from tests.test_ci import write
from tests.test_node_coverage_smoke import _project
from tests.test_review_artifact_workflow import _BUILD, _DOWNLOAD, _RESTORE, _UPLOAD, _step
from tests.test_review_provenance import _APPROVAL, _BUILD as _IDENTITY, _NODE, _REVISION


def test_typed_transfer_uses_an_independent_approval_and_download():
    root = "${{ runner.temp }}/typed-review"
    seal = _step(_BUILD, "seal-typescript")
    upload = _step(_BUILD, "save-typescript")
    steps = _BUILD["steps"]
    assert steps.index(_step(_BUILD, "save-capture")) < steps.index(seal) < steps.index(upload)
    assert "--npm-typescript node24-strip --npm-entry-file main.cts" in seal["run"]
    assert seal["run"].count("--target-os linux --target-cpu x64 --libc glibc --node-version 24.22.3") == 2
    assert 'evidence seal "$GITHUB_WORKSPACE"' in seal["run"]
    assert 'sha256sum "$review/provenance.json"' in seal["run"]
    assert 'sha256sum "$RUNNER_TEMP/typed-baseline/findings.json"' in seal["run"]
    assert upload["uses"] == _UPLOAD
    assert upload["with"] == {"name": "synthetic-typescript-${{ github.run_attempt }}", "path": root,
                              "retention-days": 1, "if-no-files-found": "error"}
    prepare, download, reject, restore, check = [
        _step(_RESTORE, key) for key in ("prepare-typescript", "download-typescript", "reject-changed-profile",
                                         "restored-typescript", "verify-typescript")]
    steps = _RESTORE["steps"]
    selected = [_step(_RESTORE, "verify-v8"), prepare, download, reject, restore, check]
    assert [s for s in steps if s in selected] == selected
    assert 'test ! -L "$RUNNER_TEMP/typed-review"' in prepare["run"]
    assert '"$TS_CAPTURE" != "$CAPTURE"' in prepare["run"]
    assert download["uses"] == _DOWNLOAD
    assert download["with"] == {"artifact-ids": _RESTORE["env"]["TS_CAPTURE"],
                                "merge-multiple": "true", "path": root}
    assert 'changed-profile/typescript.json' in reject["run"] and "evidence_inputs_changed" in reject["run"]
    assert 'test ! -e "$RUNNER_TEMP/typed-rejected"' in reject["run"]
    assert restore["uses"] == "./.cache/venv/depreach"
    assert restore["with"] == {"reachability-dir": root, "evidence-sha256": _RESTORE["env"]["TS_DIGEST"],
                                "evidence-run-id": "${{ github.run_id }}", "ai-mode": "preview",
                                "ai-scope": "reachability", "advisories": "${{ runner.temp }}/fixture/advisories.json"}
    assert '$TS_FINDINGS  $REPORT/findings.json' in check["run"]
    assert 'rank "$REPORT" --dry-run' in check["run"] and "tests.typescript_example check" in check["run"]


@pytest.mark.parametrize("damage", ["extra_file", "manifest", "lock", "entry", "nested", "existing"])
def test_preparation_does_not_replace_unrelated_sources_or_evidence(tmp_path, damage):
    root, trusted = tmp_path / "source", tmp_path / "review"
    _project(root, tmp_path / "fixture")
    if damage == "nested":
        trusted = root / "typed"
    elif damage == "existing":
        trusted.mkdir()
    else:
        filename = {"extra_file": "main.cts", "manifest": "package.json",
                    "lock": "package-lock.json", "entry": "main.cjs"}[damage]
        write(root / filename, "unrelated")

    def snapshot():
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    before = snapshot()
    with pytest.raises(ValueError):
        example.prepare(root, trusted)
    assert before == snapshot()


def test_typed_review_replays_without_v8_or_an_external_provider(tmp_path, monkeypatch, capsys):
    target_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("The typed fixture uses neither network nor subprocesses")

    for operation in ("subprocess.Popen", "requests.Session.request", "socket.socket.connect"):
        monkeypatch.setattr(operation, forbidden)
    root, review, baseline = tmp_path / "source", tmp_path / "review", tmp_path / "baseline"
    app, restored, report = tmp_path / "app", tmp_path / "restored", tmp_path / "report"
    for workspace in (root, app):
        path = workspace / ".cache/venv/depreach/package.json"
        write(path, workspace.name)
        _project(workspace, tmp_path / (workspace.name + "-fixture"))
        example.prepare(workspace, review if workspace == root else None)
        assert path.read_text(encoding="utf-8") == '"' + workspace.name + '"'
    assert ci.main([str(root), "--offline", "--advisories", str(tmp_path / "source-fixture/advisories.json"),
                    "--npm-typescript", "node24-strip", "--npm-entry-file", "main.cts",
                    "--npm-reviewed-targets", str(review / "reviewed.json"),
                    "--npm-archive-cache", str(review / "archives"), *_NODE, "-o", str(baseline)]) == 0
    assert review_provenance.main(["seal", str(root), "--reachability-dir", str(review), *_IDENTITY, *_NODE]) == 0
    assert {p.name for p in review.iterdir()} == {"archives", "reviewed.json", "provenance.json", "typescript.json"}
    digest = sha256((review / "provenance.json").read_bytes()).hexdigest()
    monkeypatch.setenv("TS_DIGEST", digest)
    monkeypatch.setenv("GITHUB_SHA", _REVISION)
    monkeypatch.setenv("GITHUB_RUN_ID", _IDENTITY[-1])
    monkeypatch.setenv("GITHUB_WORKSPACE", str(app))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))

    def scan(directory, output):
        return ci.main([str(app), "--offline", "--advisories", str(tmp_path / "app-fixture/advisories.json"),
                        "--reachability-dir", str(directory), "--evidence-sha256", digest, *_APPROVAL, "-o", str(output)])

    changed = shutil.copytree(review, tmp_path / "changed-profile")
    with (changed / "typescript.json").open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(SystemExit) as exc:
        scan(changed, tmp_path / "rejected")
    assert exc.value.code == 2 and "evidence_inputs_changed" in capsys.readouterr().err
    assert not (tmp_path / "rejected").exists()
    shutil.copytree(review, restored)
    assert scan(restored, report) == 0
    assert (baseline / "findings.json").read_bytes() == (report / "findings.json").read_bytes()
    priority = tmp_path / "priority.json"
    assert shadow.main([str(report), "--dry-run", "--catalog", str(restored / "reviewed.json"),
                        "--output", str(priority)]) == 0
    example.check(report, priority)
