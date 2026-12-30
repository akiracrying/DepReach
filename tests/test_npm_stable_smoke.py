"""Exercise npm parent updates and the trusted GitLab draft gate with authored archives."""
from functools import partial
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from scripts import checked_modules, ci, gitlab_create, gitlab_sca, isolated_tests
from scripts.gitlab_ledger import CreationRecord, DraftLedger
from scripts.gitlab_lookup import lookup_for_request
from tests.test_ci_explain import snapshot
from tests.test_gitlab_lookup import PID, SRC, TGT, _row
from tests.test_gitlab_sca import _example_delta
from tests.test_node_checker_smoke import (
    IMAGE_ENV, LEAF, NEW, OLD, PARENT, _archive, _digest, _entry, _json, _leaf_source, _passed,
)
from tests.test_pilot_lifecycle import COPIES, PATCH, _project
from tests.test_watch import write


_DEPS = {"leaf": "2.3.4", "shared": "3.1.0"}
_SHARED = "node_modules/shared"
_TEST = """const test = require('node:test');
const assert = require('node:assert/strict');
const wrapper = require('wrapper');
const lock = require('../package-lock.json');
test('contract', () => {
  assert.equal(wrapper.version, lock.packages['node_modules/wrapper'].version);
  assert.equal(wrapper.answer, 42);
});
"""


def _source(version, broken):
    return (f"exports.version = '{version}';\n"
            f"exports.answer = require('leaf') + require('shared') - {int(broken)};\n").encode()


def _fixture(tmp_path, scenario):
    root, cache = tmp_path / "project", tmp_path / "archives"
    (root / "test").mkdir(parents=True)
    cache.mkdir()
    leaf = _archive(cache, {"name": "leaf", "version": _DEPS["leaf"]}, b"module.exports = 40;\n")
    shared = _archive(cache, {"name": "shared", "version": _DEPS["shared"]}, b"module.exports = 2;\n")
    releases = []
    for version in (OLD, NEW):
        actual = dict(_DEPS)
        if (version, scenario) in {(OLD, "old_mismatch"), (NEW, "mismatch")}:
            # The selected child still satisfies this range. SRI covers the real
            # tarball, but its manifest disagrees with the supplied exact pin.
            actual["leaf"] = "^" + actual["leaf"]
        row = _archive(cache, {"name": "wrapper", "version": version, "dependencies": actual},
                       _source(version, version == NEW and scenario == "regression"))
        releases.append({**row, "dependencies": _DEPS})
    manifest = {"name": "app", "version": "1.0.0", "dependencies": {"wrapper": "^1.0.0"}}
    lock = {"name": "app", "version": manifest["version"], "lockfileVersion": 3, "requires": True,
            "packages": {"": manifest, PARENT: _entry(releases[0]), LEAF: _entry(leaf), _SHARED: _entry(shared)}}
    (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "package-lock.json").write_bytes((json.dumps(lock, indent=2) + "\n").encode())
    (root / "test/basic.test.cjs").write_text(_TEST, encoding="utf-8")
    metadata, db = tmp_path / "releases.json", tmp_path / "advisories.json"
    metadata.write_text(json.dumps(releases), encoding="utf-8")
    db.write_text(json.dumps([{
        "id": "TEST-1", "affected": [{"package": {"name": "wrapper", "ecosystem": "npm"},
                                      "ranges": [{"type": "SEMVER", "events": [
                                          {"introduced": "0"}, {"fixed": NEW}]}]}],
    }]), encoding="utf-8")
    return root, cache, [str(root), "--offline", "--advisories", str(db), "--npm-releases", str(metadata)]


def _check(tmp_path, scenario, image):
    root, cache, args = _fixture(tmp_path, scenario)
    passing = scenario == "passing"
    lock = root / "package-lock.json"
    original, raw = lock.stat(), lock.read_bytes()
    manifest = (root / "package.json").read_bytes()
    out = tmp_path / "checked"
    code = ci.main([*args, "--verify-node", "--npm-archive-cache", str(cache), "--verify-image", image,
                    "--apply", "-o", str(out)])
    summary = _json(out / "summary.json")
    assert code == (0 if passing else 3), summary
    assert summary["findings"] == 1 and summary["projects"][0]["update"] == "proposed", summary
    proposal = _json(out / "project-0001/proposal.json")
    assert proposal["strategy"] == "unchanged_npm_dependencies"
    action, = proposal["actions"]
    assert action["locations"] == [PARENT] and action["candidate_version"] == NEW
    assert proposal["apply_eligible"] is passing and proposal["archive_verified"] is passing
    assert (root / "package.json").read_bytes() == manifest and not (root / "node_modules").exists()
    evidence = _json(out / "verification.json")
    assert summary["verification"] == evidence["status"]
    prepared = evidence["module_preparation"]
    before, after = evidence["before"], evidence["after"]
    if not passing:
        assert not summary["applied"] and "node_checks" not in summary
        assert lock.read_bytes() == raw
        assert lock.stat().st_mtime_ns == original.st_mtime_ns and lock.stat().st_ino == original.st_ino
    if scenario in {"mismatch", "old_mismatch"}:
        assert evidence["status"] == "blocked" and evidence["reasons"] == ["module_preparation_failed"]
        assert prepared["status"] == "blocked" and prepared["reasons"] == ["module_dependencies_mismatch"]
        assert before["status"] == after["status"] == "not_run"
        return
    assert prepared["status"] == "prepared" and prepared["source"] == "archive_cache"
    assert prepared["unique_releases"] == 4 and prepared["before"]["packages"] == prepared["after"]["packages"] == 3
    assert prepared["before"]["manifest_sha256"] != prepared["after"]["manifest_sha256"]
    _passed(before)
    if scenario == "regression":
        assert evidence["status"] == "failed" and evidence["reasons"] == ["after_failed"]
        assert after["status"] == "failed" and after["exit_code"] > 0
        return
    _passed(after)
    assert evidence["status"] == "passed" and proposal["verification"] == "verified_tarballs"
    assert summary["applied"] == ["package-lock.json"]
    expected = json.loads(raw)
    expected["packages"][PARENT] = _entry(_json(tmp_path / "releases.json")[1])
    assert lock.read_bytes() == (json.dumps(expected, indent=2) + "\n").encode()
    rescan = tmp_path / "rescan"
    assert ci.main([*args, "--node-version", "24.22.3", "--fail-on", "any", "-o", str(rescan)]) == 0
    assert _json(rescan / "findings.json") == [] and _json(rescan / "summary.json")["versions_checked"] == 3


@pytest.mark.parametrize("scenario", ["passing", "regression", "old_mismatch", "mismatch"])
def test_stable_children_are_staged_from_synthetic_archives(tmp_path, monkeypatch, scenario):
    staged = []

    def invoke(args, cwd, timeout, *, stdout):
        assert args[:2] == ["fixture-docker", "run"] and "--pull=never" in args
        assert args[args.index("--network") + 1] == "none"
        mounts = [args[i + 1] for i, opt in enumerate(args) if opt == "--mount"]
        assert len(mounts) == 3 and all(m.endswith(",readonly") for m in mounts)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in mounts}
        version = NEW if staged else OLD
        broken = version == NEW and scenario == "regression"
        assert _json(paths["/input"] / "package-lock.json")["packages"][PARENT]["version"] == version
        modules = paths["/modules"]
        wrapper = modules / "wrapper"
        assert _json(wrapper / "package.json") == {"name": "wrapper", "version": version, "dependencies": _DEPS}
        assert (wrapper / "index.js").read_bytes() == _source(version, broken)
        assert (wrapper / "node_modules/leaf/index.js").read_bytes() == b"module.exports = 40;\n"
        assert (modules / "shared/index.js").read_bytes() == b"module.exports = 2;\n"
        staged.append(modules)
        if broken:
            return 1
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _digest("contract")}).encode() + b"\n")
        return 0

    monkeypatch.setattr(checked_modules, "_download", lambda *_: pytest.fail("unexpected download"))
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    _check(tmp_path, scenario, isolated_tests.NODE_IMAGE)
    assert len(staged) == (0 if scenario in {"old_mismatch", "mismatch"} else 2)
    assert all(not path.exists() for path in staged)


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Node checker image")
@pytest.mark.parametrize("scenario", ["passing", "regression", "mismatch"])
def test_stable_parent_linux_smoke(tmp_path, scenario):
    _check(tmp_path, scenario, os.environ[IMAGE_ENV])


def _draft_inputs(folder, version):
    root, cache, _ = _project(folder)
    releases, advisories = folder / "releases.json", folder / "advisories.json"
    if version == PATCH:
        # The pilot's second release fixes the regression under exporter.
        fixed = _archive(cache, {"name": "leaf", "version": PATCH}, _leaf_source(PATCH))
        write(releases, [*_json(releases)[:-1], fixed])
        current = _json(advisories)
        current[0]["affected"][0]["ranges"][0]["events"][-1] = {"fixed": PATCH}
        write(advisories, current)
    return dict(root=root, cache=cache, advisories=advisories, releases=releases,
                profile="node:test", revision="a" * 40)


def _check_copies(output, version):
    folder = output / "project-0001"
    proposal = _json(folder / "proposal.json")
    action, = proposal["actions"]
    assert sorted(action["locations"]) == sorted(COPIES) and action["candidate_version"] == version
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    for name, expected in (("sbom.json", OLD), ("proposed-sbom.json", version)):
        nodes = _json(folder / name)["components"]
        copies = {node["bom-ref"]: node["purl"] for node in nodes if node["name"] == "leaf"}
        assert copies == {f"npm-instance:{slot}": f"pkg:npm/leaf@{expected}" for slot in COPIES}
    return proposal


def _refused(inputs, output):
    def unexpected(*args):
        pytest.fail("An unverified repair reached approval, staging, lookup or delivery")

    assert gitlab_sca.request_draft(
        **inputs, output=output, approval=unexpected, stage=unexpected, lookup=unexpected, request_once=unexpected,
    ) == "refused"
    assert _json(output / "summary.json")["applied"] == []
    return _json(output / "verification.json")


@pytest.mark.parametrize("version", [NEW, PATCH])
def test_two_copy_draft_without_docker(tmp_path, monkeypatch, version):
    inputs = _draft_inputs(tmp_path, version)
    monkeypatch.setenv("PATH", "")
    output = tmp_path / "blocked"
    evidence = _refused(inputs, output)
    assert evidence["status"] == "blocked" and evidence["reasons"] == ["docker_unavailable"]
    assert evidence["before"]["status"] == evidence["after"]["status"] == "not_run"
    assert not _check_copies(output, version)["apply_eligible"]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Node checker image")
@pytest.mark.parametrize("version", [NEW, PATCH], ids=["regression", "verified"])
def test_gitlab_draft_linux_smoke(tmp_path, version):
    inputs = _draft_inputs(tmp_path, version)
    root, base, pin = inputs["root"], inputs["revision"], "b" * 40
    original = snapshot(root)
    # request_draft uses the built-in repository digest. Bind it to the job's local image ID.
    inspect = [isolated_tests._docker(root), "image", "inspect", "--format", "{{.Id}}", isolated_tests.NODE_IMAGE]
    with tempfile.TemporaryFile(dir=tmp_path) as stream:
        assert isolated_tests._invoke(inspect, tmp_path, 10, stdout=stream) == 0
        stream.seek(0)
        assert stream.read(74) == (os.environ[IMAGE_ENV] + "\n").encode()

    if version == NEW:
        output = tmp_path / "regression"
        evidence = _refused(inputs, output)
        _passed(evidence["before"], nested=True)
        assert evidence["status"] == "failed" and evidence["reasons"] == ["after_failed"]
        assert evidence["after"]["status"] == "failed" and evidence["after"]["exit_code"] > 0
        assert not _check_copies(output, NEW)["apply_eligible"]
        assert snapshot(root) == original
        return

    # Pin a separate verified run before any request. Never approve the requesting run from its own output.
    reference = tmp_path / "reference"
    assert gitlab_sca.prepare_candidate(**inputs, output=reference, approval=lambda: None) is None
    summary = _json(reference / "summary.json")
    assert summary["verification"] == "passed" and summary["exit_code"] == 0
    digest = summary["repair_evidence"]["sha256"]
    identity = (base, pin, digest)
    instance = "gitlab.example.invalid"
    approved = gitlab_create.DraftApproval(instance, PID, SRC, TGT, identity)
    database = tmp_path / "drafts.sqlite"
    DraftLedger.initialize(database)
    writes = []

    def create(host, path, fields):
        writes.append((host, path, fields.copy()))
        return 201, _row(iid=1, sha=pin)

    def observe():
        assert len(writes) == 1
        return CreationRecord(instance, PID, identity, SRC, TGT, 1), _row(iid=1, sha=pin)

    candidate = tmp_path / "candidate"

    def stage(proposal):
        name, before, after = proposal
        if not candidate.exists():
            shutil.copytree(root, candidate)
            ci.apply_updates([(candidate / name, before, after)])
        assert (root / name).read_bytes() == before and (candidate / name).read_bytes() == after
        packages = _json(candidate / "package-lock.json")["packages"]
        assert all(packages[slot]["version"] == PATCH for slot in COPIES)
        return candidate, pin, _example_delta(root, candidate, base, pin)

    for attempt, expected in enumerate(("confirmed", "existing")):
        output = tmp_path / f"request-{attempt}"
        ledger = DraftLedger(database, PID)
        lookup = partial(lookup_for_request, approved_identity=identity, ledger=ledger,
                         get_page=lambda *_: (200, [], ""), project_id=PID, source_branch=SRC, target_branch=TGT)
        send = partial(gitlab_create.request_once, ledger=ledger, instance=instance, approved=approved,
                       current=lambda: gitlab_create.CurrentRefs(approved, True, pin, base),
                       create=create, observe=observe, include_description=True)
        result = gitlab_sca.request_draft(**inputs, output=output, approval=lambda: (base, digest),
                                         stage=stage, lookup=lookup, request_once=send)
        assert result == expected and ledger.lookup(identity) is True
        assert writes == [(instance, f"/projects/{PID}/merge_requests", {
            "source_branch": SRC, "target_branch": TGT, "title": "Draft: Update dependencies with DepReach",
            "description": gitlab_create._DESCRIPTION,
        })]
        report = _json(output / "summary.json")
        assert report["repair_evidence"]["sha256"] == digest and report["applied"] == []
        evidence = _json(output / "verification.json")
        assert evidence["status"] == "passed" and evidence["image"] == isolated_tests.NODE_IMAGE
        for side in ("before", "after"):
            _passed(evidence[side], nested=True)
            assert evidence["module_preparation"][side]["packages"] == 4
        proposal = _check_copies(output, PATCH)
        assert proposal["archive_verified"] and proposal["project_tests"] == "passed"
        assert snapshot(root) == original and not (root / "node_modules").exists()
