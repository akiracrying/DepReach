"""Verify an npm parent update with one nested and one hoisted, pinned child."""
import json
import os
import sys
from pathlib import Path

import pytest

from scripts import checked_modules, ci, isolated_tests
from tests.test_node_checker_smoke import (
    IMAGE_ENV, LEAF, NEW, OLD, PARENT, _archive, _digest, _entry, _json, _passed,
)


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
