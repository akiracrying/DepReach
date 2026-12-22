"""Only the explicit Linux Docker smoke runs this authored npm fixture."""
import base64
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path

import pytest

from scripts import ci, isolated_tests


IMAGE_ENV = "DEPREACH_NODE_SMOKE_IMAGE"
PARENT = "node_modules/wrapper"
LEAF = PARENT + "/node_modules/leaf"
WRAPPER = b"module.exports = require('leaf');\n"
OLD, NEW = "1.0.0", "1.1.0"
_NESTED = ("nested_passing", "nested_regression")
_HTTP = """const test = require('node:test');
const assert = require('node:assert/strict');
const demo = require('wrapper');
test('HTTP contract', () => assert.equal(demo.answer, 42));
"""


def _archive(cache, manifest, source):
    """Produce ordinary ustar records with public registry identities, entirely offline."""
    name, version = manifest["name"], manifest["version"]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, data in [("package.json", json.dumps(manifest).encode()), ("index.js", source)]:
            entry = tarfile.TarInfo("package/" + path)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    raw = gzip.compress(buffer.getvalue(), mtime=0)
    sri = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    url = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
    key = hashlib.sha256(json.dumps([f"pkg:npm/{name}@{version}", url, sri]).encode()).hexdigest()
    (cache / (key + ".tgz")).write_bytes(raw)
    return {**manifest, "dist": {"tarball": url, "integrity": sri}}


def _entry(release):
    row = {key: value for key, value in release.items() if key not in {"name", "dist"}}
    return {**row, "resolved": release["dist"]["tarball"], "integrity": release["dist"]["integrity"]}


def _leaf_source(version, broken=False):
    return f"module.exports = {{version: '{version}', answer: {41 if broken else 42}}};\n".encode()


def _tests(scenario):
    # Load the transitive dependency via its actual parent, never via a root shortcut.
    source = """const test = require('node:test');
const assert = require('node:assert/strict');
const demo = require('wrapper');
const lock = require('../package-lock.json');
function contract() {
  assert.equal(demo.version, lock.packages['node_modules/wrapper/node_modules/leaf'].version);
"""
    # In a mixed suite only test/unit/http.js can detect the regression.
    if scenario not in _NESTED:
        source += "  assert.equal(demo.answer, 42);\n"
    source += "}\n"
    if scenario == "empty":
        return source
    if scenario == "changed":
        return source + "test('contract ' + demo.version, contract);\n"
    if scenario == "skipped":
        source += "test.skip('incomplete', contract);\n"
    return source + "test('contract', contract);\n"


def _fixture(tmp_path, scenario):
    root, cache = tmp_path / "project", tmp_path / "archives"
    (root / "test").mkdir(parents=True)
    cache.mkdir()
    parent = _archive(cache, {"name": "wrapper", "version": "2.0.0", "dependencies": {"leaf": "^1.0.0"},
                              "engines": {"node": ">=24"}}, WRAPPER)
    old = _archive(cache, {"name": "leaf", "version": OLD}, _leaf_source(OLD))
    broken = scenario in ("regression", "nested_regression")
    new = _archive(cache, {"name": "leaf", "version": NEW}, _leaf_source(NEW, broken))
    manifest = {"name": "app", "version": "1.0.0", "dependencies": {"wrapper": "^2"}}
    lock = {"name": "app", "version": manifest["version"], "lockfileVersion": 3, "requires": True,
            "packages": {"": manifest, PARENT: _entry(parent), LEAF: _entry(old)}}
    (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "package-lock.json").write_bytes((json.dumps(lock, indent=2) + "\n").encode())
    (root / "test/basic.test.cjs").write_text(_tests(scenario), encoding="utf-8")
    if scenario in _NESTED:
        (root / "test/unit").mkdir()
        (root / "test/unit/http.js").write_text(_HTTP, encoding="utf-8")
    metadata = tmp_path / "releases.json"
    metadata.write_text(json.dumps([parent, old, new]), encoding="utf-8")
    db = tmp_path / "advisories.json"
    db.write_text(json.dumps([{
        "id": "TEST-1", "affected": [{"package": {"name": "leaf", "ecosystem": "npm"},
                                      "ranges": [{"type": "SEMVER", "events": [
                                          {"introduced": "0"}, {"fixed": NEW}]}]}],
    }]), encoding="utf-8")
    return root, cache, [str(root), "--offline", "--advisories", str(db), "--npm-releases", str(metadata)]


def _json(path):
    return json.loads(path.read_bytes())


def _digest(name, *, nested=False):
    suite = [["test/basic.test.cjs", name]]
    if nested:
        suite.append(["test/unit/http.js", "HTTP contract"])
    ids = json.dumps(suite, separators=(",", ":"))
    return hashlib.sha256(ids.encode()).hexdigest()


def _passed(side, name="contract", *, nested=False):
    assert side["status"] == "passed" and side["exit_code"] == 0
    assert side["tests"] == (2 if nested else 1) and side["suite_sha256"] == _digest(name, nested=nested)


def _check(tmp_path, scenario, image):
    root, cache, args = _fixture(tmp_path, scenario)
    nested = scenario in _NESTED
    passing = scenario in ("passing", "nested_passing")
    lock = root / "package-lock.json"
    original, raw = lock.stat(), lock.read_bytes()
    out = tmp_path / "checked"
    code = ci.main([*args, "--verify-node", "--npm-archive-cache", str(cache), "--verify-image", image,
                    "--apply", "-o", str(out)])
    summary = _json(out / "summary.json")
    assert code == (0 if passing else 3), summary
    assert summary["findings"] == 1 and summary["projects"][0]["update"] == "proposed"
    assert (summary["node_version"], summary["target_os"], summary["target_cpu"], summary["libc"]) == (
        "24.22.3", "linux", "x64", "glibc")
    evidence = _json(out / "verification.json")
    proposal = _json(out / "project-0001/proposal.json")
    assert proposal["apply_eligible"] is passing
    if passing:
        assert proposal["archive_verified"] and proposal["verification"] == "verified_tarballs"
        html = (out / "index.html").read_text(encoding="utf-8")
        assert "Verified SHA-512 archives" in html and "archives were not verified" not in html
    assert summary["verification"] == evidence["status"]
    prepared = evidence["module_preparation"]
    assert prepared["status"] == "prepared" and prepared["source"] == "archive_cache"
    assert prepared["before"]["packages"] == prepared["after"]["packages"] == 2
    assert prepared["before"]["manifest_sha256"] != prepared["after"]["manifest_sha256"]
    assert prepared["unique_releases"] == 3 and not (root / "node_modules").exists()
    before, after = evidence["before"], evidence["after"]
    assert before["snapshot_sha256"] != after["snapshot_sha256"]
    if passing:
        _passed(before, nested=nested)
        _passed(after, nested=nested)
        assert summary["node_checks"] == {"profile": "node:test", "tests": 2 if nested else 1,
                                          "suite_sha256": _digest("contract", nested=nested)}
        assert evidence["status"] == "passed" and not evidence["reasons"]
        assert summary["applied"] == ["package-lock.json"]
        expected = json.loads(raw)
        expected["packages"][LEAF] = _entry(_json(tmp_path / "releases.json")[-1])
        assert _json(lock) == expected
        rescan = tmp_path / "rescan"
        assert ci.main([*args, "--node-version", "24.22.3", "--fail-on", "any", "-o", str(rescan)]) == 0
        assert _json(rescan / "findings.json") == []
        assert _json(rescan / "summary.json")["versions_checked"] == 2
        return
    assert "node_checks" not in summary and not summary["applied"] and lock.read_bytes() == raw
    assert lock.stat().st_mtime_ns == original.st_mtime_ns and lock.stat().st_ino == original.st_ino
    if scenario in {"empty", "skipped"}:
        assert evidence["status"] == "blocked" and evidence["reasons"] == ["before_failed"]
        assert before["status"] == "failed" and before["exit_code"] > 0
        assert after["status"] == "not_run" and after["exit_code"] is None
    elif scenario in ("regression", "nested_regression"):
        _passed(before, nested=nested)
        assert evidence["status"] == "failed" and evidence["reasons"] == ["after_failed"]
        assert after["status"] == "failed" and after["exit_code"] > 0
    else:
        _passed(before, "contract " + OLD)
        _passed(after, "contract " + NEW)
        assert evidence["status"] == "blocked" and evidence["reasons"] == ["test_suite_changed"]


@pytest.mark.parametrize("scenario", ["passing", "regression", "empty", "changed", *_NESTED])
def test_offline_node_stages_both_nested_modules_without_running_any_js(tmp_path, monkeypatch, scenario):
    mounts = []

    def invoke(args, cwd, timeout, *, stdout):
        assert args[:2] == ["fixture-docker", "run"] and isolated_tests.NODE_IMAGE in args
        assert "--pull=never" in args and args[args.index("--network") + 1] == "none"
        assert "--read-only" in args and "--user=65534:65534" in args
        assert "/modules/." in args[-1] and "/checker/run.cjs" in args[-1]
        fields = [args[i + 1] for i, opt in enumerate(args) if opt == "--mount"]
        assert len(fields) == 3 and all(m.endswith(",readonly") for m in fields)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in fields}
        assert set(paths) == {"/modules", "/input", "/checker"}
        assert (paths["/checker"] / "run.cjs").read_bytes() == isolated_tests._NODE_CHECKER.read_bytes()
        assert not (paths["/input"] / "node_modules").exists()
        assert (paths["/input"] / "test/basic.test.cjs").read_text(encoding="utf-8") == _tests(scenario)
        nested = scenario in _NESTED
        if nested:
            assert "demo.answer" not in _tests(scenario)
            assert (paths["/input"] / "test/unit/http.js").read_text(encoding="utf-8") == _HTTP
        version = NEW if mounts else OLD
        assert _json(paths["/input"] / "package-lock.json")["packages"][LEAF]["version"] == version
        parent = paths["/modules"] / "wrapper"
        leaf = parent / "node_modules/leaf"
        assert (parent / "index.js").read_bytes() == WRAPPER
        assert _json(leaf / "package.json") == {"name": "leaf", "version": version}
        broken = scenario in ("regression", "nested_regression") and version == NEW
        assert (leaf / "index.js").read_bytes() == _leaf_source(version, broken)
        mounts.append(paths)
        if broken or scenario == "empty":
            return 1
        name = "contract " + version if scenario == "changed" else "contract"
        proof = {"tests": 2 if nested else 1, "suite_sha256": _digest(name, nested=nested)}
        stdout.write(json.dumps(proof).encode() + b"\n")
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    _check(tmp_path, scenario, isolated_tests.NODE_IMAGE)
    assert len(mounts) == (1 if scenario == "empty" else 2)
    assert len({side["/modules"] for side in mounts}) == len(mounts)
    assert all(not path.exists() for side in mounts for path in side.values())


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Node checker image")
@pytest.mark.parametrize("scenario", ["passing", "regression", "empty", "skipped", "changed", *_NESTED])
def test_node_checker_linux_smoke(tmp_path, scenario):
    _check(tmp_path, scenario, os.environ[IMAGE_ENV])
