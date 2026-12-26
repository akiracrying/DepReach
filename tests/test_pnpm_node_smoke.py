"""Verify an authored pnpm graph with the built-in Node checker, only in opt-in Linux Docker."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from scripts import ci, isolated_tests
from tests.test_ci import read, write
from tests.test_node_checker_smoke import IMAGE_ENV, _archive, _digest, _passed
from tests.test_pnpm_fix_smoke import _NEW, _OLD, _PARENTS, _graph, _lock


_TARBALL = Path(os.environ.get("DEPREACH_PNPM_CLI_TARBALL", ""))
_MANAGER = "pnpm@11.25.0"
_SRI = "sha512-XN6SW08HX3Jetx+64YpC/+eEUkeJ8ZthxzHLhyHsKKruFg4BqNWvT+2ypCzb8wDv4j2zVrDUoXtNY+EfirfJVg=="
_PARENT_JS = b"""module.exports = {
  demo: require('demo'),
  installed: require('demo/package.json').version,
  path: require.resolve('demo/package.json')
};
"""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _test_source(before, after, *, changing):
    # Bind the actual module chosen under each parent to the exact lock in its
    # mounted checkout. This code is never loaded by the host or by the scanner.
    expected = {_sha(before): _OLD, _sha(after): _NEW}
    title = "'contract ' + bridge.installed" if changing else "'contract'"
    return f"""const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const bridge = require('bridge');
const wrapper = require('wrapper');
test({title}, () => {{
  console.log('private-js-output');
  assert.equal(process.env.DEPREACH_PNPM_REGISTRY_SHA256, undefined);
  const raw = fs.readFileSync(path.join(__dirname, '..', 'pnpm-lock.yaml'));
  const hash = crypto.createHash('sha256').update(raw).digest('hex');
  const expected = {json.dumps(expected)}[hash];
  assert.ok(expected);
  for (const parent of [bridge, wrapper]) {{
    assert.equal(parent.installed, expected);
    assert.equal(parent.demo.version, expected);
    assert.equal(parent.demo.answer, 42);
  }}
  assert.equal(bridge.path, wrapper.path);
  assert.equal(bridge.demo, wrapper.demo);
}});
""".encode()


def _fixture(tmp_path, scenario):
    root, cache = tmp_path / "project", tmp_path / "archives"
    (root / "test").mkdir(parents=True)
    cache.mkdir()
    records = {}
    for parent in _PARENTS:
        manifest = {"name": parent, "version": "1.0.0", "dependencies": {"demo": "^1.0.0"}}
        records[parent + "@1.0.0"] = _archive(cache, manifest, _PARENT_JS)
    for version in (_OLD, _NEW):
        answer = 41 if version == _NEW and scenario == "regression" else 42
        js = f"module.exports = {{version: '{version}', answer: {answer}}};\n".encode()
        records["demo@" + version] = _archive(cache, {"name": "demo", "version": version, "dependencies": {}}, js)
    before, after = _lock(records, _OLD), _lock(records, _NEW)
    lock = root / "pnpm-lock.yaml"
    lock.write_bytes(before)
    write(root / "package.json", {"name": "fixture", "version": "1.0.0", "packageManager": _MANAGER,
                                  "dependencies": {parent: "1.0.0" for parent in _PARENTS}})
    (root / "test/basic.test.cjs").write_bytes(_test_source(before, after, changing=scenario == "changed"))
    releases = write(tmp_path / "releases.json", list(records.values()))
    database = write(tmp_path / "osv.json", [{"id": "TEST-1", "affected": [
        {"package": {"name": "demo", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": _NEW}]}]}]}])
    args = [str(root), "--offline", "--advisories", str(database), "--npm-releases", str(releases)]
    return SimpleNamespace(root=root, lock=lock, cache=cache, args=args, before=before, after=after,
                           records=records, out=tmp_path / "report")


def _cache_cli(cache):
    from scripts.checked_pnpm import CLI

    raw = _TARBALL.read_bytes()
    assert "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode() == _SRI == CLI.integrity
    (cache / CLI.filename()).write_bytes(raw)


def _state(root):
    return {p.relative_to(root): (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


def _verify(case, image, *, passing=False):
    original = _state(case.root)
    code = ci.main([*case.args, "--verify-node", "--npm-archive-cache", str(case.cache),
                    "--verify-image", image, "--apply", "-o", str(case.out)])
    summary = read(case.out / "summary.json")
    assert code == summary["exit_code"] == (0 if passing else 3) and not summary["errors"], summary
    assert summary["findings"] == 1 and summary["projects"][0]["update"] == "proposed"
    assert (summary["node_version"], summary["target_os"], summary["target_cpu"], summary["libc"]) == (
        "24.22.3", "linux", "x64", "glibc")
    project = case.out / "project-0001"
    proposal = read(project / "proposal.json")
    assert proposal["strategy"] == "pnpm_frozen_graph" and proposal["status"] == "proposed"
    assert proposal["before_sha256"] == _sha(case.before) and proposal["after_sha256"] == _sha(case.after)
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    _graph(read(project / "sbom.json"), _OLD)
    _graph(read(project / "proposed-sbom.json"), _NEW)
    assert proposal["apply_eligible"] is passing and proposal["archive_verified"] is passing
    evidence = read(case.out / "verification.json")
    assert summary["verification"] == evidence["status"]
    assert not (case.root / "node_modules").exists()
    current = _state(case.root)
    if passing:
        assert proposal["verification"] == "verified_tarballs" and proposal["project_tests"] == "passed"
        assert proposal["transitive_resolution"] == "pnpm_frozen_install"
        assert proposal["required_check"] == "pnpm_node_test"
        assert summary["applied"] == ["pnpm-lock.yaml"] and case.lock.read_bytes() == case.after
        del original[Path("pnpm-lock.yaml")], current[Path("pnpm-lock.yaml")]
    else:
        assert not summary["applied"] and "node_checks" not in summary
    assert current == original
    for path in case.out.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert all(value not in contents for value in (b"private-js-output", b"private-invalid-cli",
                                                           b"require('demo", b"const bridge = require"))
            assert str(case.cache).encode() not in contents and b"registry.npmjs.org" not in contents
    return summary, evidence


def _prepared(evidence):
    stage = evidence["module_preparation"]
    assert stage["status"] == "prepared" and stage["source"] == "archive_cache"
    assert stage["manager"] == _MANAGER and stage["cli_sha512"] == _SRI
    assert stage["unique_releases"] == 4 and stage["before"]["packages"] == stage["after"]["packages"] == 3
    assert stage["before"]["manifest_sha256"] != stage["after"]["manifest_sha256"]
    assert evidence["before"]["snapshot_sha256"] != evidence["after"]["snapshot_sha256"]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV) or not _TARBALL.is_absolute(),
                    reason="requires the Linux Docker Node image and the exact offline pnpm CLI archive")
@pytest.mark.parametrize("scenario", ["passing", "regression", "changed"])
def test_pnpm_linux_smoke(tmp_path, scenario, capsys):
    case = _fixture(tmp_path, scenario)
    _cache_cli(case.cache)
    summary, evidence = _verify(case, os.environ[IMAGE_ENV], passing=scenario == "passing")
    stdout, stderr = capsys.readouterr()
    assert "private-js-output" not in stdout + stderr
    _prepared(evidence)
    before, after = evidence["before"], evidence["after"]
    if scenario == "changed":
        _passed(before, "contract " + _OLD)
        _passed(after, "contract " + _NEW)
        assert evidence["status"] == "blocked" and evidence["reasons"] == ["test_suite_changed"]
        return
    _passed(before)
    if scenario == "regression":
        assert after["status"] == "failed" and after["exit_code"] > 0
        assert evidence["status"] == "failed" and evidence["reasons"] == ["after_failed"]
        return
    _passed(after)
    assert evidence["status"] == "passed" and not evidence["reasons"]
    assert summary["node_checks"] == {
        "profile": "node:test", "tests": 1, "suite_sha256": _digest("contract"),
        "manager": _MANAGER, "pnpm_checker_sha256": evidence["pnpm_checker_sha256"],
        "registry_sha256": {s: evidence["module_preparation"][s]["manifest_sha256"] for s in ("before", "after")},
        "lock_sha256": {"before": _sha(case.before), "after": _sha(case.after)},
    }
    rescan = tmp_path / "rescan"
    assert ci.main([*case.args, "--node-version", "24.22.3", "--fail-on", "any", "-o", str(rescan)]) == 0
    assert read(rescan / "findings.json") == [] and read(rescan / "summary.json")["versions_checked"] == 3
    _graph(read(rescan / "project-0001/sbom.json"), _NEW)


def test_wrong_cli_archive_never_reaches_a_docker_process(tmp_path, monkeypatch):
    from scripts.checked_pnpm import CLI

    def forbidden(*args, **kwargs):
        pytest.fail("A failed archive check must not start Docker or make a network request")

    case = _fixture(tmp_path, "passing")
    (case.cache / CLI.filename()).write_bytes(b"private-invalid-cli")
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", forbidden)
    _, evidence = _verify(case, isolated_tests.NODE_IMAGE)
    assert evidence["status"] == "blocked" and evidence["module_preparation"]["status"] == "blocked"
    assert evidence["module_preparation"]["reasons"] == ["module_hash_mismatch"]
    assert evidence["before"]["status"] == evidence["after"]["status"] == "not_run"


@pytest.mark.skipif(not _TARBALL.is_absolute(), reason="requires the exact offline pnpm CLI archive")
def test_pnpm_archives_staged_readonly_before_first_container(tmp_path, monkeypatch):
    case = _fixture(tmp_path, "passing")
    _cache_cli(case.cache)
    staged = {}

    def stop_before_docker(args, cwd, timeout, *, stdout):
        assert args[:2] == ["fixture-docker", "run"] and "--pull=never" in args
        assert args[args.index("--network") + 1] == "none"
        mounts = [args[i + 1] for i, opt in enumerate(args) if opt == "--mount"]
        assert len(mounts) == 3 and all(m.endswith(",readonly") for m in mounts)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in mounts}
        assert set(paths) == {"/input", "/modules", "/checker"}
        assert "--read-only" in args and "--user=65534:65534" in args
        assert (paths["/checker"] / "pnpm.cjs").read_bytes() == isolated_tests._PNPM_CHECKER.read_bytes()
        assert (paths["/checker"] / "run.cjs").read_bytes() == isolated_tests._NODE_CHECKER.read_bytes()
        assert args[-1].index("/checker/pnpm.cjs") < args[-1].index("/checker/run.cjs")
        assert (paths["/input"] / "pnpm-lock.yaml").read_bytes() == case.before
        assert paths["/modules"].name == "before" and not staged
        for side, version, raw in (("before", _OLD, case.before), ("after", _NEW, case.after)):
            folder = paths["/modules"].parent / side
            assert (folder / "pnpm.tgz").read_bytes() == _TARBALL.read_bytes()
            staged[side] = _sha((folder / "registry.json").read_bytes())
            data = read(folder / "registry.json")
            assert data["lock_sha256"] == _sha(raw)
            assert data["manifest_sha256"] == _sha((case.root / "package.json").read_bytes())
            assert data["roots"] == {parent: "1.0.0" for parent in _PARENTS}
            assert len(data["packages"]) == 3
            assert {row["name"] for row in data["packages"]} == {"demo", *_PARENTS}
            for row in data["packages"]:
                name = row["name"]
                expected = version if name == "demo" else "1.0.0"
                release = case.records[name + "@" + expected]
                assert row["version"] == expected and row["integrity"] == release["dist"]["integrity"]
                assert row["dependencies"] == release["dependencies"]
                assert row["children"] == ({} if name == "demo" else {"demo": version})
                assert (folder / row["file"]).read_bytes() == (case.cache / row["file"]).read_bytes()
        assert "DEPREACH_PNPM_REGISTRY_SHA256=" + staged["before"] in args
        raise OSError("test boundary before Docker")

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", stop_before_docker)
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("unexpected network request"))
    _, evidence = _verify(case, isolated_tests.NODE_IMAGE)
    _prepared(evidence)
    assert evidence["status"] == "blocked" and evidence["after"]["status"] == "not_run"
    assert staged == {side: evidence["module_preparation"][side]["manifest_sha256"] for side in ("before", "after")}
