"""Follow one advisory through two npm installations, verified updates and fresh inventory.

The ordinary test uses a strict process double. Only the provisioned Linux job
runs the authored node:test fixture, with no network in the test containers.
"""
import json
import os
from pathlib import Path
import shutil
import sys

import pytest

from scripts import ci, isolated_tests
from tests.test_node_checker_smoke import (
    IMAGE_ENV, LEAF, NEW, OLD, WRAPPER, _archive, _digest, _entry, _fixture, _json, _leaf_source, _passed,
)
from tests.test_watch import recheck, write


SECOND = "node_modules/exporter"
COPIES = (LEAF, SECOND + "/node_modules/leaf")
PATCH = "1.1.1"


def _project(folder):
    root, cache, args = _fixture(folder, "nested_regression")
    # Only the second parent checks the value. Losing either copy breaks
    # the contract even if the package manager could hoist another install.
    test = root / "test/unit/http.js"
    test.write_text(test.read_text(encoding="utf-8").replace("'wrapper'", "'exporter'"), encoding="utf-8")
    releases = _json(folder / "releases.json")
    exporter = _archive(cache, {"name": "exporter", "version": "2.0.0",
                                "dependencies": {"leaf": "^1.0.0"}}, WRAPPER)
    lock = _json(root / "package-lock.json")
    packages = lock["packages"]
    packages[""]["dependencies"]["exporter"] = "^2"
    packages[SECOND] = _entry(exporter)
    packages[COPIES[1]] = packages[LEAF].copy()
    write(root / "package.json", packages[""])
    (root / "package-lock.json").write_bytes((json.dumps(lock, indent=2) + "\n").encode())
    write(folder / "releases.json", [exporter, *releases])
    return root, cache, args


def _open(report):
    finding, = _json(report / "findings.json")
    assert finding["purl"] == "pkg:npm/leaf@" + OLD
    assert len(set(finding["component_refs"])) == 2
    routes = finding.get("installation_paths") or finding["dependency_paths"]
    assert {route["component_ref"] for route in routes} == set(finding["component_refs"])
    assert sorted([step["purl"] for step in route["steps"]] for route in routes) == [
        [f"pkg:npm/{name}@2.0.0", "pkg:npm/leaf@" + OLD] for name in ("exporter", "wrapper")]
    risk, = _json(report / "project-0001/open-risks.json")
    assert risk["status"] == "open" and finding["reachability"]["is_reachable"] is None


def _pilot(folder, image):
    root, cache, args = _project(folder)
    lock = root / "package-lock.json"
    initial = lock.read_bytes()
    base = shutil.copytree(root, folder / "base")
    original, failed, applied, final = (folder / name for name in ("original", "failed", "applied", "final"))
    current = _json(folder / "advisories.json")
    first = [{"id": "TEST-1", "affected": [{"package": {"name": "leaf", "ecosystem": "npm"},
                                           "versions": [OLD]}]}]
    frozen = write(folder / "first.json", first)
    target = ["--node-version", "24.22.3", "--target-os", "linux", "--target-cpu", "x64", "--libc", "glibc"]
    assert ci.main([str(root), "--offline", "--advisories", str(frozen), *target, "--fail-on", "any",
                    "-o", str(original)]) == 1
    _open(original)
    event = ["--fail-on-event", "fix_hints_changed"]
    available, state = recheck(original, current, "available", code=1, options=event)
    assert [item["kind"] for item in state["events"]] == ["fix_hints_changed"]
    _open(available)

    verify = [*args, "--verify-node", "--npm-archive-cache", str(cache), "--verify-image", image, "--apply"]
    assert ci.main([*verify, "-o", str(failed)]) == 3
    attempt = _json(failed / "verification.json")
    assert attempt["status"] == "failed" and attempt["reasons"] == ["after_failed"]
    _passed(attempt["before"], nested=True)
    assert attempt["after"]["status"] == "failed"
    assert not _json(failed / "summary.json")["applied"] and lock.read_bytes() == initial
    unchanged, state = recheck(available, current, "unchanged", options=event)
    assert not state["events"]
    _open(unchanged)

    # A new release, not a second archive for the same version, fixes the regression.
    metadata = folder / "releases.json"
    candidate = _archive(cache, {"name": "leaf", "version": PATCH}, _leaf_source(PATCH))
    write(metadata, [*_json(metadata)[:-1], candidate])
    current[0]["affected"][0]["ranges"][0]["events"][-1] = {"fixed": PATCH}
    write(folder / "advisories.json", current)
    revised, state = recheck(unchanged, current, "revised", code=1, options=event)
    assert [item["kind"] for item in state["events"]] == ["fix_hints_changed"]
    _open(revised)
    assert ci.main([*verify, "-o", str(applied)]) == 0
    evidence = _json(applied / "verification.json")
    assert evidence["status"] == "passed" and evidence["module_preparation"]["status"] == "prepared"
    for side in ("before", "after"):
        _passed(evidence[side], nested=True)
        assert evidence["module_preparation"][side]["packages"] == 4
    assert _json(applied / "summary.json")["applied"] == ["package-lock.json"]
    expected = json.loads(initial)
    for slot in COPIES:
        expected["packages"][slot] = _entry(candidate)
    assert _json(lock) == expected
    assert not (root / "node_modules").exists() and (base / lock.name).read_bytes() == initial

    # A recheck cannot infer that the application changed. Only a new
    # inventory can compare the actual installation slots with the base.
    stale, state = recheck(revised, current, "stale", options=event)
    assert not state["events"]
    _open(stale)
    assert ci.main([*args[:4], *target, "--base-root", str(base), "--fail-on", "any",
                    "--require-complete", "-o", str(final)]) == 0
    summary = _json(final / "summary.json")
    assert not summary["findings"] and summary["coverage"] == "complete_for_inputs"
    assert summary["comparison"]["resolved"] == 1 and not summary["comparison"]["uncertain"]
    assert not _json(final / "project-0001/open-risks.json")
    nodes = _json(final / "project-0001/sbom.json")["components"]
    assert len({c["bom-ref"] for c in nodes if c["purl"] == "pkg:npm/leaf@" + PATCH}) == 2


def test_replay_full_pilot_without_running_application_code(tmp_path, monkeypatch):
    staged = []

    def invoke(args, cwd, timeout, *, stdout):
        assert args[args.index("--network") + 1] == "none"
        assert "--pull=never" in args and "--read-only" in args and "--user=65534:65534" in args
        mounts = [args[i + 1] for i, opt in enumerate(args) if opt == "--mount"]
        assert len(mounts) == 3 and all(m.endswith(",readonly") for m in mounts)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in mounts}
        version = (OLD, NEW, OLD, PATCH)[len(staged)]
        staged.append(version)
        packages = _json(paths["/input"] / "package-lock.json")["packages"]
        for slot in COPIES:
            assert packages[slot]["version"] == version
            source = paths["/modules"] / slot.removeprefix("node_modules/") / "index.js"
            assert source.read_bytes() == _leaf_source(version, version == NEW)
        if version == NEW:
            return 1
        proof = {"tests": 2, "suite_sha256": _digest("contract", nested=True)}
        stdout.write(json.dumps(proof).encode() + b"\n")
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    _pilot(tmp_path, isolated_tests.NODE_IMAGE)
    assert staged == [OLD, NEW, OLD, PATCH]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires the isolated Linux Docker Node checker")
def test_two_parents_one_regression_and_one_verified_repair(tmp_path):
    _pilot(tmp_path, os.environ[IMAGE_ENV])
