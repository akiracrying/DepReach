"""Verify approved inventory bytes again before publishing any CI findings."""
import os
from pathlib import Path
import re

import pytest

from scripts import ci
from scripts.build_calls import Inputs
from tests import deno_fixtures, test_ci_actions, test_ci_cargo_build, test_ci_julia_build
from tests import test_ci_pub_build, test_ci_swift_build
from tests.test_ci import read
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _rust(root):
    # Keep the optional Rust grammar local to these cases.
    from tests.test_ci_rust_calls import _args

    return _args(root)


def _actions(root):
    args = test_ci_actions._prepare(root)
    test_ci_actions._file(Path(args[0]) / "action.yml", test_ci_actions._COMPOSITE)
    return args


_CASES = {
    "cargo": (test_ci_cargo_build._prepare, ("lock/Cargo.lock", "metadata.json", "build.json")),
    "rust": (_rust, ("review.json", "sources/*.rs")),
    "pub": (test_ci_pub_build._prepare, (
        "inventory/pubspec.yaml", "inventory/pubspec.lock", "deps.json", "approval.json")),
    "swift": (test_ci_swift_build._prepare, (
        "inventory/Package.swift", "inventory/Package.resolved", "deps.json", "approval.json")),
    "deno": (deno_fixtures.prepare, ("inventory/deno.lock", "approval.json")),
    "julia": (test_ci_julia_build._prepare, ("source/Project.toml", "source/Manifest.toml", "approval.json")),
    "actions": (_actions, ("repo/" + test_ci_actions._MANIFEST, "repo/action.yml", "selection.json")),
}


@pytest.mark.parametrize("profile,change", [
    pytest.param(name, path, id=f"{name}-{path or 'unchanged'}")
    for name, (_, paths) in _CASES.items() for path in (None, *paths)
])
def test_selected_inputs_remain_bound_until_publication(tmp_path, monkeypatch, profile, change):
    argv = _CASES[profile][0](tmp_path)
    if "--fail-on" not in argv:
        argv.extend(["--fail-on", "any"])
    out = tmp_path / "out"
    projects = 2 if profile == "actions" else 1
    written = []
    published = []
    save = ci.write_json
    if change:
        target = sorted(tmp_path.glob(change))[0]
        before = target.read_bytes()
        stat = target.stat()
        identity = Inputs._identity
        initial = identity(target)

        # POSIX ctime normally detects the rewrite. Simulate an unchanged
        # identity for this single file on every platform to isolate the hash.
        def metadata(path):
            return initial if path == target else identity(path)

        monkeypatch.setattr(Inputs, "_identity", staticmethod(metadata))

    def after_write(path, data):
        save(path, data)
        if path.name == "findings.json" and data:
            published.append((len(written), path))
        if path.name == "open-risks.json":
            written.append(path)
            if change and len(written) == projects:
                # The Actions approval covers two inputs. Change one only
                # after both have been analyzed, retaining the file length.
                target.write_bytes(re.sub(rb"[a-z]", lambda letter: letter[0].upper(), before, count=1))
                os.utime(target, ns=(stat.st_atime_ns, stat.st_mtime_ns))

    monkeypatch.setattr(ci, "write_json", after_write)
    code = ci.main(argv)
    assert len(written) == projects
    summary = read(out / "summary.json")
    assert summary["exit_code"] == code
    if not change:
        assert code == 1 and not summary["errors"]
        rows = read(out / "findings.json")
        assert rows and len(rows) == summary["findings"]
        assert len(published) == projects + 1 and all(n == projects for n, _ in published)
        assert len(read(out / "results.sarif")["runs"][0]["results"]) == len(rows)
        return
    assert target.read_bytes() != before
    assert target.stat().st_size == stat.st_size and target.stat().st_mtime_ns == stat.st_mtime_ns
    assert code == 4 and summary["errors"] and not summary["findings"]
    assert not published and all(not read(path) for path in out.rglob("findings.json"))
    assert all(not run["results"] for path in out.rglob("results.sarif") for run in read(path)["runs"])
