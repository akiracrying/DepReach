"""Verify the full CLI with RubyGems and, on Ubuntu, the local isolated checker image."""
import hashlib
import os
from pathlib import Path
import sys

import pytest

from scripts import ci
from tests.gem_example import PURL, build
from tests.test_ci import read


_RUBY = os.environ.get("DEPREACH_RUBY_SMOKE_BINARY")
_IMAGE = os.environ.get("DEPREACH_SMOKE_IMAGE")
pytestmark = pytest.mark.skipif(not _RUBY or not Path(_RUBY).is_absolute(), reason="requires trusted Ruby")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The RubyGems checker requires local artifacts only")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _files(example):
    return {p.name: p.read_bytes() for p in example.app.iterdir()}


@pytest.mark.parametrize("layout,count", [("direct", 1), ("diamond", 2), ("both", 3)])
def test_resolve_both_graphs_and_rescan_every_gem(tmp_path, layout, count):
    case = build(tmp_path, Path(_RUBY), mode=layout, newline="\r\n" if layout == "both" else "\n")
    before = _files(case)
    out = tmp_path / "out"
    assert ci.main([*case.args, "-o", str(out)]) == 0
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["status"] == "proposed" and not proposal["apply_eligible"]
    assert proposal["incoming_requirements"] == count
    assert proposal["packages_checked"] == proposal["rescan"]["versions_checked"] == (1 if layout == "direct" else 3)
    assert proposal["ruby_version"] and proposal["rubygems_version"]
    assert proposal["ruby_sha256"] == _digest(Path(_RUBY).read_bytes())
    assert proposal["project_sha256"] == _digest(case.project.read_bytes())
    assert proposal["after_sha256"] == _digest(case.updated)
    assert proposal["rescan"]["removed"] == [{"purl": PURL, "advisory": "TEST-LEAF"}]
    assert not proposal["rescan"]["remaining"] and _files(case) == before


def test_second_parent_stops_a_transitive_change(tmp_path):
    case = build(tmp_path, Path(_RUBY), constraint="= 1.2.0")
    before = _files(case)
    out = tmp_path / "out"
    assert ci.main([*case.args, "-o", str(out)]) == 3
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["status"] == "blocked" and not proposal["apply_eligible"]
    assert _files(case) == before


@pytest.mark.skipif(sys.platform != "linux" or not _IMAGE, reason="requires the local Linux checker image")
@pytest.mark.parametrize("layout", ["direct", "diamond"])
@pytest.mark.parametrize("mode", ["accept", "baseline", "reject"])
def test_linux_checker_requires_clean_before_and_after(tmp_path, layout, mode):
    case = build(tmp_path, Path(_RUBY), mode=layout)
    hashes = [_digest(x) for x in (case.project.read_bytes(), case.lock.read_bytes(), case.updated)]
    (case.app / "gem-contract.txt").write_bytes((" ".join([*hashes, mode]) + "\n").encode())
    (case.app / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    before = _files(case)
    out = tmp_path / "out"
    args = [*case.args, "--apply", "--verify-image", _IMAGE, "--verify-timeout", "30"]
    code = ci.main([*args, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == (0 if mode == "accept" else 3), summary["errors"]
    proposal = read(out / "project-0001/proposal.json")
    checks = read(out / "verification.json")
    assert checks["image"] == _IMAGE
    assert checks["before"]["command"] == checks["after"]["command"]
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == summary["verification"] == proposal["project_tests"]
    assert checks["before"]["exit_code"] == (47 if mode == "baseline" else 0)
    if mode == "accept":
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert checks["verified_inputs"] == summary["verified_inputs"] and not checks["reasons"]
        assert proposal["apply_eligible"] and summary["applied"] == ["Gemfile.lock"]
        assert _files(case) == {**before, "Gemfile.lock": case.updated}
        again = tmp_path / "again"
        assert ci.main([*args, "-o", str(again)]) == 0
        assert not read(again / "findings.json") and not read(again / "summary.json")["applied"]
    else:
        assert not proposal["apply_eligible"] and not summary["applied"] and _files(case) == before
        if mode == "baseline":
            assert checks["status"] == "blocked" and checks["after"]["status"] == "not_run"
            assert checks["reasons"] == ["before_failed"]
        else:
            assert checks["status"] == "failed" and checks["after"]["exit_code"] == 48
            assert checks["reasons"] == ["after_failed"]
