"""Verify the full CLI with Dart Pub and, on Ubuntu, the local isolated checker image."""
import hashlib
import os
from pathlib import Path
import sys

import pytest

from scripts import ci, repair_rank, watch
from tests.check_lock_image import check_patch
from tests.pub_fix_fixtures import PURL, build
from tests.test_ci import read


_DART = os.environ.get("DEPREACH_DART_BINARY")
_IMAGE = os.environ.get("DEPREACH_SMOKE_IMAGE")
pytestmark = pytest.mark.skipif(not _DART or not Path(_DART).is_absolute(), reason="requires trusted Dart")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The Dart Pub checker requires local artifacts only")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _files(example):
    return {p.name: p.read_bytes() for p in example.app.iterdir()}


@pytest.mark.parametrize("layout,count", [("direct", 1), ("diamond", 2), ("both", 3)])
def test_resolve_both_graphs_and_rescan_every_package(tmp_path, layout, count):
    case = build(tmp_path, Path(_DART), mode=layout, newline="\r\n" if layout == "both" else "\n")
    before = _files(case)
    out = tmp_path / "out"
    assert ci.main([*case.args, "-o", str(out)]) == 0
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["status"] == "proposed" and not proposal["apply_eligible"]
    assert proposal["incoming_requirements"] == count
    assert proposal["packages_checked"] == proposal["rescan"]["versions_checked"] == (1 if layout == "direct" else 3)
    assert proposal["dart_version"] and len(proposal["pub_graph"]["roots"]) == count
    assert proposal["dart_sha256"] == _digest(Path(_DART).read_bytes())
    assert proposal["project_sha256"] == _digest(case.project.read_bytes())
    assert proposal["after_sha256"] == _digest(case.updated)
    assert proposal["rescan"]["removed"] == [{"purl": PURL, "advisory": "TEST-LEAF"}]
    assert not proposal["rescan"]["remaining"] and _files(case) == before
    watch._load(out)
    codes, candidates, omitted, _ = repair_rank.collect([out], 3)
    assert codes == [0] and not omitted
    assert candidates[0]["features"]["transitive"] is (layout == "diamond")


def test_second_parent_stops_a_transitive_change(tmp_path):
    case = build(tmp_path, Path(_DART), constraint="1.2.0")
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
    case = build(tmp_path, Path(_DART), mode=layout)
    check_patch(case, "pub-contract.txt", _IMAGE, mode)
