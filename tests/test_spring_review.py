"""Conditional Spring review uses the original CI build and finding."""
from copy import deepcopy

import pytest

from scripts import ci, spring_entry_review
from tests.test_ci import read
from tests.test_fleet import offline
from tests.test_spring_annotations import _bytes
from tests.test_spring_discovery import _build

pytestmark = pytest.mark.usefixtures("offline")


def _scan(root, classes=None, *, gradle=False):
    args, argv = _build(root, classes, gradle=gradle)
    assert ci.main(argv) == 1
    project, = read(args["output"] / "summary.json")["projects"]
    rows = read(args["output"] / "findings.json")
    return dict(args, project=project, findings=rows, finding_id=rows[0]["fingerprint"]), argv


def test_discover_and_traverse_once_per_handler(tmp_path):
    classes = {"client/Handler": _bytes(literal=True), "client/Other": _bytes(owner="client/Other", mode="gap")}
    args, _ = _scan(tmp_path, classes)
    before = deepcopy(args)
    result = spring_entry_review.review(**args)
    assert args == before and args["findings"][0]["jvm_call_evidence"]["status"] == "no_path_found"
    assert result["runtime_proven"] is result["registration_proven"] is False
    assert result["is_reachable"] is None and "private-route" not in repr(result)
    handler, peer = result["handlers"]
    assert handler["status"] == "path_found" and handler["reasons"] == []
    witness, = handler["witnesses"]
    assert witness["component_ref"] == result["component_ref"]
    assert [s["name"] for s in witness["steps"]] == ["handle", "forward", "encode"]
    assert peer["status"] == "unknown" and peer["reasons"] == ["unresolved_call"]
    assert result["status"] == "incomplete" and not result["truncated"]


def test_empty_is_not_negative(tmp_path):
    args, _ = _scan(tmp_path, {})
    result = spring_entry_review.review(**args)
    assert result["handlers"] == [] and result["reasons"] == ["no_supported_mapping"]
    assert result["status"] == "incomplete"


def test_bounded_discovery(tmp_path):
    args, _ = _scan(tmp_path, {f"client/H{i}": _bytes(owner=f"client/H{i}") for i in range(17)})
    result = spring_entry_review.review(**args)
    assert len(result["handlers"]) == 16 and result["truncated"] and "handler_limit" in result["reasons"]


def test_wrong_finding(tmp_path):
    args, _ = _scan(tmp_path)
    args["finding_id"] = "0" * 64
    with pytest.raises(ValueError):
        spring_entry_review.review(**args)
