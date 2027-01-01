"""Compare application entries against the same authored Go build."""
from copy import deepcopy

import pytest

from scripts import go_entry_review
from tests.test_ci_go_list import offline
from tests.test_go_entry_review import _case

pytestmark = pytest.mark.usefixtures("offline")


def _batch(root):
    args = _case(root, peers=True)
    pin = {key: args.pop(key) for key in ("package", "symbol", "line", "file", "sha256")}
    args["entries"] = [pin, dict(pin, symbol="Idle", line=20), dict(pin, symbol="Dynamic", line=30)]
    return args


def test_compare_once_and_keep_uncertainty_local(tmp_path, monkeypatch):
    args = _batch(tmp_path)
    before = deepcopy(args)
    captures = []
    original = go_entry_review.Review

    def counted(*paths):
        captures.append(paths)
        return original(*paths)

    monkeypatch.setattr(go_entry_review, "Review", counted)
    results = go_entry_review.compare(**args)
    assert len(captures) == 1 and args == before
    assert [r["entry"] for r in results] == args["entries"]
    assert [r["status"] for r in results] == ["path_found", "no_path_found", "unknown"]
    assert [r["reasons"] for r in results] == [[], [], ["reflection"]]
    for row in results:
        assert row["runtime_proven"] is row["registration_proven"] is False
        assert row["is_reachable"] is None
        assert row["target"] == results[0]["target"]
        assert row["calls_sha256"] == before["project"]["go_calls"]["calls_sha256"]


@pytest.mark.parametrize("case", ["empty", "limit", "duplicate", "stale", "extra"])
def test_invalid_batch_has_no_partial_result(tmp_path, case):
    args = _batch(tmp_path)
    pins = args["entries"]
    if case == "empty":
        pins.clear()
    elif case == "limit":
        pins[:] = [dict(pins[0], symbol=f"H{i}") for i in range(17)]
    elif case == "duplicate":
        pins.append(pins[0])
    elif case == "extra":
        pins[-1]["extra"] = True
    else:
        pins[-1]["line"] += 1
    with pytest.raises(ValueError, match="Invalid Go entry review"):
        go_entry_review.compare(**args)
