"""Boundary checks for ranking order, selection and time budgets."""
import json
from types import SimpleNamespace

import pytest

from scripts import shadow


def _item(index=1, **flags):
    return {"project_index": 1, "finding_index": index, "entry_index": 1,
            "instance_index": 1, "witness_index": 1, "target_index": None,
            "binding_sha256": str(index) * 64, "features": {
                "path_status": "witnessed", "test_status": "absent", "duplicates": False,
                "gaps": False, "depth": 3, "language": "python", **flags}}


@pytest.fixture
def run(tmp_path, monkeypatch):
    folder, out = tmp_path / "saved", tmp_path / "rank.json"
    folder.mkdir()

    def invoke(candidates, *extra, code=3, omissions=None):
        def collect(*args, **kwargs):
            return code, candidates, omissions or {}
        monkeypatch.setattr(shadow.shadow_candidates, "collect", collect)
        status = shadow.main([str(folder), "-o", str(out), *extra])
        if status:
            assert status == 4 and not out.exists()
            return None
        return json.loads(out.read_bytes())

    return invoke


def test_order_observations_and_gaps_are_tie_breakers_only(run):
    items = [_item(), _item(2, depth=2), _item(3, gaps=True), _item(4, test_status="observed"),
             dict(_item(5, path_status="unconfirmed", test_status="observed", depth=0),
                  target_index=1, witness_index=None)]
    report = run(items[::-1])
    assert [c["finding_index"] for c in report["candidates"]] == [4, 3, 2, 1, 5]
    assert report["scan_exit_code"] == 3 and report["status"] == "preview"
    assert report["input_chars"] == len(json.dumps(report["body"]))


@pytest.mark.parametrize("items", [
    [_item(), _item()], [_item(language="internal")], [_item(source="text")], [_item(depth=True)],
    [_item(depth=0)], [_item(depth=65)], [_item(path_status="unconfirmed")],
    [dict(_item(), entry_index=False)], [dict(_item(), binding_sha256="wrong")],
    [dict(_item(path_status="unconfirmed", depth=0), witness_index=None)],
])
def test_unexpected_record_never_reaches_a_request(run, items, monkeypatch):
    monkeypatch.setattr(shadow.shadow_provider, "request", lambda *a: pytest.fail("unexpected request"))
    assert run(items) is None


def test_do_not_export_arbitrary_omissions(run):
    assert run([], omissions={"secret": 1}) is None


def test_skip_without_candidates(run, monkeypatch):
    monkeypatch.setattr(shadow.shadow_provider, "request", lambda *a: pytest.fail("unexpected request"))
    report = run([], "--live", "--model", "fixture")
    assert report["status"] == "skipped" and report["reason"] == "no_candidates"
    assert report["requests"] == report["reserved_output_tokens"] == 0


@pytest.mark.parametrize("case", ["slow", "bad_order", "exception"])
def test_discard_invalid_or_late_results(run, monkeypatch, capsys, case):
    now = [0]
    monkeypatch.setattr(shadow, "time", SimpleNamespace(monotonic=lambda: now[0]))

    def ask(*args):
        if case == "exception":
            raise RuntimeError("PRIVATE")
        now[0] = 4 if case == "slow" else 1
        return {"status": "completed", "next_check": "inspect_call_path",
                "order": ["c2", "c1" if case == "slow" else "PRIVATE"]}

    monkeypatch.setattr(shadow.shadow_provider, "ask", ask)
    report = run([_item(1), _item(2)], "--live", "--model", "fixture", "--timeout", "3")
    assert report["status"] == "error" and report["proposed_order"] == ["c1", "c2"]
    assert report["positions_changed"] == 0 and report["requests"] == 1
    assert report["elapsed_ms"] == now[0] * 1000
    assert report["reason"] == {"slow": "time_budget", "bad_order": "invalid_provider_response",
                                "exception": "provider_unavailable"}[case]
    assert "PRIVATE" not in json.dumps(report) + str(capsys.readouterr())
