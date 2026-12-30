"""Offline tests for scripts.gitlab_lookup."""

import pytest

from scripts.gitlab_lookup import lookup_draft

PID = 42
SRC = "feat/x"
TGT = "main"
SHA = "a" * 40


def _row(**over):
    base = {
        "iid": 7,
        "source_project_id": PID,
        "target_project_id": PID,
        "source_branch": SRC,
        "target_branch": TGT,
        "sha": SHA,
        "draft": True,
        "state": "opened",
    }
    base.update(over)
    return base


def _run(pages):
    it = iter(pages)

    def get_page(path, params):
        assert path == f"/projects/{PID}/merge_requests"
        assert "target_branch" not in params
        item = next(it)
        if isinstance(item, Exception):
            raise item
        return item

    return lookup_draft(
        get_page, project_id=PID, source_branch=SRC, target_branch=TGT, candidate_sha=SHA
    )


def test_valid_single_and_empty():
    assert _run([(200, [_row()], "")]) == 7
    assert _run([(200, [_row(project_id=PID)], "")]) == 7
    assert _run([(200, [], "")]) is False


@pytest.mark.parametrize(
    "pages",
    [
        [(200, [_row(), _row(iid=8, sha="b" * 40)], "")],
        [(200, [_row(iid=7), _row(iid=7)], "")],
        [(200, [_row(source_project_id=99)], "")],
        [(200, [_row(project_id=PID + 1)], "")],
        [(200, [_row(project_id=None)], "")],
        [(200, [_row(project_id=str(PID))], "")],
        [(200, [_row(project_id=float(PID))], "")],
        [(200, [_row(sha="b" * 40)], "")],
        [(200, [], "2"), TimeoutError("boom")],
        [(200, [], "2"), (200, [], "1")],
        [(200, [_row(state="closed")], "")],
        [(200, [_row()], None)],
        [(200, [_row()], "2"), (200, [_row(iid=8)], "")],
    ],
)
def test_fail_closed(pages):
    assert _run(pages) is None


def test_request_lookup_requires_the_same_approved_project_and_identity(tmp_path):
    from scripts.gitlab_ledger import DraftLedger
    from scripts.gitlab_lookup import lookup_for_request

    path = tmp_path / "drafts.sqlite"
    DraftLedger.initialize(path)
    ledger = DraftLedger(path, PID)
    key = ("b" * 40, SHA, "c" * 64)
    args = dict(ledger=ledger, project_id=PID, source_branch=SRC, target_branch=TGT,
                approved_identity=key, get_page=lambda *_: pytest.fail("unexpected page read"))
    for change in (dict(project_id=PID + 1), dict(project_id=True), dict(target_branch=SRC),
                   dict(approved_identity=("d" * 40, *key[1:])),
                   dict(approved_identity=(key[0], "d" * 40, key[2])),
                   dict(approved_identity=(*key[:2], "d" * 64)), dict(approved_identity=list(key))):
        assert lookup_for_request(key, **(args | change)) is None
    assert lookup_for_request(list(key), **args) is None
    for invalid in (("0" * 40, *key[1:]), (key[0], key[0], key[2]), (*key[:2], "bad")):
        assert lookup_for_request(invalid, **(args | dict(approved_identity=invalid))) is None

    def observe(rows):
        return lookup_for_request(key, **(args | dict(get_page=lambda *_: (200, rows, ""))))

    assert observe([_row(iid=1)]) is True
    assert observe([_row(iid=42)]) is True
    assert observe([]) is False
    for change in (dict(iid=True), dict(target_project_id=99), dict(source_branch="other"),
                   dict(target_branch="other"), dict(sha="e" * 40)):
        assert observe([_row(**change)]) is None
    assert ledger.lookup(key) is False
    path.unlink()
    assert lookup_for_request(key, **args) is None and not path.exists()
