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
    assert _run([(200, [], "")]) is False


@pytest.mark.parametrize(
    "pages",
    [
        [(200, [_row(), _row(iid=8, sha="b" * 40)], "")],
        [(200, [_row(iid=7), _row(iid=7)], "")],
        [(200, [_row(source_project_id=99)], "")],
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
