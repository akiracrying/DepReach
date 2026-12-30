"""Offline tests for scripts.gitlab_lookup."""

import json

import pytest

from scripts.gitlab_lookup import decode_page, lookup_draft
from tests.test_gitlab_sca import hashed_pin_proof, no_network, offline, simulated_hashed_checks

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


_FINAL = [("X-Page", "1"), ("X-Next-Page", "")]


def _raw_lookup(*responses):
    pages = []

    def get_page(path, params):
        page = params["page"]
        pages.append(page)
        assert path == f"/projects/{PID}/merge_requests" and params["per_page"] == 100
        return decode_page(*responses[page - 1], page=page)

    result = lookup_draft(get_page, project_id=PID, source_branch=SRC, target_branch=TGT, candidate_sha=SHA)
    assert pages == list(range(1, len(responses) + 1))
    return result


def test_decode_page_requires_explicit_end_and_reads_later_conflicts():
    row = json.dumps([_row(title="Ren\u00e9")], ensure_ascii=False).encode()
    headers = (("x-pAge", "1"), ("X-NEXT-PAGE", ""), ("Content-Type", "application/json; charset=utf-8"),
               ("Content-Length", str(len(row))), ("X-Total", "1"), ("X-Total-Pages", "1"))
    assert _raw_lookup((200, headers, row)) == 7
    assert _raw_lookup((200, _FINAL, row.replace(b'"iid": 7', b'"iid": 8, "iid": 7'))) is None
    assert _raw_lookup((200, _FINAL, b"[]")) is False
    first = (200, [("X-Page", "1"), ("X-Next-Page", "2")], row)
    last = [("X-Page", "2"), ("X-Next-Page", ""), ("X-Prev-Page", "1"), ("X-Per-Page", "100")]
    assert _raw_lookup(first, (200, last, b"[]")) == 7
    assert _raw_lookup(first, (200, last, json.dumps([_row(iid=8)]).encode())) is None
    assert _raw_lookup(first, (200, last, row[:-1])) is None
    assert _raw_lookup(first, (200, _FINAL, b"[]")) is None
    assert _raw_lookup(first, (200, [("X-Page", "2")], b"[]")) is None


@pytest.mark.parametrize("headers", [
    [], _FINAL[:1], _FINAL[1:], dict(_FINAL), [*_FINAL, ("x-Page", "1")],
    [*_FINAL, ("x-next-page", "2")], [*_FINAL, ("X-Test", "a"), ("x-test", "b")],
    [*_FINAL, ("Bad Name", "value")], [*_FINAL, ("X-Test", "value\r\n")],
    [*_FINAL, ("X-Test",)], [*_FINAL, ("X-Test", "x" * 16384)],
    [*_FINAL, *((f"X-{i}", "") for i in range(63))],
    [("X-Page", "01"), ("X-Next-Page", "")], [("X-Page", "2"), ("X-Next-Page", "")],
    *[[("X-Page", "1"), ("X-Next-Page", value)] for value in (None, 2, " ", "02", "1", "3", "2, 3")],
    *[[*_FINAL, pair] for pair in (("X-Total", "1"), ("X-Total-Pages", "2"), ("X-Prev-Page", "1"),
                                  ("X-Per-Page", "10"), ("Content-Length", "20"), ("Content-Encoding", "gzip"),
                                  ("Content-Range", "bytes 0-1/9"), ("Transfer-Encoding", "chunked"),
                                  ("Content-Type", "text/html"), ("Link", '<other>; rel="next"'))],
])
def test_decode_page_rejects_ambiguous_headers(headers):
    assert _raw_lookup((200, headers, b"[]")) is None


@pytest.mark.parametrize("body", [
    b"", b"[", b"[]...", b"\xff", b"\xef\xbb\xbf[]", b"{}", b"[1]", "[]",
    b'[{"iid":1,"iid":2}]', br'[{"extra":{"k":true,"\u006b":false}}]',
    b'[{"x":NaN}]', b'[{"x":1e999}]', br'[{"x":"\ud800"}]',
    json.dumps([{}] * 101).encode(), b"[" * 2000 + b"]" * 2000,
])
def test_decode_page_rejects_malformed_body(body):
    assert decode_page(200, _FINAL, body, page=1) is None


def test_decode_page_limits_and_status():
    assert decode_page(200, _FINAL, b"[]".ljust(1 << 20), page=1) == (200, [], "")
    assert decode_page(200, _FINAL, b"[]".ljust((1 << 20) + 1), page=1) is None
    for status in (200.0, True, 206, 302, 401, 500):
        assert _raw_lookup((status, _FINAL, b"[]")) is None
    for page in (True, 0, "1", 6):
        assert decode_page(200, _FINAL, b"[]", page=page) is None
    assert decode_page(200, [("X-Page", "5"), ("X-Next-Page", "6")], b"[{}]", page=5) is None
    assert decode_page(200, [("X-Page", "1"), ("X-Next-Page", "2")], b"[]", page=1) is None
    assert decode_page(200, [*_FINAL, ("X-Total", "0"), ("X-Total-Pages", "2")], b"[]", page=1) is None


def test_decode_page_unknown_never_becomes_permission_to_send(hashed_pin_proof):
    from tests.test_gitlab_sca import _hashed_draft_host

    host = _hashed_draft_host(*hashed_pin_proof)
    for headers, body in ((_FINAL[:1], b"[]"), ([*_FINAL, ("X-Next-Page", "")], b"[]"), (_FINAL, b"[")):
        result = host.attempt(get_page=lambda path, params: decode_page(200, headers, body, page=params["page"]))
        assert result == "unknown" and not host.requests and host.ledger.lookup(host.identity) is False
    # The same independently authorized synthetic host can proceed only on a verified empty page.
    result = host.attempt(get_page=lambda path, params: decode_page(200, _FINAL, b"[]", page=params["page"]))
    assert result == "confirmed"
    assert len(host.requests) == 1
