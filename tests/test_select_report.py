"""Synthetic workflow records. No GitHub token, repository data or network needed."""
import io
import json
import os
from types import SimpleNamespace

import pytest

from history import select_report as select


_REPO = "example/service"
_BRANCH = "release/stable"
_SHA = "a1" * 20
_PATH = ".github/workflows/depreach-watch.yml"
_TOKEN = "fixture-secret"
_SCAN = b"mode=scan\nrun-id=\nartifact-id=\n"
_WATCH = b"mode=watch\nrun-id=9200\nartifact-id=41234\n"
_URL = "/repos/example/service/actions/"
_CURRENT = _URL + "runs/9300"
_RUNS = _URL + "workflows/15/runs?branch=release%2Fstable&head_sha=" + _SHA + "&per_page=100"
_ARTIFACTS = _URL + "runs/9200/artifacts?per_page=100"


def _run(number, **fields):
    repo = {"id": 1297, "full_name": _REPO}
    return {
        "id": number * 100, "run_number": number, "run_attempt": 1, "workflow_id": 15,
        "status": "completed", "conclusion": "success", "event": "schedule",
        "repository": repo, "head_repository": dict(repo), "head_sha": _SHA, "head_branch": _BRANCH,
        "path": _PATH, **fields,
    }


def _artifact(**fields):
    return {
        "id": 41234, "name": "depreach-watch-zt7_0123", "size_in_bytes": 34261,
        "expired": False, "digest": "sha256:" + "ab" * 32,
        "workflow_run": {"id": 9200, "repository_id": 1297, "head_repository_id": 1297,
                         "head_branch": _BRANCH, "head_sha": _SHA},
        "archive_download_url": "https://untrusted.invalid/private", **fields,
    }


class _Response(io.BytesIO):
    def __init__(self, value, status=200, **headers):
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        super().__init__(body)
        self.status = status
        self.headers = {"Content-Length": str(len(body)), **headers}

    def getheader(self, key, default=None):
        return self.headers.get(key, default)


@pytest.fixture
def case(tmp_path, monkeypatch, capsys):
    output = tmp_path / "GITHUB_OUTPUT"
    output.write_bytes(b"existing=preserved\n")
    ref = "refs/heads/" + _BRANCH
    env = {
        "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_API_URL": "https://api.github.com", "GITHUB_REPOSITORY": _REPO,
        "GITHUB_REPOSITORY_ID": "1297", "GITHUB_REF_TYPE": "branch", "GITHUB_REF": ref,
        "GITHUB_REF_NAME": _BRANCH, "DEPREACH_DEFAULT_BRANCH": _BRANCH,
        "GITHUB_WORKFLOW_REF": f"{_REPO}/{_PATH}@{ref}", "GITHUB_WORKFLOW_SHA": _SHA, "GITHUB_SHA": _SHA,
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ID": "9300", "GITHUB_RUN_NUMBER": "93",
        "GITHUB_RUN_ATTEMPT": "2", "GITHUB_OUTPUT": str(output), "DEPREACH_HISTORY_TOKEN": _TOKEN,
        "HTTPS_PROXY": "https://untrusted.invalid", "GITHUB_TOKEN": "unrelated",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    current = _run(93, run_attempt=2, event="workflow_dispatch", status="in_progress", conclusion=None)
    earlier = _run(92, path=_PATH + "@" + _BRANCH)
    runs = {"total_count": 3, "workflow_runs": [current, _run(90), earlier]}
    artifacts = {"total_count": 1, "artifacts": [_artifact()]}
    api = {_CURRENT: current, _RUNS: runs, _ARTIFACTS: artifacts}
    requests, closed = [], []

    def offline(*args, **kwargs):
        pytest.fail("No network or shell in the selector tests")

    class Connection:
        def __init__(self, host, timeout):
            assert host == "api.github.com" and 0 < timeout <= 20

        def request(self, method, path, *, headers):
            requests.append((method, path, headers))
            self.path = path

        def getresponse(self):
            record = api[self.path]
            if isinstance(record, Exception):
                raise record
            return record if isinstance(record, _Response) else _Response(record)

        def close(self):
            closed.append(self.path)

    for target in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(target, offline)
    monkeypatch.setattr(select.http.client, "HTTPSConnection", Connection)

    def check(count, expected=None):
        assert select.main() == (4 if expected is None else 0)
        logs = capsys.readouterr()
        assert not logs.out
        assert logs.err == ("DepReach history selection failed.\n" if expected is None else "")
        assert output.read_bytes() == b"existing=preserved\n" + (expected or b"")
        paths = [_CURRENT, _RUNS, _ARTIFACTS][:count]
        assert [path for _, path, _ in requests] == closed == paths
        for method, _, headers in requests:
            assert method == "GET" and headers["Authorization"] == "Bearer " + _TOKEN
            assert headers["Accept"] == "application/vnd.github+json" and headers["X-GitHub-Api-Version"]

    return SimpleNamespace(check=check, api=api, runs=runs, current=current, earlier=earlier,
                           artifacts=artifacts, artifact=artifacts["artifacts"][0], output=output)


@pytest.mark.parametrize(("name", "conclusion"), [
    ("depreach-123az_bc", "success"), ("depreach-watch-2fz04vem", "failure")
])
def test_latest_by_number_including_failed_policy_and_current_rerun(case, name, conclusion):
    case.artifact["name"] = name
    case.earlier.update(conclusion=conclusion, path=_PATH + "@refs/heads/" + _BRANCH)
    case.runs["workflow_runs"].append(_run(94))
    case.runs["total_count"] += 1
    case.check(3, _WATCH)


def test_scheduled_after_manual_and_cancelled_or_running_after_valid(case, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("GITHUB_RUN_NUMBER", "95")
    case.current.update(event="schedule", run_number=95)
    case.earlier["event"] = "workflow_dispatch"
    case.runs["workflow_runs"].extend([_run(93, id=9301, conclusion="cancelled"),
                                      _run(94, status="in_progress", conclusion=None)])
    case.runs["total_count"] += 2
    case.check(3, _WATCH)


@pytest.mark.parametrize("event", ["pull_request", "push", "workflow_run"])
def test_other_events_do_not_supply_history(case, event):
    case.runs.update(total_count=2, workflow_runs=[case.current, _run(90, event=event)])
    case.check(2, _SCAN)


def test_no_earlier_run_for_commit(case):
    case.runs.update(total_count=1, workflow_runs=[case.current])
    case.check(2, _SCAN)


def test_expired_latest_never_falls_back_to_older(case):
    case.artifact["expired"] = True
    case.check(3, _SCAN)


@pytest.mark.parametrize(("field", "value"), [
    ("GITHUB_ACTIONS", "false"), ("GITHUB_SERVER_URL", "https://github.com.invalid"),
    ("GITHUB_API_URL", "https://api.github.com/untrusted"), ("GITHUB_REPOSITORY", "some/.."),
    ("GITHUB_REPOSITORY_ID", "01297"), ("GITHUB_RUN_ID", "0"), ("GITHUB_RUN_NUMBER", "-1"),
    ("GITHUB_RUN_ATTEMPT", str(2**53)), ("GITHUB_EVENT_NAME", "push"), ("GITHUB_EVENT_NAME", "pull_request"),
    ("GITHUB_REF_TYPE", "tag"), ("GITHUB_REF_NAME", "pr"), ("GITHUB_REF", "refs/heads/feature"),
    ("DEPREACH_DEFAULT_BRANCH", "main"), ("GITHUB_WORKFLOW_SHA", "b" * 40), ("GITHUB_SHA", ""),
    ("GITHUB_WORKFLOW_REF", f"{_REPO}/.github/workflows/tests.yml@refs/heads/{_BRANCH}"),
    ("GITHUB_WORKFLOW_REF", f"{_REPO}/{_PATH}@refs/heads/feature"), ("DEPREACH_HISTORY_TOKEN", ""),
    ("DEPREACH_HISTORY_TOKEN", "secret\r\nInjected: other"), ("GITHUB_OUTPUT", "relative"),
])
def test_context_rejected_before_connection(case, monkeypatch, field, value):
    monkeypatch.setenv(field, value)
    case.check(0)


def test_linked_output_rejected_before_connection(case, tmp_path, monkeypatch):
    try:
        os.link(case.output, tmp_path / "copy")
    except OSError:
        # Sandboxed Windows runners can forbid creating even a temporary hardlink.
        info = case.output.lstat()
        lstat = type(case.output).lstat

        def linked(path):
            if path == case.output:
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=2)
            return lstat(path)

        monkeypatch.setattr(type(case.output), "lstat", linked)
    case.check(0)


@pytest.mark.parametrize("field,value", [
    ("id", 1), ("run_number", 100), ("run_attempt", 1), ("event", "schedule"),
    ("status", "completed"), ("conclusion", "failure"), ("workflow_id", True),
    ("repository", {"id": 1, "full_name": _REPO}), ("head_repository", {"id": 1297, "full_name": "other/repo"}),
    ("head_branch", "other"), ("head_sha", "c" * 40), ("path", ".github/workflows/tests.yml"),
])
def test_current_rest_response_must_match_runner(case, field, value):
    case.current[field] = value
    case.check(1)


@pytest.mark.parametrize("field,value", [
    ("id", 9300), ("id", 9000), ("run_number", 90), ("run_number", 93), ("run_attempt", 2),
    ("workflow_id", 99), ("repository", {"id": 1297, "full_name": "other/repo"}),
    ("head_repository", {"id": 44, "full_name": _REPO}), ("head_branch", "feature"),
    ("head_sha", "b" * 40), ("path", _PATH + "@untrusted"), ("conclusion", None),
    ("status", "unknown"), ("event", None),
])
def test_ambiguous_prior_run_cannot_be_bypassed(case, field, value):
    case.earlier[field] = value
    case.check(2)


@pytest.mark.parametrize("rows,total", [
    ([], 1), ([], True), ([_run(92)] * 101, 101),
    ([_run(i, conclusion="cancelled") for i in range(100, 200)], 101),
])
def test_partial_or_malformed_page_cannot_claim_no_history(case, rows, total):
    case.runs.update(workflow_runs=rows, total_count=total)
    case.check(2)


def test_first_hundred_records_sufficient_with_valid_recent_history(case):
    rows = [case.current, case.earlier] + [_run(i, conclusion="cancelled") for i in range(94, 192)]
    case.runs.update(workflow_runs=rows, total_count=101)
    case.check(3, _WATCH)


@pytest.mark.parametrize("records", [[], [_artifact(), _artifact(id=123)],
                                     [_artifact(), _artifact(name="another", id=123)]])
def test_exactly_one_artifact_required(case, records):
    case.artifacts.update(total_count=len(records), artifacts=records)
    case.check(3)


@pytest.mark.parametrize("field,value", [
    ("id", False), ("id", str(41234)), ("id", 2**53), ("name", "depreach-watch-tooshortx"),
    ("name", "depreach-Watch-12345678"), ("name", "depreach-12345678\nmode=watch"),
    ("size_in_bytes", 0), ("size_in_bytes", 128 * 1024 * 1024), ("expired", 0),
    ("digest", "sha256:" + "0" * 64), ("digest", "sha1:" + "f" * 40), ("digest", None),
    ("workflow_run", None),
])
def test_artifact_envelope_checked_before_selecting(case, field, value):
    case.artifact[field] = value
    case.check(3)


@pytest.mark.parametrize("field,value", [
    ("id", 9300), ("head_branch", "fork"), ("head_sha", "d" * 40),
    ("repository_id", 22), ("head_repository_id", 22),
])
def test_expiry_does_not_override_provenance(case, field, value):
    case.artifact["expired"] = True
    case.artifact["workflow_run"][field] = value
    case.check(3)


@pytest.mark.parametrize("response", [
    _Response({}, status=302, Location="https://untrusted.invalid/private"), TimeoutError(_TOKEN),
    _Response({}, status=403), _Response(b'{"total_count":0,"workflow_runs":[],"total_count":0}'),
    _Response(b'{"workflow_runs":[],"total_count":0,"raw":NaN}'), _Response(b"\xff"),
    _Response({}, **{"Content-Length": str(8 * 1024 * 1024 + 1)}),
    _Response({"workflow_runs": [], "total_count": 0}, **{"Content-Length": "45"}),
    _Response({"workflow_runs": [], "total_count": 0}, **{"Content-Encoding": "gzip"}),
])
def test_transport_does_not_follow_redirects_retry_or_expose_errors(case, response):
    case.api[_RUNS] = response
    case.check(2)


def test_count_bound_without_content_length(case, monkeypatch):
    monkeypatch.setattr(select, "_MAX_BYTES", 2048)
    case.api[_RUNS] = _Response({"workflow_runs": [], "total_count": 0, "ignored": "x" * 2048},
                                **{"Content-Length": None})
    case.check(2)


def test_output_replaced_while_reading_metadata(case, monkeypatch):
    original = select.artifact

    def replace(*args):
        result = original(*args)
        os.rename(case.output, case.output.with_suffix(".old"))
        case.output.write_bytes(b"existing=preserved\n")
        return result

    monkeypatch.setattr(select, "artifact", replace)
    case.check(3)


def test_total_request_budget_is_bounded(case, monkeypatch):
    clock = iter((0, 1, 61))
    monkeypatch.setattr(select, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    case.check(1)
