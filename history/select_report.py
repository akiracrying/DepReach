"""Choose one trusted GitHub Actions report. Run with an isolated standard library."""
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from urllib.parse import urlencode


_WORKFLOW = ".github/workflows/depreach-watch.yml"
_EVENTS = {"schedule", "workflow_dispatch"}
_NAME = re.compile(r"depreach-(?:watch-)?[a-z0-9_]{8}")
_REPO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}")
_MAX_BYTES = 8 * 1024 * 1024
_LIMIT = 100


@dataclass(frozen=True)
class Context:
    repository: str
    repository_id: int
    branch: str
    sha: str
    run_id: int
    run_number: int
    run_attempt: int
    event: str
    workflow: str


def _require(condition):
    if not condition:
        raise ValueError("Invalid history metadata")


def _number(value):
    _require(type(value) is int and 0 < value < 2**53)
    return value


def _decimal(value):
    _require(re.fullmatch(r"[1-9][0-9]{0,15}", value))
    return _number(int(value))


def context(env) -> Context:
    _require(env["GITHUB_ACTIONS"] == "true" and env["GITHUB_SERVER_URL"] == "https://github.com"
             and env["GITHUB_API_URL"] == "https://api.github.com")
    repository, branch, sha = env["GITHUB_REPOSITORY"], env["GITHUB_REF_NAME"], env["GITHUB_SHA"]
    _require(_REPO.fullmatch(repository) and repository.split("/")[1] not in {".", ".."})
    _require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,199}", branch) and ".." not in branch
             and all(part and not part.startswith(".") and not part.endswith((".", ".lock"))
                     for part in branch.split("/")))
    ref = "refs/heads/" + branch
    _require(env["GITHUB_REF_TYPE"] == "branch" and env["GITHUB_REF"] == ref
             and env["DEPREACH_DEFAULT_BRANCH"] == branch and env["GITHUB_EVENT_NAME"] in _EVENTS)
    _require(env["GITHUB_WORKFLOW_REF"] == f"{repository}/{_WORKFLOW}@{ref}"
             and re.fullmatch(r"[0-9a-f]{40}", sha) and sha != "0" * 40 and env["GITHUB_WORKFLOW_SHA"] == sha)
    return Context(repository, _decimal(env["GITHUB_REPOSITORY_ID"]), branch, sha,
                   _decimal(env["GITHUB_RUN_ID"]), _decimal(env["GITHUB_RUN_NUMBER"]),
                   _decimal(env["GITHUB_RUN_ATTEMPT"]), env["GITHUB_EVENT_NAME"], _WORKFLOW)


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _invalid(_):
    raise ValueError("Invalid history JSON")


def github(ctx, token):
    """Direct HTTPS only. Never follow pagination, redirects or URLs in API records."""
    _require(_REPO.fullmatch(ctx.repository) and ctx.repository.split("/")[1] not in {".", ".."})
    _require(1 <= len(token) <= 4096 and re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", token))
    headers = {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
               "User-Agent": "DepReach-history", "X-GitHub-Api-Version": "2026-03-10"}
    deadline = time.monotonic() + 60

    def get(suffix):
        _require(re.fullmatch(r"/actions/[A-Za-z0-9._/?&=%-]{1,1024}", suffix)
                 and ".." not in suffix and "//" not in suffix and time.monotonic() < deadline)
        connection = http.client.HTTPSConnection("api.github.com", timeout=12)
        try:
            connection.request("GET", "/repos/" + ctx.repository + suffix, headers=headers)
            response = connection.getresponse()
            _require(response.status == 200 and response.getheader("Content-Encoding", "identity") == "identity")
            length = response.getheader("Content-Length")
            if length is not None:
                _require(_decimal(length) <= _MAX_BYTES)
            data = bytearray()
            while True:
                _require(time.monotonic() < deadline)
                chunk = response.read1(min(65536, _MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                _require(len(data) <= _MAX_BYTES)
            _require(length is None or len(data) == int(length))
            result = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid)
            _require(type(result) is dict)
            return result
        finally:
            connection.close()

    return get


def _run(ctx, row):
    for field in ("repository", "head_repository"):
        repo = row[field]
        _require(_number(repo["id"]) == ctx.repository_id and repo["full_name"] == ctx.repository)
    _require(row["head_branch"] == ctx.branch and row["head_sha"] == ctx.sha)
    _require(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", row["event"]))
    # GitHub also documents workflow paths with an explicit @branch suffix.
    _require(row["path"] in (ctx.workflow, f"{ctx.workflow}@{ctx.branch}", f"{ctx.workflow}@refs/heads/{ctx.branch}"))
    return tuple(_number(row[key]) for key in ("id", "run_number", "run_attempt", "workflow_id"))


def _current(ctx, row):
    run_id, number, attempt, workflow_id = _run(ctx, row)
    _require((run_id, number, attempt) == (ctx.run_id, ctx.run_number, ctx.run_attempt)
             and row["event"] == ctx.event and row["status"] == "in_progress" and row["conclusion"] is None)
    return workflow_id


def current(ctx, get) -> int:
    """Bind the runner context to its numeric workflow ID before listing prior runs."""
    return _current(ctx, get(f"/actions/runs/{_number(ctx.run_id)}"))


def _page(data, name):
    total, rows = data["total_count"], data[name]
    _require(type(total) is int and 0 <= total < 2**63 and type(rows) is list and len(rows) == min(total, _LIMIT))
    return rows


def older(ctx, workflow_id, get) -> int | None:
    query = urlencode({"branch": ctx.branch, "head_sha": ctx.sha, "per_page": _LIMIT})
    page = get(f"/actions/workflows/{_number(workflow_id)}/runs?{query}")
    ids, numbers = set(), set()
    latest = None
    for row in _page(page, "workflow_runs"):
        run_id, number, attempt, workflow = _run(ctx, row)
        _require(workflow == workflow_id and run_id not in ids and number not in numbers)
        ids.add(run_id)
        numbers.add(number)
        if run_id == ctx.run_id or number == ctx.run_number:
            _require(_current(ctx, row) == workflow_id)
            continue
        if number > ctx.run_number or row["event"] not in _EVENTS:
            continue
        if row["status"] != "completed":
            _require(row["status"] in ("queued", "in_progress", "pending", "requested", "waiting")
                     and row["conclusion"] is None)
            continue
        if row["conclusion"] not in ("success", "failure"):
            _require(row["conclusion"] in ("cancelled", "skipped", "timed_out", "stale", "neutral", "action_required"))
            continue
        if latest is None or number > latest[0]:
            latest = number, run_id, attempt
    if latest is None:
        # A truncated page cannot establish that the current SHA has no history.
        _require(page["total_count"] <= _LIMIT)
        return None
    # The artifact endpoint does not bind uploads to the attempt number.
    _require(latest[2] == 1)
    return latest[1]


def validate_artifact(ctx, run_id, record) -> int | None:
    """Check all provenance fields even before treating an expired archive as a fresh start."""
    metadata = record["workflow_run"]
    _require(_number(metadata["id"]) == _number(run_id) and _number(metadata["repository_id"]) == ctx.repository_id
             and _number(metadata["head_repository_id"]) == ctx.repository_id
             and metadata["head_branch"] == ctx.branch and metadata["head_sha"] == ctx.sha)
    artifact_id = _number(record["id"])
    _require(_NAME.fullmatch(record["name"]) and _number(record["size_in_bytes"]) < 128 * 1024 * 1024
             and type(record["expired"]) is bool and re.fullmatch(r"sha256:[0-9a-f]{64}", record["digest"])
             and record["digest"] != "sha256:" + "0" * 64)
    return None if record["expired"] else artifact_id


def artifact(ctx, run_id, get) -> int | None:
    page = get(f"/actions/runs/{_number(run_id)}/artifacts?per_page={_LIMIT}")
    record, = _page(page, "artifacts")
    return validate_artifact(ctx, run_id, record)


def _output(value):
    path = Path(value)
    _require(path.is_absolute() and ".." not in path.parts and not value.startswith(("\\\\", "//"))
             and value.isprintable() and not any(":" in part for part in path.parts[1:]))
    for location in (*reversed(path.parents), path):
        info = location.lstat()
        _require(not stat.S_ISLNK(info.st_mode)
                 and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return path, info


def main():
    try:
        env = os.environ
        ctx = context(env)
        path, before = _output(env["GITHUB_OUTPUT"])
        get = github(ctx, env["DEPREACH_HISTORY_TOKEN"])
        run_id = older(ctx, current(ctx, get), get)
        selected = artifact(ctx, run_id, get) if run_id is not None else None
        payload = ("mode=scan\nrun-id=\nartifact-id=\n" if selected is None else
                   f"mode=watch\nrun-id={run_id}\nartifact-id={selected}\n")
        flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "wb") as stream:
            after = os.fstat(stream.fileno())
            _require(os.path.samestat(before, after) and after.st_nlink == 1)
            stream.write(payload.encode("ascii"))
        return 0
    except Exception:
        print("DepReach history selection failed.", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
