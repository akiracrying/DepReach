"""Exercise the Cargo boundary from CI to watch, explanation and draft staging."""
import hashlib
import json

import pytest

from scripts import ci_explain, ci_setup, github_pr, watch
from tests.test_action import run_step, runner
from tests.test_ci import read, write
from tests.test_ci_cargo import _lock, _records, _scan, repo
from tests.test_ci_setup import GH, IMAGE, preview


def test_cargo_scoped_generation_and_action(tmp_path, runner, capsys, monkeypatch):
    workflow, _ = preview(tmp_path, capsys, *GH, "--cargo-draft", IMAGE)
    assert set(workflow["on"]) == {"workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "write", "pull-requests": "write"}
    job, = workflow["jobs"].values()
    values = job["steps"][-1]["with"]
    assert values["allow-cargo"] == values["github-draft"] == "true"
    assert not values.keys() & {"allow-npm", "allow-pypi", "search-alternatives"}
    assert "default_branch" in job["if"]
    monkeypatch.setenv("ALLOW_CARGO", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("REQUEST_DRAFT", "true")
    monkeypatch.setenv("VERIFY_IMAGE", IMAGE)
    command, _ = run_step(monkeypatch, token="draft-test-token")
    assert {"--allow-cargo", "--github-draft", "--verify-image", IMAGE} <= set(command)
    assert not {"--allow-pypi", "--allow-npm", "--apply", "--search-alternatives"} & set(command)


@pytest.mark.parametrize("flag,value", [
    ("ALLOW_CARGO", "1"), ("VERIFY_NODE", "true"), ("VERIFY_PYTHON", "pytest"), ("SEARCH_ALTERNATIVES", "true"),
])
def test_action_rejects_mixed_mode(runner, monkeypatch, flag, value):
    monkeypatch.setenv("ALLOW_CARGO", "true")
    monkeypatch.setenv(flag, value)
    with pytest.raises(SystemExit):
        run_step(monkeypatch)


@pytest.mark.parametrize("args", [
    ["--autofix", "--cargo-draft", IMAGE],
    ["--cargo-draft", "untrusted:latest"],
    ["--new-only", "--cargo-draft", IMAGE],
    ["--platform", "gitlab", "--image", IMAGE, "--cargo-draft", IMAGE],
])
def test_unsupported_generation(tmp_path, args):
    with pytest.raises(SystemExit):
        ci_setup.main([str(tmp_path), *GH, *args])


def test_explain_and_report_show_the_same_transitive_update(repo):
    out, _ = _scan(repo)
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "crates.io" in html and "pkg:cargo/leaf@1.2.1" in html
    exit_code, packets, _ = ci_explain._packets(out, 4)
    assert exit_code == 0 and len(packets) == 1
    packet = packets[0][2]
    items = {fact["kind"]: fact["value"] for fact in packet["evidence"]}
    assert items["candidate"]["ecosystem"] == "cargo" and items["inventory"]["transitive"] == 1
    assert items["proposal"]["eligible_for_staging"]
    assert all(value not in json.dumps(packet) for value in ("leaf", "outer", "github.com", "private-cargo-source"))


def test_watch_notifies_once_only_for_non_yanked_candidate(repo):
    previous, _ = _scan(repo, registry=False)
    for step, yanked in enumerate((True, False, False)):
        records = _records()
        records[-1]["yanked"] = yanked
        index = write(repo.parent / f"index-{step}.json", records)
        output = repo.parent / f"watch-{step}"
        assert watch.main([str(previous), "--offline", "--advisories", str(repo.parent / "osv.json"),
                           "--cargo-releases", str(index), "-o", str(output)]) == 0
        data = read(output / "watch.json")
        check, = data["release_checks"]
        assert check["status"] == ("release_yanked_or_unknown" if yanked else "available")
        assert check["verification"] == "not_run"
        assert [e["kind"] for e in data["events"]] == (["release_metadata_available"] if step == 1 else [])
        previous = output


def test_draft_requires_verified_unchanged_cargo_inputs(repo):
    _, summary = _scan(repo)
    updates = [(repo / "Cargo.lock", _lock(4), _lock(4, "1.2.1"))]
    with pytest.raises(github_pr.DeliveryBlocked):
        github_pr._changes(repo, updates, summary)
    summary["verification"] = "passed"
    assert github_pr._changes(repo, updates, summary) == {"Cargo.lock": updates[0][1:]}
    for key in ("python_checks", "node_checks"):
        summary[key] = {"tests": 3}
        with pytest.raises(github_pr.DeliveryBlocked):
            github_pr._changes(repo, updates, summary)
        del summary[key]
    p = summary["projects"][0]
    assert p["manifest_sha256"] == hashlib.sha256((repo / "Cargo.toml").read_bytes()).hexdigest()
    (repo / "Cargo.toml").write_bytes(b"")
    with pytest.raises(github_pr.DeliveryBlocked):
        github_pr._changes(repo, updates, summary)
