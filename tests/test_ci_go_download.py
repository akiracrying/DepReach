"""Exercise opt-in Go downloads with authored wire bytes and a simulated Docker boundary."""
import json
from types import SimpleNamespace
import zipfile

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_go_fix import (
    _AFTER, _BEFORE, _NAME, _PRIVATE, _assert_proposed, _hash1, _inputs, _proposal, _receipt, _sha, case, offline,
)
from tests.test_ci_go_list import _advisory
from tests.test_ci_go_plan import _hint
from tests.test_isolated_tests import IMAGE
from tests.test_verify_go import _RESULTS, runner


_REQUESTS = (("example.org/bridge", "v1.0.0"), (_NAME, _BEFORE), (_NAME, _AFTER))
_PUBLIC = ["--allow-go", "--verify-go"]
_TIMEOUT = 41
_SECRET = "private-download-token"


@pytest.fixture
def download(case, monkeypatch):
    from scripts import go_download
    from tests.test_go_downloads import response

    state = SimpleNamespace(calls=[], raw=None, edit=None)

    def fetch(root, requests, *, timeout):
        assert root == case.root and timeout == _TIMEOUT
        assert type(requests) is tuple and requests == _REQUESTS
        state.calls.append(requests)
        if state.edit:
            state.edit()
        if isinstance(state.raw, Exception):
            raise state.raw
        if state.raw is not None:
            return state.raw
        return response(case.proxy, case.downloads, requests)

    monkeypatch.setattr(go_download, "fetch", fetch)
    return state


def _args(case, out):
    return [str(case.root), "--advisories", str(case.db), "--verify-timeout", str(_TIMEOUT), "-o", str(out)]


def _scan(case, capsys, *flags, name="report", expected=0):
    out = case.root.parent / name
    before = snapshot(case.root)
    status = ci.main([*_args(case, out), *_PUBLIC, *flags])
    logs = capsys.readouterr()
    summary = read(out / "summary.json")
    assert status == summary["exit_code"] == expected, summary
    assert not summary["errors"]
    if expected or "--apply" not in flags:
        assert not summary["applied"] and snapshot(case.root) == before
    files = snapshot(out)
    assert not any(p.suffix in {".mod", ".zip", ".go", ".sum"} for p in files)
    for secret in (_SECRET, _PRIVATE, "private-do-not-forward", "example.org/app", "private.example",
                   str(case.root), case.root.as_posix(), str(case.proxy), str(case.downloads)):
        assert secret not in logs.out + logs.err
        assert all(secret.encode() not in data for data in files.values())
    return out, summary


@pytest.mark.parametrize("apply", [False, True])
def test_one_download_for_both_checked_graphs_and_no_hidden_refetch(case, capsys, runner, download, apply):
    # Old go.sum rows alone must not expand the public request.
    history = b"private.example/old v0.2.1 " + case.rows[0]["Sum"].encode() + b"\n"
    (case.root / "go.sum").write_bytes(case.before[1] + history)
    case.before = _inputs(case.root)
    case.after = case.after[0], case.after[1] + history
    out, summary = _scan(case, capsys, *(["--apply"] if apply else []))
    assert download.calls == [_REQUESTS]
    assert len(runner.copies) == 2 and not any(p.exists() for p in runner.copies)
    assert summary["verification"] == "passed"
    assert summary["go_checks"]["tests"] == _RESULTS["tests"]
    assert summary["go_checks"]["suite_sha256"] == _RESULTS["suite_sha256"]
    source = summary["releases"]["golang"]
    assert source["source"] == "go" and source["mode"] == "public_proxy"
    clean_receipts = b"".join(
        json.dumps({k: row[k] for k in ("Path", "Version", "Sum", "GoModSum")},
                   separators=(",", ":")).encode() + b"\n" for row in case.rows)
    assert source["modules"] == 3 and source["sha256"] == _sha(clean_receipts)
    assert _proposal(out)["download"] == "public_proxy"
    assert "3 releases checked with the Go proxy and checksum database" in (out / "index.html").read_text(
        encoding="utf-8")
    _assert_proposed(case, out, verified=True)
    assert summary["applied"] == (["go.mod", "go.sum"] if apply else [])
    assert _inputs(case.root) == (case.after if apply else case.before)
    if apply:
        _, clean = _scan(case, capsys, "--apply", name="repeat")
        assert clean["projects"][0]["update"] == "no_findings"
        assert not clean["findings"] and not clean["applied"]
        assert download.calls == [_REQUESTS] and len(runner.copies) == 2
        assert _inputs(case.root) == case.after


@pytest.mark.parametrize("problem", [
    "clean", "no_hint", "conflict", "affected_target", "workspace", "vendor", "replacement",
    "toolchain", "missing_sum", "incomplete_sum", "indirect_only",
])
def test_no_download_without_a_single_authorized_candidate_and_valid_inputs(case, capsys, runner, download, problem):
    if problem == "clean":
        write(case.db, [])
    elif problem == "no_hint":
        write(case.db, [_advisory()])
    elif problem == "conflict":
        write(case.db, [_hint(), _hint("1.2.5", identifier="TEST-GO-2")])
    elif problem == "affected_target":
        target = _advisory()
        target["id"] = "TEST-TARGET"
        target["affected"][0]["versions"] = ["1.2.4"]
        write(case.db, [_hint(), target])
    elif problem == "workspace":
        (case.root / "go.work").write_bytes(b"go 1.22.0\nuse .\n")
    elif problem == "vendor":
        (case.root / "vendor").mkdir()
    elif problem in ("replacement", "toolchain"):
        directive = (b"replace example.org/bridge => ../local" if problem == "replacement"
                     else b"toolchain go1.22.1")
        (case.root / "go.mod").write_bytes(case.before[0] + directive + b"\n")
    elif problem == "missing_sum":
        (case.root / "go.sum").unlink()
    elif problem == "indirect_only":
        (case.root / "go.mod").write_bytes(case.before[0].replace(b"bridge v1.0.0", b"bridge v1.0.0 // indirect"))
    else:
        (case.root / "go.sum").write_bytes(b"".join(case.before[1].splitlines(keepends=True)[:-1]))
    out, summary = _scan(case, capsys, "--apply", expected=0 if problem == "clean" else 3)
    assert not download.calls and not runner.copies and not summary["applied"]
    assert summary["projects"][0]["update"] == ("no_findings" if problem == "clean" else "blocked")
    assert not (out / "verification.json").exists()


@pytest.mark.parametrize("damage", ["timeout", "truncated", "receipt", "mod", "zip", "existing_sum"])
def test_failed_download_or_mismatched_hash_stops_before_verification(case, capsys, runner, download, damage):
    if damage == "timeout":
        download.raw = ValueError("go_download_timeout")
    elif damage == "truncated":
        download.raw = b"2100\n" + _SECRET.encode()
    elif damage == "receipt":
        case.downloads.write_bytes(json.dumps({"Error": _SECRET}).encode())
    elif damage in ("mod", "zip"):
        path = case.proxy / _NAME / "@v" / f"{_AFTER}.{damage}"
        path.write_bytes(path.read_bytes() + _SECRET.encode())
    else:
        old_sum = case.rows[0]["Sum"].encode()
        other = _hash1({"other": b"mismatch"}).encode()
        (case.root / "go.sum").write_bytes(case.before[1].replace(old_sum, other))
    out, summary = _scan(case, capsys, "--apply", expected=3)
    assert download.calls == [_REQUESTS] and not runner.copies
    assert summary["projects"][0]["update"] == "blocked" and not _proposal(out)["apply_eligible"]
    assert not (out / "verification.json").exists() and not (out / "project-0001/proposed-sbom.json").exists()


def test_valid_download_cannot_expand_the_selected_graph_or_trigger_more_requests(case, capsys, runner, download):
    # Even a self-consistent .mod, .zip and receipt must not authorize a new module.
    folder = case.proxy / _NAME / "@v"
    mod = (folder / f"{_AFTER}.mod").read_bytes() + b"\nrequire private.example/extra v1.0.0\n"
    (folder / f"{_AFTER}.mod").write_bytes(mod)
    with zipfile.ZipFile(folder / f"{_AFTER}.zip", "w") as archive:
        archive.writestr(f"{_NAME}@{_AFTER}/go.mod", mod)
        archive.writestr(f"{_NAME}@{_AFTER}/codec/codec.go", b"package codec\n")
    receipt = _receipt(case.proxy, _NAME, _AFTER)
    case.downloads.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in [*case.rows[:-1], receipt]))
    out, _ = _scan(case, capsys, "--apply", expected=3)
    assert _proposal(out)["reason"] == "go_requirements_changed"
    assert download.calls == [_REQUESTS] and not runner.copies


def test_policy_failure_preserves_the_original_risk_without_testing_or_writing(case, capsys, runner, download):
    out, summary = _scan(case, capsys, "--apply", "--fail-on", "high", expected=1)
    assert summary["policy"]["triggered"] and summary["findings"] == 1
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and not runner.copies
    assert not (out / "verification.json").exists()


@pytest.mark.parametrize("filename", ["go.mod", "go.sum"])
def test_local_drift_during_download_invalidates_the_entire_response(case, runner, download, filename):
    out = case.root.parent / "report"
    expected = snapshot(case.root)
    changed = case.root / filename
    expected[changed] += b"\n"
    download.edit = lambda: changed.write_bytes(expected[changed])
    assert ci.main([*_args(case, out), *_PUBLIC, "--apply"]) == 3
    assert download.calls == [_REQUESTS] and not runner.copies
    assert _proposal(out)["reason"] == "go_inputs_changed"
    assert not read(out / "summary.json")["applied"] and snapshot(case.root) == expected


@pytest.mark.parametrize("failure", ["failed", "different_suite", "stale_advisories"])
def test_downloading_the_bytes_never_replaces_verification(case, capsys, runner, download, failure):
    if failure == "failed":
        runner.after = 2
    elif failure == "different_suite":
        runner.after = {**_RESULTS, "suite_sha256": "5" * 64}
    else:
        runner.edits = lambda: case.db.write_bytes(case.db.read_bytes() + b"\n")
    out, summary = _scan(case, capsys, "--apply", expected=3)
    assert download.calls == [_REQUESTS] and len(runner.copies) == 2
    assert summary["projects"][0]["update"] == "blocked" and not _proposal(out)["apply_eligible"]
    assert _inputs(case.root) == case.before


@pytest.mark.parametrize("flags", [
    ["--allow-go"], ["--allow-go", "--apply"], ["--allow-go", "--verify-image", IMAGE],
    [*_PUBLIC, "--verify-image", IMAGE], [*_PUBLIC, "--offline"], [*_PUBLIC, "--github-draft"],
    [*_PUBLIC, "--allow-npm"], [*_PUBLIC, "--allow-pypi"], [*_PUBLIC, "--allow-cargo"],
    [*_PUBLIC, "--go-proxy"], [*_PUBLIC, "--go-releases"], [*_PUBLIC, "--go-proxy", "--go-releases"],
])
def test_public_go_needs_dedicated_builtin_checks_before_scanning(case, runner, download, flags):
    out = case.root.parent / "invalid"
    paths = {"--go-proxy": case.proxy, "--go-releases": case.downloads}
    args = [arg for option in flags for arg in ([option, str(paths[option])] if option in paths else [option])]
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(case, out), *args])
    assert exc.value.code == 2 and not out.exists()
    assert not download.calls and not runner.copies and _inputs(case.root) == case.before
