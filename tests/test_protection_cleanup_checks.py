"""Rehearse inverse checks with fixed authored functions and two offline uv projects."""
from hashlib import sha256
from inspect import getsource
import json
from textwrap import dedent

import pytest

from scripts import ci, isolated_tests, protection_cleanup, protection_cleanup_checks as api
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import _guarded, _original, _pair
from tests.test_protection_cleanup import _arguments, _reports
from tests.test_protection_evidence import _digest, _read
from tests.test_temporary_protection import PROTECTED, SOURCE


def _fixed(data):
    return None if len(data) > 4096 else data[:16]


def _results(args):
    root, folder = args["root"], args["candidate_dir"]
    path = root / args["source"]
    snapshots, excluded, _ = isolated_tests._snapshots(root, [(path, PROTECTED, SOURCE)], (None, None), set())
    assert excluded == 0
    pairs = {}
    for side, factory, expected, digest in zip(
            ("before", "after"), (_guarded, _original), (PROTECTED, SOURCE), snapshots):
        thumbnail = factory(_fixed)
        assert b"from imaginary_audio import waveform\n\n\n" + dedent(getsource(thumbnail)).encode() == expected
        normal = thumbnail(b"x" * 4096) == b"x" * 16
        safe = thumbnail(b"x" * 4097) is None
        assert normal and safe
        fields = dict(side=side, snapshot_sha256=digest, revision=args["revision"],
                      environment_sha256=args["environment_sha256"], original_sha256=_digest(path),
                      candidate_sha256=_digest(folder / "candidate.py"), review_sha256=_digest(folder / "review.json"),
                      scope_sha256=_digest(args["scope"]))
        pairs[side + "_suite"] = _pair(dict(
            **fields, suite_sha256=args["suite_sha256"], tests=1, skipped=0,
            status="passed" if normal else "failed", exit_code=int(not normal)))
        pairs[side + "_regression"] = _pair(dict(
            **fields, regression_sha256=args["regression_sha256"],
            regression="passed" if safe else "failed", reason=None if safe else "oversize_forwarded"))
    return pairs


@pytest.fixture
def upgraded(tmp_path):
    inputs = _reports(tmp_path)
    assert protection_cleanup.main(_arguments(tmp_path, inputs)) == 0
    args = {key: inputs[key] for key in ("root", "source", "rule_path", "prior_report", "current_report", "snapshot")}
    args.update(scope=tmp_path / "cleanup.json", candidate_dir=tmp_path / "export", revision="ab" * 20,
                environment_sha256=sha256(b"upgraded fixture").hexdigest(), tests=1,
                suite_sha256=sha256(b"normal clip reaches waveform").hexdigest(),
                regression_sha256=sha256(b"4097 bytes must return None").hexdigest())
    return args, _results(args)


def refused(args, pairs):
    with pytest.raises(ValueError, match="^Cleanup review withheld$") as exc:
        api.compare_results(**args, **pairs)
    assert exc.value.__context__ is None


def test_recommend_only_after_both_upgraded_copies_pass(upgraded, tmp_path, monkeypatch):
    args, pairs = upgraded

    def forbidden(*args, **kwargs):
        pytest.fail("No execution, provider or rescan")

    for name in ("subprocess.Popen", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(name, forbidden)
    monkeypatch.setattr(ci, "main", forbidden)
    before = snapshot(tmp_path)
    assert api.compare_results(**args, **pairs) == "recommend_owner_review"
    assert snapshot(tmp_path) == before
    assert (args["root"] / args["source"]).read_bytes() == PROTECTED
    assert _read(args["prior_report"] / "summary.json")["exit_code"] == 1


def test_reject_incomplete_failed_or_unrelated_checks(upgraded):
    args, pairs = upgraded
    for kind in ("suite", "regression"):
        refused(args, pairs | {"before_" + kind: pairs["after_" + kind]})
        refused(args, pairs | {"after_" + kind: pairs["before_" + kind]})
    for name, (raw, digest) in pairs.items():
        refused(args, pairs | {name: None})
        refused(args, pairs | {name: (raw + b" ", digest)})
        changes = [dict(snapshot_sha256="1" * 64), dict(revision="2" * 40), dict(environment_sha256="3" * 64)]
        if name.endswith("_suite"):
            changes += [dict(skipped=1), dict(exit_code=False), dict(tests=True), dict(status="failed"),
                        dict(suite_sha256="4" * 64)]
        else:
            changes += [dict(regression="failed", reason="oversize_forwarded"), dict(regression="failed"),
                        dict(regression="skipped"),
                        dict(reason="timeout"), dict(regression_sha256="5" * 64)]
        for change in changes:
            refused(args, pairs | {name: _pair(json.loads(raw) | change)})
    refused(args, {name: _pair(dict(json.loads(raw), snapshot_sha256="a" * 64))
                   for name, (raw, _) in pairs.items()})


def test_recheck_exports_and_evidence(upgraded):
    args, pairs = upgraded
    for path in (args["candidate_dir"] / "candidate.py", args["candidate_dir"] / "review.json",
                 args["root"] / args["source"], args["scope"], args["snapshot"],
                 args["prior_report"] / "summary.json", args["current_report"] / "summary.json"):
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        refused(args, pairs)
        if path.parent == args["candidate_dir"]:
            refused(args, _results(args))
        path.write_bytes(original)


def test_partial_upgrade_with_fresh_scope_and_snapshot_still_withheld(upgraded, tmp_path):
    args, _ = upgraded
    base = tmp_path / "partial"
    base.mkdir()
    partial = _reports(base, "mixed")
    _arguments(base, partial)
    args.update({key: value for key, value in partial.items() if key in args})
    args["scope"] = base / "cleanup.json"
    assert _read(args["current_report"] / "findings.json")
    refused(args, _results(args))


def test_drift_during_comparison(upgraded, monkeypatch):
    args, pairs = upgraded
    snapshots = isolated_tests._snapshots

    def changed(*inputs):
        (args["candidate_dir"] / "candidate.py").write_bytes(b"changed")
        return snapshots(*inputs)

    monkeypatch.setattr(isolated_tests, "_snapshots", changed)
    refused(args, pairs)
