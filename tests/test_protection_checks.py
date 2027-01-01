"""Replay authored outcomes over the offline two-service fixture. Never run the candidate."""
from copy import deepcopy
from hashlib import sha256
from inspect import getsource
import json
from textwrap import dedent

import pytest

from scripts import isolated_tests, protection_advice, protection_checks
from tests.test_protection_advice import LIMIT, command, selection, snapshot
from tests.test_protection_evidence import _digest, _read
from tests.test_temporary_protection import PROTECTED, SOURCE


def recorded(record):
    raw = json.dumps(record).encode()
    return dict(receipt=raw, receipt_sha256=sha256(raw).hexdigest())


@pytest.fixture
def rehearsal(tmp_path, monkeypatch):
    inputs = selection(tmp_path)
    decision, output = tmp_path / "decision.json", tmp_path / "selected"
    decision.write_bytes(LIMIT)
    assert protection_advice.main(command(inputs, decision, output)) == 0

    def forbidden(*args, **kwargs):
        pytest.fail("No execution or provider calls")

    for name in ("subprocess.Popen", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(name, forbidden)
    root = inputs["root"]
    snapshots, excluded, _ = isolated_tests._snapshots(
        root, [(root / inputs["source"], SOURCE, PROTECTED)], (None, None), set())
    assert not excluded
    identities = dict(revision="ab" * 20, environment_sha256=sha256(b"fixture-environment").hexdigest(),
                      tests=1, suite_sha256=sha256(b"normal clip reaches waveform").hexdigest(),
                      regression_sha256=sha256(b"4097 bytes must not reach waveform").hexdigest())
    passed = dict(**identities, status="passed", exit_code=0, skipped=0)
    record = dict(schema="depreach.protection-checks.v1",
                  original_sha256=sha256(SOURCE).hexdigest(), candidate_sha256=sha256(PROTECTED).hexdigest(),
                  review_sha256=_digest(output / "review.json"), scope_sha256=_digest(inputs["risk_scope"]),
                  before=dict(**passed, snapshot_sha256=snapshots[0], regression="failed", reason="oversize_forwarded"),
                  after=dict(**passed, snapshot_sha256=snapshots[1], regression="passed", reason=None))
    return dict(**inputs, candidate_dir=output, **identities), record


def refused(args, evidence):
    with pytest.raises(ValueError, match="^Protection review withheld$") as exc:
        protection_checks.compare(**args, **evidence)
    assert exc.value.__context__ is None


def test_rehearse_owner_review_only(rehearsal, tmp_path):
    args, record = rehearsal
    before = snapshot(tmp_path)
    assert protection_checks.compare(**args, **recorded(record)) == "recommend_owner_review"
    report = args["risk_report"]
    assert _read(report / "summary.json")["exit_code"] == 1
    assert _read(report / "project-0001/open-risks.json")[0]["status"] == "open"
    assert snapshot(tmp_path) == before


def test_reject_incomplete_or_inconsistent_authenticated_outcomes(rehearsal):
    args, record = rehearsal
    for side in ("before", "after"):
        for field in record[side]:
            changed = deepcopy(record)
            del changed[side][field]
            refused(args, recorded(changed))
        for key, value in [
            ("tests", True), ("tests", 2), ("skipped", 1), ("exit_code", False), ("status", "skipped"),
            ("status", "failed"), ("regression", "skipped"), ("reason", "timeout"),
            ("regression", "passed" if side == "before" else "failed"), ("approved", True),
            ("snapshot_sha256", "1" * 64), ("revision", "2" * 40), ("environment_sha256", "3" * 64),
            ("suite_sha256", "4" * 64), ("regression_sha256", "5" * 64),
        ]:
            changed = deepcopy(record)
            changed[side][key] = value
            refused(args, recorded(changed))
    for field in ("scope_sha256", "review_sha256", "original_sha256", "candidate_sha256"):
        refused(args, recorded({**record, field: "1" * 64}))


def test_require_independent_pins_and_strict_receipt(rehearsal):
    args, record = rehearsal
    evidence = recorded(record)
    refused(args, dict(evidence, receipt_sha256="1" * 64))
    for key in ("revision", "suite_sha256", "regression_sha256", "environment_sha256", "tests"):
        refused({**args, key: 2 if key == "tests" else "3" * len(args[key])}, evidence)
    for raw in (b"", b"\xff", b'{"before":null,' + evidence["receipt"][1:], evidence["receipt"].ljust(8193)):
        refused(args, dict(receipt=raw, receipt_sha256=sha256(raw).hexdigest()))


def test_reject_artifact_and_checkout_drift(rehearsal):
    args, record = rehearsal
    folder = args["candidate_dir"]
    evidence = recorded(record)
    for path in (folder / "candidate.py", folder / "review.json", args["root"] / args["source"],
                 args["risk_scope"], args["risk_report"] / "summary.json"):
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        refused(args, evidence)
        path.write_bytes(original)
    (args["root"] / "other.py").write_bytes(b"pass\n")
    refused(args, evidence)


def test_recheck_export_during_snapshot(rehearsal, monkeypatch):
    args, record = rehearsal
    snapshots = isolated_tests._snapshots

    def changed(*inputs):
        (args["candidate_dir"] / "review.json").write_bytes(b"{}")
        return snapshots(*inputs)

    monkeypatch.setattr(isolated_tests, "_snapshots", changed)
    refused(args, recorded(record))


def _original(waveform):
    def thumbnail(clip: bytes):
        return waveform(clip)

    return thumbnail


def _guarded(waveform):
    def thumbnail(clip: bytes):
        if len(clip) > 4096:
            return None
        return waveform(clip)

    return thumbnail


def _pair(result):
    raw = json.dumps(result).encode()
    return raw, sha256(raw).hexdigest()


@pytest.fixture
def measured(rehearsal):
    args, record = rehearsal
    pairs = {}
    for side, fixture, expected in (("before", _original, SOURCE), ("after", _guarded, PROTECTED)):
        calls = []

        def waveform(data):
            calls.append(data)
            return data[:16]

        thumbnail = fixture(waveform)
        assert b"from imaginary_audio import waveform\n\n\n" + dedent(getsource(thumbnail)).encode() == expected
        normal = b"x" * 4096
        passed = thumbnail(normal) == normal[:16] and calls == [normal]
        calls.clear()
        oversized = b"x" * 4097
        output = thumbnail(oversized)
        blocked = output is None and not calls
        forwarded = calls == [oversized]
        assert passed and blocked == (side == "after") and forwarded == (side == "before")

        common = {key: record[key] for key in ("original_sha256", "candidate_sha256", "review_sha256", "scope_sha256")}
        common.update(side=side, revision=args["revision"], environment_sha256=args["environment_sha256"],
                      snapshot_sha256=record[side]["snapshot_sha256"])
        pairs[side + "_suite"] = _pair(dict(
            **common, suite_sha256=args["suite_sha256"], tests=1, skipped=0,
            status="passed" if passed else "failed", exit_code=int(not passed)))
        pairs[side + "_regression"] = _pair(dict(
            **common, regression_sha256=args["regression_sha256"], regression="passed" if blocked else "failed",
            reason="oversize_forwarded" if forwarded else None))
    return args, pairs


def test_separate_measured_results_only_recommend_review(measured, tmp_path):
    args, pairs = measured
    before = snapshot(tmp_path)
    assert protection_checks.compare_results(**args, **pairs) == "recommend_owner_review"
    assert snapshot(tmp_path) == before
    assert _read(args["risk_report"] / "summary.json")["exit_code"] == 1
    assert _read(args["risk_report"] / "project-0001/open-risks.json")[0]["status"] == "open"


def test_reject_incomplete_or_unbound_results(measured):
    args, pairs = measured

    def reject(**changes):
        with pytest.raises(ValueError, match="^Protection review withheld$"):
            protection_checks.compare_results(**args, **(pairs | changes))

    for name, (raw, digest) in pairs.items():
        reject(**{name: None})
        reject(**{name: (raw + b" ", digest)})
        for key in ("snapshot_sha256", "environment_sha256", "revision", "review_sha256"):
            reject(**{name: _pair({**json.loads(raw), key: "f" * 64})})
        missing = json.loads(raw)
        del missing["status" if name.endswith("_suite") else "reason"]
        reject(**{name: _pair(missing)})
    for name, change in (
        ("before_suite", dict(skipped=1)), ("after_suite", dict(status="skipped")),
        ("before_regression", dict(regression="passed", reason=None)),
        ("after_regression", dict(regression="failed", reason="oversize_forwarded")),
        ("before_regression", dict(reason="timeout")), ("after_regression", dict(approved=True)),
    ):
        reject(**{name: _pair(json.loads(pairs[name][0]) | change)})
    reject(before_suite=pairs["after_suite"], before_regression=pairs["after_regression"])
    reject(**{key: _pair(dict(json.loads(raw), snapshot_sha256="e" * 64))
              for key, (raw, _) in pairs.items() if key.startswith("after")})
