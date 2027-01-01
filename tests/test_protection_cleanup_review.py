"""Link real offline forward and inverse exports using only authored test doubles."""
from hashlib import sha256
import json
from pathlib import Path
from subprocess import PIPE, Popen
import sys

import pytest

from scripts import protection_cleanup, protection_cleanup_review as api, protection_review
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import _guarded, _original, _pair, measured, rehearsal
from tests.test_protection_cleanup import _arguments, _reports
from tests.test_protection_cleanup_checks import _results
from tests.test_protection_evidence import _digest, _read, _write
from tests.test_temporary_protection import PROTECTED


@pytest.fixture
def linked(tmp_path, measured):
    original, pairs = measured
    # Retain the same observable safety requirement after the dependency itself
    # learns to reject oversized clips, regardless of where rejection happens.
    original["regression_sha256"] = sha256(b"4097 bytes must return None").hexdigest()
    for side, factory in (("before", _original), ("after", _guarded)):
        calls = []

        def old_waveform(data):
            calls.append(data)
            return data[:16]

        clip = b"x" * 4097
        safe = factory(old_waveform)(clip) is None
        assert safe == (side == "after") and calls == ([] if safe else [clip])
        key = side + "_regression"
        pairs[key] = _pair(dict(json.loads(pairs[key][0]), regression_sha256=original["regression_sha256"],
                                regression="passed" if safe else "failed", reason=None if safe else "oversize_forwarded"))
    forward = protection_review.owner_packet(**original, **pairs)
    raw, pin = _pair(forward)
    base = tmp_path / "upgraded"
    base.mkdir()
    reports = _reports(base)
    reports.update(prior_report=original["risk_report"], prior_sha256=_read(original["risk_scope"])["summary_sha256"])
    assert protection_cleanup.main(_arguments(base, reports)) == 0
    args = {k: reports[k] for k in ("root", "source", "rule_path", "prior_report", "current_report", "snapshot")}
    args.update(scope=base / "cleanup.json", candidate_dir=base / "export", revision="cd" * 20,
                environment_sha256="e" * 64, suite_sha256=original["suite_sha256"], tests=original["tests"],
                regression_sha256=original["regression_sha256"])
    return dict(**args, **_results(args), forward_packet=raw, forward_sha256=pin,
                forward_scope=original["risk_scope"].read_bytes(),
                forward_results={k: v[0] for k, v in pairs.items()})


def refused(args, **changes):
    with pytest.raises(ValueError, match="^Cleanup packet withheld$") as exc:
        api.owner_packet(**(args | changes))
    assert exc.value.__context__ is None


def test_two_upgrades_one_review_no_approval(linked, tmp_path):
    before = snapshot(tmp_path)
    result = api.owner_packet(**linked)
    forward = json.loads(linked["forward_packet"])
    assert result["schema"] == "depreach.protection-cleanup-review.v1"
    assert result["forward_sha256"] == linked["forward_sha256"]
    assert result["revision"] == linked["revision"] != forward["revision"]
    assert result["recommendation"] == "recommend_owner_review" and result["approval"] == "outstanding"
    assert result["project_number"] == 1
    assert result["original_sha256"] == forward["candidate_sha256"]
    assert result["candidate_sha256"] == forward["original_sha256"]
    for key in ("owner", "advisory", "max_bytes", "review_by", "rule_sha256"):
        assert result[key] == forward[key]
    assert result["results_sha256"] == {k: linked[k][1] for k in linked["forward_results"]}
    assert result["installations"] == [
        dict(project_number=n, affected_purl="pkg:pypi/fictional-preview@1.0.0",
             affected_ref="python:fictional-preview@1.0.0#1", fixed_purl="pkg:pypi/fictional-preview@" + version,
             fixed_ref=f"python:fictional-preview@{version}#1")
        for n, version in enumerate(("1.1.0", "1.2.0"), 1)]
    assert not any(word in json.dumps(result) for word in ("uv.lock", "audio.py", "waveform", "diff", "manifest"))
    assert snapshot(tmp_path) == before
    assert (linked["root"] / linked["source"]).read_bytes() == PROTECTED


def test_same_revision_with_four_repinned_inverse_results_is_withheld(linked, tmp_path):
    before = snapshot(tmp_path)
    revision = json.loads(linked["forward_packet"])["revision"]
    changed = dict(linked, revision=revision)
    for key in ("before_suite", "before_regression", "after_suite", "after_regression"):
        raw, pin = linked[key]
        changed[key] = _pair(dict(json.loads(raw), revision=revision))
        assert changed[key][1] != pin
    refused(changed)
    assert snapshot(tmp_path) == before


def test_packet_must_match_history_even_if_repinned(linked):
    forward = json.loads(linked["forward_packet"])
    refused(linked, forward_packet=linked["forward_packet"] + b" ")
    for changes in (dict(owner="other"), dict(advisory="other"), dict(max_bytes=4095),
                    dict(approval="granted"), dict(review_by="2098-01-01"), dict(original_sha256="a" * 64),
                    dict(candidate_sha256="a" * 64), dict(review_sha256="b" * 64),
                    dict(installation=dict(forward["installation"], project_number=2))):
        raw, pin = _pair(forward | changes)
        refused(linked, forward_packet=raw, forward_sha256=pin)
    refused(linked, forward_scope=linked["forward_scope"] + b" ")
    for key in linked["forward_results"]:
        refused(linked, forward_results=linked["forward_results"] | {key: b"{}"})
        refused(linked, **{key: None})


def test_reject_wrong_service_even_with_rebound_history(linked):
    scope = dict(json.loads(linked["forward_scope"]), manifest="worker/uv.lock", project="project-0002")
    raw, digest = _pair(scope)
    forward = json.loads(linked["forward_packet"])
    forward["installation"]["project_number"] = 2
    forward["scope_sha256"] = digest
    results = {}
    for key, data in linked["forward_results"].items():
        results[key], forward["results_sha256"][key] = _pair(dict(json.loads(data), scope_sha256=digest))
    packet, pin = _pair(forward)
    refused(linked, forward_packet=packet, forward_sha256=pin, forward_scope=raw, forward_results=results)


def test_partial_or_changed_upgrade_with_new_pins(linked):
    path = linked["scope"]
    scope = _read(path)
    _write(path, dict(scope, installations=scope["installations"][:1]))
    refused(linked, **_results(linked))
    rule = linked["rule_path"]
    _write(rule, dict(_read(rule), owner="another-team"))
    _write(path, dict(scope, rule_sha256=_digest(rule)))
    refused(linked, **_results(linked))


def test_changed_retained_regression_and_late_drift(linked, monkeypatch):
    changed = dict(linked, regression_sha256="1" * 64)
    refused(changed, **_results(changed))
    compare = api.cleanup.compare_results

    def drift(*args, **kwargs):
        decision = compare(*args, **kwargs)
        (linked["current_report"] / "summary.json").write_bytes(b"{}")
        return decision

    monkeypatch.setattr(api.cleanup, "compare_results", drift)
    refused(linked)


def _command(base, args):
    manifest = {key: args[key] for key in ("revision", "environment_sha256", "suite_sha256",
                                           "tests", "regression_sha256")}
    manifest["results_sha256"] = {key: args[key][1] for key in api._RESULTS}
    data, pin = _pair(manifest)
    files = dict(manifest=data, forward_packet=args["forward_packet"], forward_scope=args["forward_scope"])
    for key in api._RESULTS:
        files["forward_" + key] = args["forward_results"][key]
        files[key] = args[key][0]
    options = [str(args["root"]), "--rule", str(args["rule_path"]), "--manifest-sha256", pin,
               "--forward-sha256", args["forward_sha256"]]
    for key in ("source", "prior_report", "current_report", "snapshot", "scope", "candidate_dir"):
        options.extend(["--" + key.replace("_", "-"), str(args[key])])
    for key, raw in files.items():
        path = base / (key + ".json")
        path.write_bytes(raw)
        options.extend(["--" + key.replace("_", "-"), str(path)])
    return options


@pytest.mark.parametrize("case", ["success", "same_revision", "stale_regression", "partial", "wrong_pin"])
def test_cleanup_module(linked, tmp_path, case):
    if case == "same_revision":
        linked["revision"] = json.loads(linked["forward_packet"])["revision"]
        linked.update(_results(linked))
    elif case == "partial":
        base = tmp_path / "partial"
        base.mkdir()
        reports = _reports(base, "mixed")
        reports.update(prior_report=linked["prior_report"], prior_sha256=_digest(linked["prior_report"] / "summary.json"))
        _arguments(base, reports)
        linked.update({k: v for k, v in reports.items() if k in linked})
        linked["scope"] = base / "cleanup.json"
        linked.update(_results(linked))
        assert _read(linked["current_report"] / "findings.json")
    elif case == "wrong_pin":
        linked["forward_sha256"] = "0" * 64
    options = _command(tmp_path, linked)
    if case == "stale_regression":
        (tmp_path / "after_regression.json").write_bytes(linked["forward_results"]["after_regression"])
    before = snapshot(tmp_path)
    with Popen([sys.executable, "-B", "-m", "scripts.protection_cleanup_review", *options],
               cwd=Path(__file__).resolve().parents[1], stdout=PIPE, stderr=PIPE) as process:
        out, err = process.communicate(timeout=60)
    if case == "success":
        assert process.returncode == 0 and err == b""
        assert json.loads(out) == api.owner_packet(**linked)
        assert json.loads(out)["approval"] == "outstanding"
    else:
        assert process.returncode == 1 and not out and err.splitlines() == [b"Cleanup packet withheld."]
    assert snapshot(tmp_path) == before
    assert (linked["root"] / linked["source"]).read_bytes() == PROTECTED


def test_manifest_cannot_supply_paths_or_commands(linked, tmp_path, capsys, monkeypatch):
    options = _command(tmp_path, linked)
    capsys.readouterr()

    def reject(args):
        assert api.main(args) == 1
        assert capsys.readouterr() == ("", "Cleanup packet withheld.\n")

    path = tmp_path / "manifest.json"
    raw = path.read_bytes()
    for bad in (raw + b" ", raw.ljust(8193), b'{"revision":"private",' + raw[1:],
                _pair(dict(json.loads(raw), source="private"))[0],
                _pair(dict(json.loads(raw), command="private"))[0],
                _pair(dict(json.loads(raw), results_sha256={}))[0]):
        path.write_bytes(bad)
        args = options.copy()
        if bad != raw + b" ":
            args[args.index("--manifest-sha256") + 1] = _digest(path)
        reject(args)
    path.write_bytes(raw)
    for extra in (["--private"], ["--scope", "private"]):
        with pytest.raises(SystemExit) as exc:
            api.main(options + extra)
        assert exc.value.code == 2
        assert capsys.readouterr() == ("", "Invalid protection review arguments.\n")
    packet = api.owner_packet

    def change(*args, **kwargs):
        result = packet(*args, **kwargs)
        (tmp_path / "forward_scope.json").write_bytes(b"{}")
        return result

    monkeypatch.setattr(api, "owner_packet", change)
    reject(options)
