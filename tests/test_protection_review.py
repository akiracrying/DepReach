"""Forward owner review using only the two-service offline rehearsal."""
from hashlib import sha256
import json
from pathlib import Path
from subprocess import PIPE, Popen
import sys

import pytest

from scripts import protection_checks, protection_review
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import _pair, measured, rehearsal
from tests.test_protection_evidence import _digest, _read, _write
from tests.test_temporary_protection import PROTECTED, RULE, SOURCE


def refused(args, pairs):
    with pytest.raises(ValueError, match="^Protection packet withheld$") as exc:
        protection_review.owner_packet(**args, **pairs)
    assert exc.value.__context__ is None


def test_exact_packet_selects_one_copy_without_paths_or_source(measured, tmp_path):
    args, pairs = measured
    before = snapshot(tmp_path)
    packet = protection_review.owner_packet(**args, **pairs)
    assert packet == dict(
        schema="depreach.protection-review.v1", recommendation="recommend_owner_review",
        approval="outstanding", risk="open", advisory="DEMO-PREVIEW-1",
        installation=dict(project_number=1, purl="pkg:pypi/fictional-preview@1.0.0",
                          component_ref="python:fictional-preview@1.0.0#1"),
        owner=RULE["owner"], review_by=RULE["review_by"], max_bytes=4096,
        revision=args["revision"], rule_sha256=_digest(args["rule_path"]),
        original_sha256=sha256(SOURCE).hexdigest(), candidate_sha256=sha256(PROTECTED).hexdigest(),
        scope_sha256=_digest(args["risk_scope"]), review_sha256=_digest(args["candidate_dir"] / "review.json"),
        results_sha256={name: sha256(raw).hexdigest() for name, (raw, _) in pairs.items()},
    )
    assert _read(args["risk_report"] / "summary.json")["exit_code"] == 1
    for project in ("project-0001", "project-0002"):
        risk, = _read(args["risk_report"] / project / "open-risks.json")
        assert risk["status"] == "open" and risk["component_refs"] == [packet["installation"]["component_ref"]]
    assert snapshot(tmp_path) == before


def test_require_four_authenticated_results_and_success(measured):
    args, pairs = measured
    for name, (raw, pin) in pairs.items():
        refused(args, {key: value for key, value in pairs.items() if key != name})
        refused(args, pairs | {name: (raw + b" ", pin)})
    regression = json.loads(pairs["after_regression"][0])
    refused(args, pairs | {"after_regression": _pair(dict(regression, regression="failed"))})


def test_reject_partial_selection_expiry_and_rule_drift_even_with_new_pins(measured):
    args, pairs = measured
    path, rule = args["risk_scope"], args["rule_path"]
    selection, trusted = _read(path), _read(rule)
    for change, edit in [
        (dict(project="project-0002", manifest="worker/uv.lock"), {}),
        (dict(component_ref="python:fictional-preview@1.0.0#2"), {}),
        (dict(purl="pkg:pypi/fictional-preview@1.1.0"), {}),
        (dict(advisory="DEMO-PREVIEW"), dict(advisory="DEMO-PREVIEW")),
        ({}, dict(review_by="2000-01-01")), ({}, dict(owner="other-team")),
    ]:
        _write(rule, trusted | edit)
        _write(path, dict(selection | change, rule_sha256=_digest(rule)))
        updated = {key: _pair(dict(json.loads(raw), scope_sha256=_digest(path)))
                   for key, (raw, _) in pairs.items()}
        refused(args, updated)


@pytest.mark.parametrize("target", ["rule", "scope", "report", "candidate", "review", "source"])
def test_drift_after_successful_comparison_withholds_packet(measured, monkeypatch, target):
    args, pairs = measured
    compare = protection_checks.compare_results
    path = dict(rule=args["rule_path"], scope=args["risk_scope"], report=args["risk_report"] / "summary.json",
                candidate=args["candidate_dir"] / "candidate.py", review=args["candidate_dir"] / "review.json",
                source=args["root"] / args["source"])[target]
    observed = []

    def drift(*inputs, **options):
        result = compare(*inputs, **options)
        observed.append(result)
        path.write_bytes(path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(protection_checks, "compare_results", drift)
    refused(args, pairs)
    assert observed == ["recommend_owner_review"]


@pytest.fixture
def invocation(measured, tmp_path):
    args, pairs = measured
    manifest = {key: args[key] for key in ("revision", "environment_sha256", "suite_sha256", "tests",
                                          "regression_sha256")}
    options = [str(args["root"]), "--source", args["source"], "--rule", str(args["rule_path"]),
               "--risk-report", str(args["risk_report"]), "--risk-scope", str(args["risk_scope"]),
               "--candidate-dir", str(args["candidate_dir"])]
    for name, (raw, pin) in {"manifest": _pair(manifest), **pairs}.items():
        path = tmp_path / (name + ".json")
        path.write_bytes(raw)
        flag = "--" + name.replace("_", "-")
        options.extend([flag, str(path), flag + "-sha256", pin])
    return options


def _invoke(options, tmp_path):
    before = snapshot(tmp_path)
    # The fixture blocks arbitrary subprocesses. Launch only the trusted module.
    with Popen([sys.executable, "-B", "-m", "scripts.protection_review", *options],
               cwd=Path(__file__).resolve().parents[1], stdout=PIPE, stderr=PIPE) as process:
        out, err = process.communicate(timeout=60)
    assert snapshot(tmp_path) == before
    assert _read(tmp_path / "report/summary.json")["exit_code"] == 1
    assert _read(tmp_path / "report/project-0001/open-risks.json")[0]["status"] == "open"
    return process.returncode, out, err


def test_module_returns_only_the_packet(invocation, measured, tmp_path):
    args, pairs = measured
    code, out, err = _invoke(invocation, tmp_path)
    assert code == 0 and err == b""
    assert json.loads(out) == protection_review.owner_packet(**args, **pairs)


@pytest.mark.parametrize("problem", ["drift", "malformed", "missing", "expired", "path_in_manifest"])
def test_module_withholds_without_identifying_diagnostics(invocation, tmp_path, problem):
    receipt = tmp_path / "after_suite.json"
    if problem == "drift":
        receipt.write_bytes(receipt.read_bytes() + b" ")
    elif problem == "malformed":
        receipt.write_bytes(b'{"private-sentinel":')
        invocation[invocation.index("--after-suite-sha256") + 1] = _digest(receipt)
    elif problem == "missing":
        receipt.unlink()
    elif problem == "path_in_manifest":
        manifest = tmp_path / "manifest.json"
        _write(manifest, dict(_read(manifest), source="private-sentinel"))
        invocation[invocation.index("--manifest-sha256") + 1] = _digest(manifest)
    else:
        rule, scope = tmp_path / "rule.json", tmp_path / "scope.json"
        _write(rule, dict(_read(rule), review_by="2000-01-01"))
        _write(scope, dict(_read(scope), rule_sha256=_digest(rule)))
        for key in protection_review._RESULTS:
            path = tmp_path / (key + ".json")
            _write(path, dict(_read(path), scope_sha256=_digest(scope)))
            invocation[invocation.index("--" + key.replace("_", "-") + "-sha256") + 1] = _digest(path)
    code, out, err = _invoke(invocation, tmp_path)
    assert code == 1 and not out and err.splitlines() == [b"Protection packet withheld."]


def test_strict_external_inputs(invocation, tmp_path, capsys, monkeypatch):
    capsys.readouterr()

    def reject(options):
        assert protection_review.main(options) == 1
        assert capsys.readouterr() == ("", "Protection packet withheld.\n")

    for name in ("manifest", *protection_review._RESULTS):
        flag = "--" + name.replace("_", "-")
        index = invocation.index(flag) + 1
        path = Path(invocation[index])
        raw = path.read_bytes()
        external = tmp_path / "app" / path.name
        external.write_bytes(raw)
        reject(invocation[:index] + [str(external)] + invocation[index + 1:])
        external.unlink()
        for bad in (raw + b" ", raw.ljust(8193), b'{"revision":"private-sentinel",' + raw[1:]):
            path.write_bytes(bad)
            options = invocation.copy()
            if len(bad) != len(raw) + 1:
                options[options.index(flag + "-sha256") + 1] = _digest(path)
            reject(options)
        path.write_bytes(raw)
    for extra in (["--rule", "private-sentinel"], ["--private-sentinel"]):
        with pytest.raises(SystemExit) as exc:
            protection_review.main(invocation + extra)
        assert exc.value.code == 2
        assert capsys.readouterr() == ("", "Invalid protection review arguments.\n")

    packet = protection_review.owner_packet

    def change(*args, **kwargs):
        result = packet(*args, **kwargs)
        (tmp_path / "before_suite.json").write_bytes(b"{}")
        return result

    monkeypatch.setattr(protection_review, "owner_packet", change)
    reject(invocation)
