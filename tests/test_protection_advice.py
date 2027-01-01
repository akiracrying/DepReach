"""Recorded choices over authored two-service CI evidence, with no external calls."""
from unittest.mock import Mock

import pytest

from scripts import ci, protection_advice as api
from tests.test_protection_evidence import _digest, _example, _read, _write
from tests.test_temporary_protection import PROTECTED


LIMIT = b'{"choice":"limit_bytes"}'
FACTS = {"fix_status": "no_fix_available", "input": "bytes", "choices": ["limit_bytes", "abstain"]}


def selection(base, upstream="no_fix_available"):
    _example(base, upstream)
    return dict(root=base / "app", source="web/audio.py", rule_path=base / "rule.json",
                risk_scope=base / "scope.json", risk_report=base / "report")


def snapshot(base):
    return {path: path.read_bytes() for path in base.rglob("*") if path.is_file()}


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    args = selection(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("No network, project execution or rescan")

    for name in ("socket.getaddrinfo", "socket.socket.connect", "requests.Session.request", "subprocess.Popen"):
        monkeypatch.setattr(name, forbidden)
    monkeypatch.setattr(ci, "main", forbidden)
    return args


def withheld(args, advise):
    with pytest.raises(ValueError, match="^Protection advice withheld$") as exc:
        api.propose(**args, advise=advise)
    assert exc.value.__context__ is None


def test_exact_projection_and_candidate_preserve_policy(inputs, tmp_path):
    before = snapshot(tmp_path)
    advise = Mock(return_value=LIMIT)
    assert api.propose(**inputs, advise=advise) == PROTECTED
    advise.assert_called_once_with(FACTS)
    assert _read(inputs["risk_report"] / "summary.json")["exit_code"] == 1
    assert _read(inputs["risk_report"] / "project-0001/open-risks.json")[0]["status"] == "open"
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("upstream", ["unknown", "fix_available"])
def test_no_advice_without_positive_no_fix(tmp_path, upstream):
    args = selection(tmp_path, upstream)
    advise = Mock(return_value=LIMIT)
    withheld(args, advise)
    advise.assert_not_called()


@pytest.mark.parametrize("change", [{"manifest": "worker/uv.lock", "project": "project-0002"},
                                    {"summary_sha256": "0" * 64}, {"scanned_on": "2000-01-01"}])
def test_bad_scope_never_reaches_host(inputs, change):
    path = inputs["risk_scope"]
    _write(path, {**_read(path), **change})
    advise = Mock(return_value=LIMIT)
    withheld(inputs, advise)
    advise.assert_not_called()


@pytest.mark.parametrize("damage", ["source", "scope", "report", "lock", "threshold", "risk"])
def test_revalidate_after_advice(inputs, damage):
    def change(facts):
        assert facts == FACTS
        root, report, scope = inputs["root"], inputs["risk_report"], inputs["risk_scope"]
        if damage == "threshold":
            rule = inputs["rule_path"]
            _write(rule, dict(_read(rule), max_bytes=8))
            _write(scope, dict(_read(scope), rule_sha256=_digest(rule)))
        elif damage == "report":
            path = report / "summary.json"
            path.write_bytes(path.read_bytes() + b"\n")
            _write(scope, dict(_read(scope), summary_sha256=_digest(path)))
        else:
            path = {"scope": scope, "source": root / inputs["source"], "lock": root / "worker/uv.lock",
                    "risk": report / "project-0001/open-risks.json"}[damage]
            path.write_bytes(path.read_bytes() + b"\n")
        return LIMIT

    withheld(inputs, change)


def test_abstain_invalid_responses_and_errors_do_not_change_evidence(inputs, tmp_path, capsys):
    before = snapshot(tmp_path)
    capsys.readouterr()
    assert api.propose(**inputs, advise=lambda _: b'{"choice":"abstain"}') is None
    for response in [
        None, "limit_bytes", {"choice": "limit_bytes"}, b"[]", b"\xff", b'{"choice":true}',
        b'{"choice":"other"}', LIMIT + b" " * 65, b'{"choice":"abstain","choice":"limit_bytes"}',
        b'{"choice":"limit_bytes","max_bytes":1}', b'{"choice":"limit_bytes","approved":true}',
        b'{"choice":"limit_bytes","command":"private"}', b'{"choice":"limit_bytes","edit":"private"}',
        b'{"choice":"limit_bytes","code":"private"}', b'{"choice":"abstain","reason":"private"}',
    ]:
        recorded = Mock(return_value=response)
        withheld(inputs, recorded)
        recorded.assert_called_once_with(FACTS)
    failure = Mock(side_effect=TimeoutError("private"))
    withheld(inputs, failure)
    failure.assert_called_once_with(FACTS)
    assert capsys.readouterr() == ("", "")
    assert snapshot(tmp_path) == before


def command(inputs, decision, output):
    return [str(inputs["root"]), "--source", inputs["source"], "--rule", str(inputs["rule_path"]),
            "--risk-report", str(inputs["risk_report"]), "--risk-scope", str(inputs["risk_scope"]),
            "--decision", str(decision), "--candidate-dir", str(output)]


def test_recorded_cli_exports_only_review_and_candidate(inputs, tmp_path):
    decision, output = tmp_path / "decision.json", tmp_path / "export"
    decision.write_bytes(LIMIT.ljust(64))
    before = snapshot(tmp_path)
    args = command(inputs, decision, output)
    assert api.main(args) == 0
    assert {p.name for p in output.iterdir()} == {"candidate.py", "review.json"}
    assert (output / "candidate.py").read_bytes() == PROTECTED
    assert _read(output / "review.json") == api.protection.preview(**inputs, choice="limit_bytes")
    assert _read(inputs["risk_report"] / "summary.json")["exit_code"] == 1
    assert {p: b for p, b in snapshot(tmp_path).items() if output not in p.parents} == before
    saved = snapshot(tmp_path)
    assert api.main(args) == 1
    assert snapshot(tmp_path) == saved


def test_recorded_cli_fails_closed(inputs, tmp_path, capsys):
    decision, output = tmp_path / "decision.json", tmp_path / "export"
    args = command(inputs, decision, output)
    capsys.readouterr()
    for raw in (b'{"choice":"abstain"}', b'{"choice":"limit_bytes","approved":true}',
                b'{"choice":"abstain","choice":"limit_bytes"}', LIMIT.ljust(65), b"\xff"):
        decision.write_bytes(raw)
        before = snapshot(tmp_path)
        assert api.main(args) == 1
        assert not output.exists() and snapshot(tmp_path) == before
    decision.write_bytes(LIMIT)
    for folder in (inputs["root"], inputs["risk_report"]):
        internal = folder / "decision.json"
        internal.write_bytes(LIMIT)
        assert api.main(command(inputs, internal, output)) == 1
        internal.unlink()
        assert api.main(command(inputs, decision, folder / "export")) == 1
        assert not (folder / "export").exists()
    scope = inputs["risk_scope"]
    _write(scope, dict(_read(scope), scanned_on="2000-01-01"))
    before = snapshot(tmp_path)
    assert api.main(args) == 1
    assert not output.exists() and snapshot(tmp_path) == before
    assert str(tmp_path) not in "".join(capsys.readouterr())
    for extra in (["--decision", "other"], ["--prompt", "text"], ["--approve"], ["--model", "cmd"]):
        with pytest.raises(SystemExit) as exc:
            api.main(args + extra)
        assert exc.value.code == 2
    assert not output.exists()


@pytest.mark.parametrize("changed", ["decision", "report"])
def test_recorded_cli_rechecks_before_publication(inputs, tmp_path, monkeypatch, changed):
    decision, output = tmp_path / "decision.json", tmp_path / "export"
    decision.write_bytes(LIMIT)
    export = api.protection._export
    initial = set(tmp_path.iterdir())

    def mutate(*args):
        path = decision if changed == "decision" else inputs["risk_report"] / "summary.json"
        path.write_bytes(path.read_bytes() + b"\n")
        return export(*args)

    monkeypatch.setattr(api.protection, "_export", mutate)
    assert api.main(command(inputs, decision, output)) == 1
    assert set(tmp_path.iterdir()) == initial
