"""A hash preview stays separate from verified updates and the optional explanation."""
import json

import pytest
import yaml

from scripts import ci, ci_data, ci_explain, ci_setup, doctor, isolated_tests
from tests.test_ci import read
from tests.test_hashed_pin_smoke import _SUITE, _case, _run, _state


def test_generated_workflow_selects_the_builtin_checker_for_hashed_imports(tmp_path, capsys):
    case = _case(tmp_path, continued=True, paired=True)
    before = _state(case.root)
    assert doctor.main([str(case.root), "--advisories", case.args[3], "--require-autofix",
                        "--python-version", "3.11", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["autofix"]["profile"] == "unittest"
    assert ci_setup.main([str(case.root), "--action-sha", "1" * 40, "--autofix", "--daily"]) == 0
    scan, update = yaml.safe_load_all(capsys.readouterr().out)
    assert scan["permissions"] == {"contents": "read"}
    options = update["jobs"]["propose"]["steps"][-1]["with"]
    assert options["verify-python"] == "unittest" and options["download-wheels"] == "true"
    assert _state(case.root) == before


def _transport(monkeypatch):
    def invoke(args, cwd, timeout, *, stdout):
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _SUITE}).encode() + b"\n")
        return 0
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)


@pytest.mark.parametrize("confirm", [False, True])
def test_hash_review_distinguishes_preview_from_completed_evidence(tmp_path, monkeypatch, confirm):
    _transport(monkeypatch)
    case = _case(tmp_path, continued=True)
    flags = ["--verify-python", "unittest", "--wheelhouse", str(case.wheels)] if confirm else []
    report, summary = _run(case, *flags)
    assert not summary["applied"] and case.pin.read_bytes() == case.before
    item, = read(report / "project-0001/plan.json")["actions"]
    assert item["pin_preview_unavailable"] == "requires_wheel_hash" and "pin_preview" not in item
    page = (report / "index.html").read_text(encoding="utf-8")
    assert ("All declared SHA-256 hashes matched" in page) is confirm
    assert ("version and SHA-256 must change together" in page) is not confirm
    preview, html = tmp_path / "ai.json", tmp_path / "ai.html"
    assert ci_explain.main([str(report), "--provider", "openai", "--model", "offline", "--dry-run",
                            "--output", str(preview), "--html", str(html)]) == 0
    packet, = read(preview)["entries"]
    facts = {row["kind"]: row["value"] for row in packet["evidence"]}
    assert facts["wheel_hashes"] == {"update_includes_hash": True, "hashes_verified": confirm}
    assert "Declared wheel hashes" in html.read_text(encoding="utf-8")
    for secret in ("demo", "private-inline", "private-header", str(tmp_path),
                   case.before.split(b"sha256:")[1][:64].decode().lower()):
        assert secret not in json.dumps(packet["body"])


@pytest.mark.parametrize("missing", ["preparation", "manifest", "before_apply"])
def test_removed_hash_receipt_or_expired_confirmation_cannot_write(tmp_path, monkeypatch, missing):
    _transport(monkeypatch)
    case = _case(tmp_path)
    state = _state(case.root)
    checks, confirm = isolated_tests.run_checks, isolated_tests.confirm
    confirmed = []

    def lost(*args, **kwargs):
        result = checks(*args, **kwargs)
        if missing == "preparation":
            result["wheel_preparation"].pop("declared_hashes_verified")
        if missing == "manifest":
            result["wheel_preparation"]["after"]["manifest_sha256"] = "0" * 64
        return result

    def stale(*args, **kwargs):
        result = confirm(*args, **kwargs)
        confirmed.append(result)
        return result if len(confirmed) == 1 else None

    monkeypatch.setattr(isolated_tests, "run_checks", lost)
    monkeypatch.setattr(isolated_tests, "confirm", stale)
    status = 4 if missing == "before_apply" else 3
    out = tmp_path / "out"
    assert ci.main([*case.args, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                    "--apply", "-o", str(out)]) == status
    summary = read(out / "summary.json")
    assert not summary["applied"] and _state(case.root) == state
    assert len(confirmed) == (2 if missing == "before_apply" else 1)


def test_failed_registry_input_preserves_original_findings(tmp_path, monkeypatch):
    case = _case(tmp_path, continued=True)
    calls = []

    def failure(url):
        calls.append(url)
        raise OSError("private-registry-message")

    monkeypatch.setattr(ci_data, "_fetch_json", failure)
    out = tmp_path / "unavailable"
    assert ci.main([case.args[0], "--advisories", case.args[3], "--allow-pypi",
                    "-o", str(out)]) == 4
    assert calls == ["https://pypi.org/pypi/demo/1.0/json"]
    assert read(out / "summary.json")["findings"] == 1
    assert not any(b"private-registry-message" in p.read_bytes() for p in out.rglob("*") if p.is_file())
