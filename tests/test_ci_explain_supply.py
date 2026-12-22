"""Supply explanations operate on a saved CI comparison, entirely outside the gate."""
import hashlib
import json
import re

import pytest
import requests
from packaging.markers import default_environment

from scripts import ai_review, ci, ci_explain
from tests.test_ci import read, write
from tests.test_ci_explain import KEY, SECRET, mock_provider, snapshot
from tests.test_ci_risk import _dist, _installed


_VERSION = "3.21.89"
_UPDATE = "3.21.90"
_STEPS = {"review_lock_change", "verify_artifact", "inspect_install_scripts", "review_source", "review_coverage"}
_ANSWER = {"summary": "Review this lockfile change against an independently verified artifact.",
           "evidence_ids": ["e1"], "next_steps": ["review_lock_change", "verify_artifact"]}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or external command permitted")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)


def _scan(tmp_path, *, incomplete=False):
    # The first project has no lock changes. This makes local project numbers
    # distinguishable from either global or per-project event positions.
    for side in ("base", "head"):
        root = tmp_path / side
        other = root / "a-python"
        other.mkdir(parents=True)
        (other / "requirements.txt").write_bytes(b"demo==1.0\n")
        for folder in ("b", "c"):
            project = root / f"{folder}-{SECRET}"
            version = _UPDATE if folder == "c" and side == "head" and not incomplete else _VERSION
            package = {"name": "example", "dependencies": {SECRET: version}}
            write(project / "package.json", {**package, "scripts": {"postinstall": "private-hook"}})
            row = _installed(SECRET, version)
            if side == "head" and folder == "b":
                row.update(hasInstallScript=True, integrity=_dist("changed", _VERSION)["integrity"])
            if side == "head" and folder == "c":
                row["resolved"] = "https://private-mirror.invalid/private-path/demo.tgz"
                if incomplete:
                    del row["integrity"]
            write(project / "package-lock.json", {
                "lockfileVersion": 3, "packages": {"": package, f"node_modules/{SECRET}": row},
            })
    db = write(tmp_path / "osv.json", [])
    output = tmp_path / "scan"
    code = ci.main([str(tmp_path / "head"), "--base-root", str(tmp_path / "base"), "--offline",
                    "--advisories", str(db), "--fail-on-supply-chain", "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == (3 if incomplete else 1)
    assert not summary["findings"] and summary["supply_chain"]["triggered"]
    assert summary["supply_chain"]["events"] == (4 if incomplete else 3)
    for field, filename in (("supply_chain_sha256", "supply-chain.json"), ("supply_base_sha256", "base/summary.json")):
        assert summary[field] == hashlib.sha256((output / filename).read_bytes()).hexdigest()
    for side in ("base", "head"):
        (tmp_path / side).rename(tmp_path / f"retired-{side}")
    return output


@pytest.fixture
def run(tmp_path):
    return _scan(tmp_path)


def test_default_explain_scope_never_sends_lock_changes(run, monkeypatch):
    import depreach

    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    before = snapshot(run)
    output = run.parent / "updates.json"
    monkeypatch.setattr("sys.argv", ["depreach", "explain", str(run), "--provider", "openai", "--model",
                                     "example-model", "--output", str(output)])
    assert depreach.main() == 0 and not calls
    result = read(output)
    assert result["scope"] == "updates" and result["scan_exit_code"] == 1
    assert not result["entries"] and snapshot(run) == before


def _private_data_absent(text):
    for token in (SECRET, KEY, _VERSION, _UPDATE, "private-mirror", "private-path", "private-hook",
                  "node_modules", "package-lock.json", "pkg:npm", "https://", "sha512-",
                  "npm_integrity_missing", "npm_strong_integrity_missing"):
        assert token not in text
    assert not re.search(r"[a-fA-F0-9]{64}", text)


def _explain(run, capsys, *options, name="explanation.json", expect=0):
    output = run.parent / name
    before = snapshot(run)
    capsys.readouterr()
    code = ci_explain.main([str(run), "--scope", "supply-chain", "--provider", "openai",
                            "--model", "example-model", "--output", str(output), *options])
    stdout, stderr = capsys.readouterr()
    _private_data_absent(stdout + stderr)
    assert code == expect and snapshot(run) == before
    if expect:
        assert not output.exists()
        return
    data = read(output)
    assert data["scope"] == "supply-chain" and data["scan_unchanged"] is True
    assert data["scan_exit_code"] == read(run / "summary.json")["exit_code"]
    assert data["advisory_only"] is True and data["includes_code"] is False
    _private_data_absent(json.dumps(data))
    return data


@pytest.mark.parametrize("incomplete", [False, True])
def test_preview_corresponds_to_one_minimal_wire_request_per_saved_event(tmp_path, monkeypatch, capsys, incomplete):
    run = _scan(tmp_path, incomplete=incomplete)
    preview = _explain(run, capsys, "--dry-run", name="preview.json")
    events = read(run / "supply-chain.json")["events"]
    assert preview["status"] == "preview" and not preview["omitted"]
    assert [row["project_index"] for row in preview["entries"]] == ([2, 2, 3, 3] if incomplete else [2, 2, 3])
    assert preview["reserved_output_tokens"] == len(events) * 500
    assert preview["input_chars"] == sum(len(json.dumps(row["body"])) for row in preview["entries"])
    for index, (entry, event) in enumerate(zip(preview["entries"], events), 1):
        assert entry["event_index"] == index and "action_index" not in entry
        body = entry["body"]
        packet = json.loads(body["input"])
        assert packet == {"scope": "npm_supply_chain_only", "includes_code": False, "evidence": entry["evidence"]}
        relation = "same_version" if event["previous_purl"] == event["purl"] else "different_version"
        assert packet["evidence"][0] == {"id": "e1", "kind": "lock_change",
                                        "value": {"kind": event["kind"], "version_relation": relation}}
        schema = body["text"]["format"]["schema"]["properties"]
        assert set(schema["next_steps"]["items"]["enum"]) == _STEPS and body["store"] is False
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    completed = _explain(run, capsys)
    assert calls == [row["body"] for row in preview["entries"]]
    _private_data_absent(json.dumps(calls))
    assert completed["status"] == "completed" and len(completed["entries"]) == len(events)
    for entry, planned in zip(completed["entries"], preview["entries"]):
        assert entry["opinion"] == _ANSWER and entry["status"] == "completed"
        for field in ("project_index", "event_index", "evidence"):
            assert entry[field] == planned[field]


@pytest.mark.parametrize("changes,reason", [
    ({"evidence_ids": ["e1", "e999"]}, "invalid_evidence_ids"),
    ({"summary": "See https://invalid.example/fix"}, "invalid_explanation"),
    ({"summary": "The missing e999 proves a compromise."}, "invalid_evidence_ids"),
    ({"next_steps": ["run_isolated_tests"]}, "invalid_next_steps"),
    ({"next_steps": ["review_lock_change", "review_constraints"]}, "invalid_next_steps"),
    ({"exit_code": 0}, "invalid_explanation"),
])
def test_invalid_or_update_only_response_is_never_an_opinion(run, monkeypatch, capsys, changes, reason):
    calls = mock_provider(monkeypatch, "openai", {**_ANSWER, **changes})
    data = _explain(run, capsys)
    assert data["status"] == "partial" and len(calls) == len(data["entries"]) == 3
    for item in data["entries"]:
        assert item["status"] == "error" and item["reason"] == reason and "opinion" not in item


@pytest.mark.parametrize("options,reason,count,tokens", [
    (["--limit", "2"], "limit", 2, 1000),
    (["--max-input-chars", "8"], "input_budget", 0, 0),
    (["--max-tokens", "200", "--max-total-tokens", "399"], "output_budget", 1, 200),
])
def test_failed_calls_count_against_event_budgets(run, monkeypatch, capsys, options, reason, count, tokens):
    calls = mock_provider(monkeypatch, "openai", requests.Timeout(SECRET))
    data = _explain(run, capsys, *options)
    assert data["status"] == "partial" and len(calls) == len(data["entries"]) == count
    assert data["reserved_output_tokens"] == tokens and data["omitted"] == {reason: 3 - count}
    assert all(row["reason"] == "provider_unavailable" for row in data["entries"])


@pytest.mark.parametrize("filename", ["supply-chain.json", "base/summary.json"])
def test_digest_disagreement_stops_before_first_request_even_for_equivalent_json(run, monkeypatch, capsys, filename):
    path = run / filename
    path.write_bytes(path.read_bytes() + b"\n")
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    _explain(run, capsys, "--limit", "1", expect=4)
    assert not calls
