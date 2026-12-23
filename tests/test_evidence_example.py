"""Exercise the same reviewed-evidence fixture as the hosted composite Action."""
import hashlib
import json
import os

import pytest

from scripts import action_explain, ci
from tests import evidence_example as example
from tests.test_ci import read


@pytest.mark.parametrize("case", ["relative", "same", "child", "parent", "occupied", "cache_file", "trusted_exists"])
def test_prepare_refuses_nonfresh_or_overlapping_paths_before_writing(tmp_path, case, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("No programs before validation"))
    workspace, trusted = tmp_path / "workspace", tmp_path / "trusted"
    if case == "relative":
        workspace = workspace.relative_to(tmp_path)
    elif case == "same":
        trusted = workspace
    elif case == "child":
        trusted = workspace / "trusted"
    elif case == "parent":
        workspace = trusted / "workspace"
    elif case == "trusted_exists":
        trusted.mkdir()
    else:
        workspace.mkdir()
        (workspace / (".cache" if case == "cache_file" else "main.cjs")).write_bytes(b"existing")
    before = set(tmp_path.rglob("*"))
    with pytest.raises(ValueError):
        example.main(["prepare", str(workspace), str(trusted)])
    assert set(tmp_path.rglob("*")) == before


@pytest.mark.parametrize("leak", ["privateArgument", "privateSourceValue", "private-marker",
                                  "coverage-12345-123456789-0.json", "file:///private", "runner"])
def test_check_refuses_source_or_private_paths_even_in_unrelated_artifacts(tmp_path, monkeypatch, leak):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    data = json.dumps(str(tmp_path / "private")) if leak == "runner" else leak
    (tmp_path / "summary.md").write_text(data, encoding="utf-8")
    with pytest.raises(AssertionError, match="Private fixture data"):
        example.main(["check", str(tmp_path)])


@pytest.mark.skipif(not os.getenv("DEPREACH_COVERAGE_NODE_BINARY"), reason="requires a trusted Node 22 or 24")
@pytest.mark.parametrize("layout", ["new", "empty", "checkout"])
def test_bundle_round_trip_through_offline_ci(tmp_path, monkeypatch, layout):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls or project execution during scanning")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "requests.Session.request", "os.system"):
        monkeypatch.setattr(operation, forbidden)
    root, trusted, out = tmp_path / "workspace", tmp_path / "private-trusted", tmp_path / "report"
    if layout == "empty":
        root.mkdir()
    elif layout == "checkout":
        checkout = root / ".cache/depreach"
        checkout.mkdir(parents=True)
        (checkout / "package.json").write_bytes(b"existing")
    example.main(["prepare", str(root), str(trusted)])
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(root))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    bundle = trusted / "bundle.json"
    coverage, = (trusted / "coverage").glob("*.json")
    assert read(bundle) == {
        "schema_version": 1, "ecosystem": "npm", "targets": "reviewed.json", "archives": "archives",
        "entrypoints": ["main.cjs"],
        "coverage": {"report": coverage.relative_to(trusted).as_posix(), "root": "installed"},
    }
    assert ci.main([str(root), "-o", str(out), "--offline", "--advisories", str(trusted / "advisories.json"),
                    "--reviewed-evidence", str(bundle)]) == 0
    example.main(["check", str(out)])
    with monkeypatch.context() as preview:
        preview.setattr(os, "environ", {
            "DEPREACH_AI_PROVIDER": "openai", "DEPREACH_AI_SCOPE": "reachability",
            "DEPREACH_AI_MODE": "preview", "DEPREACH_AI_MODEL": "",
            "RUNNER_TEMP": str(tmp_path),
        })
        assert action_explain.main([str(out)]) == 0
    example.main(["check", str(out), "--with-preview"])
    if layout == "checkout":
        assert (checkout / "package.json").read_bytes() == b"existing"
    finding, = read(out / "findings.json")
    assert finding["test_evidence"]["report_sha256"] == hashlib.sha256(coverage.read_bytes()).hexdigest()
    (out / "findings.json").write_bytes(b"[]")
    with pytest.raises(ValueError):
        example.main(["check", str(out)])
