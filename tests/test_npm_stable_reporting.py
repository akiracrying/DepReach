"""Exercise npm registry selection, the rescan and the redacted CI explanation."""
import json

import pytest

from scripts import ci, ci_data, ci_explain
from tests.test_npm_stable_smoke import OLD, NEW, _fixture, _json


@pytest.mark.parametrize("failure", [None, OLD, NEW, "constraint"])
def test_two_exact_lookups_and_no_graph_search_or_tarball_request(tmp_path, monkeypatch, failure):
    root, _, args = _fixture(tmp_path, "passing")
    lock = root / "package-lock.json"
    original = lock.read_bytes()
    source, target = _json(tmp_path / "releases.json")
    secret = "untrusted-registry-message"
    base = "https://registry.npmjs.org/wrapper/"
    entries = {base + OLD: source, base + NEW: target}
    if failure == "constraint":
        target["dependencies"]["leaf"] = "^2"
    seen = []

    def fetch(url):
        assert url in entries
        seen.append(url)
        if url == base + str(failure):
            raise OSError(secret)
        return {**entries[url], "readme": secret}

    def denied(*args, **kwargs):
        pytest.fail("No network or project execution is allowed")

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    monkeypatch.setattr("socket.socket.connect", denied)
    out = tmp_path / "scan"
    assert args[1] == "--offline" and args[-2] == "--npm-releases"
    code = ci.main([args[0], *args[2:-2], "--allow-npm", "--search-alternatives", "--node-version", "24.22.3",
                    "-o", str(out)])
    summary = _json(out / "summary.json")
    assert code == 0 and summary["findings"] == 1
    assert seen == [base + OLD] + ([] if failure == OLD else [base + NEW])
    assert lock.read_bytes() == original and not (root / "node_modules").exists()
    proposal = _json(out / "project-0001/proposal.json")
    assert proposal["strategy"] == "unchanged_npm_dependencies"
    assert "registry_search" not in proposal and "parent_search" not in proposal
    assert not proposal["archive_verified"] and proposal["project_tests"] == "not_run"
    preview, html = tmp_path / "preview.json", tmp_path / "preview.html"
    assert ci_explain.main([str(out), "--provider", "openai", "--model", "offline-preview", "--dry-run",
                            "--output", str(preview), "--html", str(html)]) == 0
    data = _json(preview)
    packet, = data["entries"]
    facts = {row["kind"]: row["value"] for row in packet["evidence"]}
    for private in (secret, "wrapper", "shared", "node_modules/", "leaf", "sha512-"):
        assert private not in json.dumps(packet["body"])
    assert all(secret.encode() not in p.read_bytes() for p in tmp_path.glob("scan/**/*") if p.is_file())
    content = (out / "index.html").read_text(encoding="utf-8")
    if failure is None:
        assert proposal["status"] == "proposed" and proposal["rescan"]["status"] == "passed"
        assert facts["unchanged_requirements"] == {"child_count": 2, "installation_count": 1}
        assert "Unchanged npm requirements" in html.read_text(encoding="utf-8")
        assert "Unchanged child requirements" in content
    else:
        reason = "dependency_shape_changed" if failure == "constraint" else "lookup_failed"
        assert proposal["status"] == "blocked" and proposal["reason"] == reason
        assert facts["proposal"]["blockers"] == [reason]
        assert "unchanged_requirements" not in facts and "Unchanged child requirements" not in content
