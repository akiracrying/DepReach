"""Project Maven and NuGet advice without disclosing any private package or restore context."""
import json

import pytest

from scripts import ai_review, ci_explain
from tests.test_build_plan_ci import _MAKE, _hint, _scan
from tests.test_ci import read, write
from tests.test_ci_explain import command, snapshot


@pytest.mark.parametrize("provider", ai_review.PROVIDERS)
@pytest.mark.parametrize("ecosystem", _MAKE)
@pytest.mark.parametrize("transitive", [True, False])
def test_export_facts_are_counts_not_names(tmp_path, ecosystem, provider, transitive, monkeypatch):
    root = tmp_path / "private-build"
    _MAKE[ecosystem](root, "1.2.4")
    run = _scan(root, [_hint(ecosystem, "2.0.1", parent=not transitive)])
    before = snapshot(run)
    monkeypatch.setattr(ci_explain, "_ask", lambda *_: pytest.fail("unexpected provider call"))
    page = tmp_path / "local.html"
    assert ci_explain.main(command(run, provider, "--dry-run", "--html", str(page))) == 0
    data = read(tmp_path / "explanation.json")
    html = page.read_text(encoding="utf-8")
    assert snapshot(run) == before and data["status"] == "preview"
    entry, = data["entries"]
    body = entry["body"]
    evidence = json.loads(body["input"] if provider == "openai" else body["messages"][-1]["content"])["evidence"]
    assert entry["evidence"] == evidence
    facts = {e["kind"]: e["value"] for e in evidence}
    assert facts["candidate"]["ecosystem"] == ecosystem.lower()
    assert facts["candidate"]["candidate_version"] == "2.0.1"
    assert facts["inventory"]["transitive" if transitive else "direct"] == (1 if ecosystem == "Maven" else 3)
    assert facts["proposal"]["project_status"] == "not_requested"
    assert facts["open_risks"]["count"] == 1
    assert facts["run_batch_checks"]["status"] == "not_run"
    counts = {"roots_to_review": int(transitive), "paths_with_other_parents": 0}
    if ecosystem == "Maven":
        counts.update(compile_paths=int(not transitive), runtime_paths=int(transitive), test_paths=0, provided_paths=0)
        assert "Runtime paths" in html and "Restore targets" not in html
    else:
        counts["restore_targets"] = 3
        assert "Restore targets" in html and "Runtime paths" not in html
    assert facts["build_export"] == counts and "Build export" in html
    for private in ("gateway", "codec", "sample.", "org.example", "net8.0", "linux-x64",
                    "test-leaf", "private-build", "project.assets.json", "maven-deps.json", "pkg:"):
        assert private not in (html + json.dumps(data)).lower()


@pytest.mark.parametrize("ecosystem", _MAKE)
@pytest.mark.parametrize("tamper", ["candidate", "root", "findings"])
def test_check_build_facts_before_reserving_a_request(tmp_path, ecosystem, tamper, monkeypatch):
    root = tmp_path / "private-build"
    _MAKE[ecosystem](root, "1.2.4")
    run = _scan(root, [_hint(ecosystem)])
    folder = run / "project-0001"
    plan = read(folder / "plan.json")
    if tamper == "candidate":
        plan["actions"][0]["candidate_version"] = "9.0.0"
    elif tamper == "root":
        plan["actions"][0]["instances"][0]["root_dependency"] = "private text"
    else:
        write(folder / "findings.json", [])
    write(folder / "plan.json", plan)
    monkeypatch.setattr(ci_explain, "_ask", lambda *_: pytest.fail("unexpected provider call"))
    assert ci_explain.main(command(run)) == 4
    assert not (tmp_path / "explanation.json").exists()
