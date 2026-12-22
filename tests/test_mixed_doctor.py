"""Exercise offline readiness for mixed draft and read-only service workflows."""
import json

import pytest

from scripts import doctor
from tests.test_ci_explain import snapshot
from tests.test_ci_go_list import _records, _save
from tests.test_ci_profile import _UNIT, _file, _npm, _python
from tests.test_ci_resolved_exports import _tree
from tests.test_doctor import _check, repo
from tests.test_doctor_components import _cli_hint, _pnpm


_POM = """<project><dependencies><dependency>
<groupId>org.example</groupId><artifactId>private-library</artifactId><version>1.0</version>
</dependency></dependencies></project>"""
_MOD = "module example.org/private-worker\nrequire example.org/private-library v1.2.3\n"


def _read_only(root):
    _file(root, "secret-java/pom.xml", _POM)
    _file(root, "secret-worker/go.mod", _MOD)
    _tree(root / "secret-build")
    _save(root / "secret-imports", _records())


def test_mixed_services_are_scan_ready_but_not_eligible_for_all_drafts(repo, capsys):
    root = repo.parent / "private-secret"
    _read_only(root)
    _python(root / "secret-api")
    _pnpm(root / "secret-store")
    _npm(root / "secret-app")
    before = snapshot(root)

    report = _check(root, capsys)
    assert report["offline_scan_ready"] and report["discovery"]["inputs"] == 7
    assert {project["provider"] for project in report["projects"]} == {
        "pinned_requirements", "npm", "pnpm", "maven", "maven-tree", "gomod", "go-list"}
    assert report["autofix"] == {
        "profile": "components", "reason": "mixed_component_profiles", "checks": "not_run",
        "profiles": {"node:test": 2, "unittest": 1}, "drafts": 3, "read_only": 4,
    }
    _cli_hint(report)
    assert _check(root, capsys, "--require-autofix", status=3) == {**report, "exit_code": 3}
    assert doctor.main([str(root), "--advisories", str(root.parent / "alerts.json"), "--python-version", "3.11",
                        "--require-autofix"]) == 3
    captured = capsys.readouterr()
    assert not captured.err
    display = " ".join(captured.out.split())
    assert "Draft jobs 3 · Read-only scans 4" in display
    assert "2 node:test" in display and "1 unittest" in display and "tests not run" in display
    assert "fleet overview" in display and "--require-autofix" in display
    assert "one dependency input per service" in display
    for token in ("secret-", "private-", "example.org", "org.example", str(root.parent), root.parent.as_posix()):
        assert token not in display and token not in json.dumps(report)
    assert snapshot(root) == before


def test_mixed_node_and_go_do_not_require_the_python_checker(repo, capsys):
    root = repo.parent / "private-secret"
    _npm(root / "web")
    _file(root, "worker/go.mod", _MOD)
    report = _check(root, capsys, version="3.12")
    assert report["autofix"]["profiles"] == {"node:test": 1}
    assert report["autofix"]["drafts"] == report["autofix"]["read_only"] == 1
    assert "pnpm" not in " ".join(report["hints"])
    assert _check(root, capsys, "--require-autofix", version="3.12", status=3)["offline_scan_ready"]


def test_changed_service_manifest_between_inventory_and_selection_cannot_confirm_coverage(repo, capsys, monkeypatch):
    root = repo.parent / "private-secret"
    _npm(root / "web")
    _file(root, "worker/go.mod", _MOD)
    monkeypatch.setattr("scripts.ci_components.select_components",
                        lambda _: ({"web": "node:test"}, {"worker": "pom.xml"}, "mixed_component_profiles"))
    report = _check(root, capsys, "--require-autofix", status=3)
    assert report["autofix"] == {"profile": None, "reason": "unsupported_project", "checks": "not_run"}


@pytest.mark.parametrize("case", ["no_drafts", "hidden_workflow", "overlap", "unsupported_python", "no_tests"])
def test_unselected_services_do_not_receive_a_partial_draft_profile(repo, capsys, case):
    root = repo.parent / "private-secret"
    _read_only(root)
    if case != "no_drafts":
        _python(root / "api", source="pass\n" if case == "no_tests" else _UNIT)
    if case == "hidden_workflow":
        _file(root, ".github/workflows/go.mod", _MOD)
    elif case == "overlap":
        _file(root, "api/job/go.mod", _MOD)
    version = "3.12" if case == "unsupported_python" else "3.11"
    report = _check(root, capsys, "--require-autofix", status=3, version=version)
    assert report["offline_scan_ready"] and report["autofix"]["profile"] is None
    assert {"drafts", "profiles", "read_only"}.isdisjoint(report["autofix"])
    assert "fleet overview" not in " ".join(report["hints"])
    if case == "unsupported_python":
        assert report["autofix"]["reason"] == "unsupported_checker_python"


@pytest.mark.parametrize("strict", [False, True])
def test_malformed_scan_inputs_are_errors_even_when_a_draft_job_would_be_supported(repo, capsys, strict):
    root = repo.parent / "private-secret"
    _npm(root / "web")
    _file(root, "worker/go-deps.json", "{private-secret")
    flags = ["--require-autofix"] if strict else []
    report = _check(root, capsys, *flags, status=4)
    assert not report["offline_scan_ready"]
    assert report["autofix"]["profile"] is None
    assert sorted(item["status"] for item in report["projects"]) == ["invalid", "ready"]
