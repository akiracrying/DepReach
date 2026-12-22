"""Use local synthetic services with the same network and subprocess bans as doctor."""
import json

import pytest

from scripts import doctor
from tests.test_ci_profile import _NATIVE, _file, _npm, _python
from tests.test_doctor import _check, repo
from tests.test_pnpm_fix_smoke import _MANIFEST, _OLD, _lock, _packages


def _pnpm(root, manager="pnpm@11.25.0"):
    manifest = {**json.loads(_MANIFEST), "packageManager": manager}
    _file(root, "package.json", json.dumps(manifest))
    (root / "pnpm-lock.yaml").write_bytes(_lock(_packages()[1], _OLD))
    _file(root, "test/basic.test.cjs", _NATIVE)


def _cli_hint(result):
    hints = " ".join(result["hints"])
    assert "verified pnpm@11.25.0 CLI archive" in hints and "package tarballs" in hints
    assert "does not download" in hints and "draft delivery" in hints


def test_root_pnpm_keeps_single_profile_and_needs_the_cli_archive(repo, capsys):
    root = repo.parent / "private-secret"
    _pnpm(root)
    result = _check(root, capsys, "--require-autofix", version="3.12")
    assert result["autofix"] == {"profile": "node:test", "reason": "pnpm_node_test_import", "checks": "not_run"}
    assert result["projects"][0]["provider"] == "pnpm"
    _cli_hint(result)


def test_independent_services_report_counts_without_names_or_paths(repo, capsys):
    root = repo.parent / "private-secret"
    _python(root / "internal-api")
    _python(root / "private-billing", pins="demo==1.0\npytest==8.0.0\n", source="def test_charge(): pass\n")
    _npm(root / "apps/web")
    _pnpm(root / "apps/private-library")
    result = _check(root, capsys, "--require-autofix")
    assert result["autofix"] == {"profile": "components", "reason": "component_profiles", "checks": "not_run",
                                 "profiles": {"node:test": 2, "pytest": 1, "unittest": 1}}
    assert result["offline_scan_ready"] and len(result["projects"]) == 4
    _cli_hint(result)
    assert doctor.main([str(root), "--advisories", str(root.parent / "alerts.json"), "--python-version", "3.11",
                        "--require-autofix"]) == 0
    display = capsys.readouterr().out
    assert "2 node:test" in display and "1 pytest" in display and "tests not run" in display
    for token in ("private-secret", "internal-api", "private-billing", "private-library", str(root.parent)):
        assert token not in display and token not in json.dumps(result)


def test_one_nested_node_service_has_no_python_or_pnpm_requirements(repo, capsys):
    root = repo.parent / "services"
    _npm(root / "private-secret")
    result = _check(root, capsys, "--require-autofix", version="3.12")
    assert result["autofix"]["profiles"] == {"node:test": 1}
    assert "pnpm" not in " ".join(result["hints"])


@pytest.mark.parametrize("directory", ["", "services/web"])
def test_selected_checkers_must_cover_all_discovered_inputs(repo, capsys, directory):
    root = repo.parent / "private-secret"
    _npm(root / directory)
    _file(root, ".github/workflows/requirements.txt", "demo==1.0\n")
    result = _check(root, capsys, "--require-autofix", status=3)
    assert len(result["projects"]) == 2 and result["autofix"]["profile"] is None


@pytest.mark.parametrize("problem", ["no_tests", "pnpm_version", "python_version", "workspace", "graph"])
def test_one_unsupported_service_prevents_all_drafts_without_disabling_scans(repo, capsys, problem):
    root = repo.parent / "services"
    _npm(root / "web")
    _python(root / "private-secret")
    _pnpm(root / "library", manager="pnpm@9.0.1" if problem == "pnpm_version" else "pnpm@11.25.0")
    flags = []
    if problem == "no_tests":
        (root / "library/test/basic.test.cjs").unlink()
    elif problem == "workspace":
        _file(root, "pnpm-workspace.yaml", "packages: ['library']\n")
    elif problem == "graph":
        _file(root, "private-secret/requirements.in", "demo>=1\n")
        flags = ["--releases", str(root.parent / "releases.json")]
    version = "3.12" if problem == "python_version" else "3.11"
    result = _check(root, capsys, "--require-autofix", *flags, version=version, status=3)
    assert result["offline_scan_ready"] and result["autofix"]["profile"] is None
    assert "profiles" not in result["autofix"]
    if problem == "python_version":
        assert result["autofix"]["reason"] == "unsupported_checker_python"
    if problem == "graph":
        assert result["autofix"]["reason"] == "incomplete_pin_graph"
    assert _check(root, capsys, *flags, version=version)["autofix"] == result["autofix"]
