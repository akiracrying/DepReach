"""Verify that a root draft never outlives the selected checker profile."""
import platform

import pytest
from packaging.markers import default_environment

from scripts import action_autofix, ci, ci_data, github_pr, isolated_tests
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_profile import _PYTEST, _file, _npm, _python
from tests.test_github_pr import TOKEN, forbid_network, job
from tests.test_pnpm_draft import _scenario
from tests.test_pnpm_profile import _project as _pnpm


_PROJECTS = {
    "unittest": (_python, "pinned_requirements"),
    "pytest": (lambda root: _python(root, "demo==1.0\npytest==8.0.0\n", source=_PYTEST), "pinned_requirements"),
    "npm": (_npm, "npm"),
    "pnpm": (_pnpm, "pnpm"),
}


def _forbidden(*args, **kwargs):
    pytest.fail("No unplanned network, checker, subprocess or submission is permitted")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, forbid_network):
    platform.python_version()
    default_environment()
    for action in ("subprocess.Popen", "os.system", "runpy.run_path"):
        monkeypatch.setattr(action, _forbidden)
    monkeypatch.setattr(ci_data, "_fetch_json", _forbidden)
    monkeypatch.setattr(isolated_tests, "_docker", _forbidden)
    monkeypatch.setattr(isolated_tests, "_invoke", _forbidden)


def _options(profile):
    python = profile in ("unittest", "pytest")
    image = isolated_tests.PYTHON_IMAGE if python else isolated_tests.NODE_IMAGE
    flags = (["--allow-pypi", "--verify-python", profile, "--download-wheels"] if python else
             ["--allow-npm", "--verify-node", "--download-npm-archives"])
    return ["--autofix-profile", profile, "--github-draft", "--verify-image", image, "--search-alternatives", *flags]


def test_missing_advisory_snapshot_blocks_before_running(tmp_path, monkeypatch):
    root = tmp_path / "project"
    _python(root)
    monkeypatch.setattr(ci, "_run", _forbidden)
    with pytest.raises(SystemExit) as exc:
        ci.main([str(root), *_options("unittest"), "--advisories", str(tmp_path / "missing.json")])
    assert exc.value.code == 2


def _scan(root, flags, *, status, database=None):
    database = database or write(root.parent / "advisories.json", [{
        "id": "TEST-OTHER", "affected": [{"package": {"ecosystem": "npm", "name": "other"}, "versions": ["0.1.0"]}],
    }])
    out = root.parent / "checked"
    code = ci.main([str(root), "--advisories", str(database), *flags, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == status, summary
    assert not summary["applied"]
    for content in snapshot(out).values():
        assert TOKEN.encode() not in content and b"private-test-marker" not in content
    return out, summary


@pytest.mark.parametrize("profile", _PROJECTS)
@pytest.mark.parametrize("explicit", [True, False])
def test_root_selection_allows_a_clean_scan_without_checker_or_delivery(tmp_path, profile, explicit, monkeypatch):
    root = tmp_path / "checkout"
    setup, provider = _PROJECTS[profile]
    setup(root)
    before = snapshot(root)
    flags = action_autofix.select(root)["args"]
    assert flags == _options(profile)
    if not explicit:
        index = flags.index("--verify-image")
        del flags[index:index + 2]
    monkeypatch.setattr(github_pr, "submit", _forbidden)
    out, summary = _scan(root, flags, status=0)
    assert summary["autofix_profile"] == profile and not summary["errors"] and not summary["findings"]
    project, = summary["projects"]
    assert project["provider"] == provider
    assert "Automatic checker profile · " + profile in (out / "summary.md").read_text(encoding="utf-8")
    assert not (out / "delivery.json").exists() and not (out / "verification.json").exists()
    assert snapshot(root) == before


@pytest.mark.parametrize(("selected", "actual"), [
    ("unittest", "pytest"), ("pytest", "unittest"), ("npm", "pnpm"), ("pnpm", "npm"),
    ("unittest", "unsupported"), ("npm", "nested"), ("pnpm", "extra"), ("pytest", "skipped"),
    ("unittest", "workflow"), ("npm", "workflow"),
])
def test_mismatched_selection_fails_before_provider_or_registry(tmp_path, monkeypatch, selected, actual):
    root = tmp_path / "checkout"
    if actual in _PROJECTS:
        _PROJECTS[actual][0](root)
    elif actual == "nested":
        _npm(root / "service")
    else:
        _PROJECTS[selected][0](root)
        if actual == "unsupported":
            _file(root, "tests/test_contract.py", "# private-test-marker\n")
        elif actual == "extra":
            _python(root / "another")
        elif actual == "skipped":
            _file(root, "app/Cargo.toml", "[package]\n")
        elif actual == "workflow":
            # Setup ignores workflow definitions, while CI sees the extra
            # input and must still decline the supposedly single-root profile.
            _file(root, ".github/workflows/requirements.txt", "other==1.0\n")
            assert action_autofix.select(root)["profile"] == selected
    before = snapshot(root)
    for name in ("Advisories", "Releases", "NpmReleases"):
        monkeypatch.setattr(ci, name, _forbidden)
    monkeypatch.setattr(ci.risk, "load", _forbidden)
    monkeypatch.setattr(github_pr, "submit", _forbidden)
    out, summary = _scan(root, _options(selected), status=4)
    error, = summary["errors"]
    assert error["stage"] == "autofix_profile"
    assert not summary.get("autofix_profile") and not summary["projects"]
    assert not (out / "verification.json").exists() and not (out / "delivery.json").exists()
    assert before == snapshot(root)


@pytest.mark.parametrize("profile", ["unittest", "pnpm"])
@pytest.mark.parametrize("case", [
    "wrong_image", "custom_image", "different_checker", "second_registry", "local_archives",
    "no_draft", "no_search", "offline", "apply", "base", "project", "scan", "internal_snapshot",
])
def test_invalid_profile_options_are_usage_errors_before_scan(tmp_path, monkeypatch, profile, case):
    root = tmp_path / "checkout"
    _PROJECTS[profile][0](root)
    python = profile == "unittest"
    flags = _options(profile)
    if case == "wrong_image":
        flags[4] = isolated_tests.NODE_IMAGE if python else isolated_tests.PYTHON_IMAGE
    elif case == "custom_image":
        flags[4] = "example.invalid/fixture@sha256:" + "a" * 64
    elif case == "different_checker":
        flags[1] = "pytest" if python else "unittest"
    elif case == "second_registry":
        flags.append("--allow-npm" if python else "--allow-pypi")
    elif case == "local_archives":
        flags.pop()
        (tmp_path / "trusted").mkdir()
        flags += ["--wheelhouse" if python else "--npm-archive-cache", str(tmp_path / "trusted")]
    elif case in ("no_draft", "no_search"):
        flags.remove("--github-draft" if case == "no_draft" else "--search-alternatives")
    elif case in ("offline", "apply"):
        flags.append("--" + case)
    elif case == "base":
        _PROJECTS[profile][0](tmp_path / "base")
        flags += ["--base-root", str(tmp_path / "base")]
    elif case in ("project", "scan"):
        flags += [f"--{case}-directory", "service"]
    else:
        flags += ["--advisories", str(write(root / "local.json", []))]
    monkeypatch.setattr(ci, "_run", _forbidden)
    with pytest.raises(SystemExit) as exc:
        ci.main([str(root), *flags, "-o", str(tmp_path / "report")])
    assert exc.value.code == 2 and not (tmp_path / "report").exists()


@pytest.mark.parametrize("drift", [None, "verification", "delivery"])
def test_pnpm_profile_is_reselected_before_both_checks_and_before_the_first_github_call(
        job, tmp_path, monkeypatch, drift):
    # Keep real inventory, updates, archive preparation and confirmation. The
    # fixture supplies a synthetic transport, inert checker and in-memory API.
    case = _scenario(job, tmp_path, monkeypatch)
    test = case.root / "test/basic.test.cjs"
    observed = []
    select = action_autofix.select

    def observe(root):
        assert not case.github.calls
        chosen = select(root)
        observed.append((bool(case.metadata), len(case.staged), chosen["profile"]))
        return chosen

    monkeypatch.setattr(action_autofix, "select", observe)
    if drift:
        boundary = "_scan_projects" if drift == "verification" else "_record_verification"
        original = getattr(ci, boundary)

        def lose_test_runner(*args, **kwargs):
            result = original(*args, **kwargs)
            # Inventory bytes stay identical. Only test support has changed.
            test.write_bytes(b"// private-test-marker\n")
            return result

        monkeypatch.setattr(ci, boundary, lose_test_runner)
        monkeypatch.setattr(github_pr, "submit", _forbidden)
        if drift == "verification":
            monkeypatch.setattr(isolated_tests, "run_checks", _forbidden)
    out, summary = _scan(case.root, _options("pnpm"), status=4 if drift else 0,
                         database=tmp_path / "input/osv.json")
    assert summary["autofix_profile"] == "pnpm" and case.lock.read_bytes() == case.before
    assert observed[0] == (False, 0, "pnpm") and case.metadata
    proposal = read(out / "project-0001/proposal.json")
    if drift:
        error, = summary["errors"]
        assert error["stage"] == drift and not case.github.calls and not proposal["apply_eligible"]
        assert not (out / "delivery.json").exists()
        if drift == "verification":
            assert observed[-1] == (True, 0, None) and not case.downloads and not case.staged
            assert not (out / "verification.json").exists()
        else:
            assert (True, 0, "pnpm") in observed and observed[-1] == (True, 2, None)
            assert read(out / "verification.json")["status"] == "passed"
    else:
        assert (True, 0, "pnpm") in observed and observed[-1] == (True, 2, "pnpm")
        assert summary["verification"] == "passed" and summary["delivery"]["status"] == "created"
        assert case.github.writes and case.github.pr["draft"]
