"""Replay init on synthetic monorepos. Treat every generated workflow as data."""
import re

import pytest
import yaml

from scripts import ci_setup
from scripts.isolated_tests import NODE_IMAGE, NODE_VERSION, PYTHON_IMAGE
from tests.test_ci_go_fix import case
from tests.test_go_profile import add_test
from tests.test_ci_profile import _npm, _python, _PYTEST
from tests.test_ci_setup import ACTION, CHECKOUT, GH


SCAN = ".github/workflows/depreach.yml"
UPDATE = ".github/workflows/depreach-updates.yml"
AUTO = [".", *GH, "--autofix", "--fail-on", "high"]
DAILY = [*AUTO, "--daily", "--new-only"]
CRON = [{"cron": "17 5 * * *"}]
NODE = {"node-version": NODE_VERSION, "target-os": "linux", "target-cpu": "x64", "libc": "glibc"}
PR = "github.event_name == 'pull_request'"
MANUAL = "github.event_name == 'workflow_dispatch'"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Setup must not run projects, launch programs or use the network")

    for target in ("subprocess.Popen", "os.system", "socket.getaddrinfo", "socket.socket.connect", "runpy.run_path"):
        monkeypatch.setattr(target, forbidden)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _snapshot(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _preview(repo, capsys, args):
    before = _snapshot(repo)
    assert ci_setup.main(args) == 0
    result = capsys.readouterr()
    assert _snapshot(repo) == before
    for private in (str(repo), "this fixture must not run", "registry.npmjs.org"):
        assert private not in result.out + result.err
    return list(yaml.safe_load_all(result.out)), result


def _scan_inputs(scan):
    assert scan["permissions"] == {"contents": "read"}
    assert set(scan["jobs"]) == {"scan"}
    assert not any(key in str(scan) for key in ("github-token", "github-draft", "verify-image", "allow-pypi",
                                                "allow-npm", "project-directory", "pull_request_target"))
    return [step for step in scan["jobs"]["scan"]["steps"] if step.get("uses") == ACTION]


def _assert_jobs(update, profiles, *, daily):
    assert update["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert update["on"] == {"workflow_dispatch": {}, **({"schedule": CRON} if daily else {})}
    assert update["concurrency"]["cancel-in-progress"] is False
    overview = len(profiles) > 1
    assert ("overview" in update["jobs"]) is overview
    assert len(update["jobs"]) == len(profiles) + overview
    trusted = f"({MANUAL} || github.event_name == 'schedule')" if daily else MANUAL
    seen = set()
    for key, job in update["jobs"].items():
        if key == "overview":
            assert job["permissions"] == {"contents": "read"}
            assert set(job["needs"]) == update["jobs"].keys() - {"overview"}
            continue
        assert re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9-]*", key) and "strategy" not in job
        assert job["if"] == (trusted + " && github.ref_type == 'branch' && "
                             "github.ref_name == github.event.repository.default_branch")
        checkout, pull, step = job["steps"]
        assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
        assert 'docker pull "$CHECK_IMAGE"' in pull["run"]
        assert step["uses"] == ACTION
        config = step["with"]
        directory = config["project-directory"]
        assert isinstance(directory, str) and directory in profiles and directory not in seen
        seen.add(directory)
        profile = profiles[directory]
        assert config["github-draft"] == config["search-alternatives"] == "true"
        assert config["github-token"] == "${{ github.token }}"
        assert config["verify-image"] == "${{ env.CHECK_IMAGE }}"
        assert config["fail-on"] == "never"
        assert not {"new-only", "base-root", "fail-on-supply-chain", "fail-on-kev"} & config.keys()
        node = profile == "node:test"
        assert job["env"]["CHECK_IMAGE"] == (NODE_IMAGE if node else PYTHON_IMAGE)
        checks = {k: v for k, v in config.items() if k.startswith(("allow-", "download-", "verify-"))
                  and k != "verify-image"}
        if node:
            assert checks == {"allow-npm": "true", "download-npm-archives": "true", "verify-node": "true"}
        else:
            assert checks == {"allow-pypi": "true", "download-wheels": "true", "verify-python": profile}
    assert seen == profiles.keys()


@pytest.mark.parametrize("profile", ["unittest", "pytest"])
def test_monorepo_one_review_and_independent_verified_drafts(repo, capsys, profile):
    _npm(repo / "web")
    if profile == "pytest":
        _python(repo / "api", pins="demo==1.0\npytest==8.4.0\n", source=_PYTEST)
    else:
        _python(repo / "api")
    before = _snapshot(repo)
    args = [*DAILY, "--fail-on-supply-chain"]
    (scan, update), output = _preview(repo, capsys, args)
    assert not (repo / ".github").exists()
    assert "# " + SCAN in output.out and "# " + UPDATE in output.out
    assert scan["on"] == {"workflow_dispatch": {}, "pull_request": {}}
    comparison, manual = _scan_inputs(scan)
    assert comparison["if"] == PR and manual["if"] == MANUAL
    policy = {"fail-on": "high", **NODE}
    assert manual["with"] == policy
    assert comparison["with"] == {**policy, "new-only": "true", "fail-on-supply-chain": "true",
                                  "base-root": "${{ github.workspace }}/.depreach-base"}
    _assert_jobs(update, {"api": profile, "web": "node:test"}, daily=True)
    (_, plain), _ = _preview(repo, capsys, DAILY)
    assert plain == update

    assert ci_setup.main([*args, "--write"]) == 0
    capsys.readouterr()
    written = _snapshot(repo)
    assert written.keys() == before.keys() | {SCAN, UPDATE}
    assert all(written[name] == data for name, data in before.items())
    assert [yaml.safe_load(written[name]) for name in (SCAN, UPDATE)] == [scan, update]
    assert _preview(repo, capsys, args)[1].out == output.out
    assert ci_setup.main([*args, "--write"]) == 4
    assert _snapshot(repo) == written


@pytest.mark.parametrize("dirs", [
    ["services/backend/v1/api"], ["services/api", "services-api"], [f"worker-{i}" for i in range(8)],
])
def test_isolated_python_services_keep_unique_stable_jobs_without_daily_or_node(repo, capsys, dirs):
    for name in reversed(dirs):
        _python(repo / name)
    (scan, update), output = _preview(repo, capsys, AUTO)
    step, = _scan_inputs(scan)
    assert step["with"] == {"fail-on": "high"}
    _assert_jobs(update, dict.fromkeys(dirs, "unittest"), daily=False)
    assert _preview(repo, capsys, AUTO)[1].out == output.out


@pytest.mark.parametrize("names", [["true"], ["on", "off", "100"]])
def test_yaml_scalars_are_literal_node_directories_and_drafts_remain_opt_in(repo, capsys, names):
    for name in names:
        _npm(repo / name)
    (scan,), _ = _preview(repo, capsys, [".", *GH, "--daily", "--fail-on-supply-chain"])
    comparison, full = _scan_inputs(scan)
    assert comparison["with"]["fail-on-supply-chain"] == "true"
    assert "schedule" in full["if"] and "fail-on-supply-chain" not in full["with"]
    (scan, drafts), _ = _preview(repo, capsys, AUTO)
    review, = _scan_inputs(scan)
    assert review["with"] == {"fail-on": "high", **NODE}
    _assert_jobs(drafts, dict.fromkeys(names, "node:test"), daily=False)


def test_sca_go_opt_in_keeps_the_public_check_and_writes_only_the_preview(repo, case, capsys):
    from scripts.sca_workflow import CHECK, MAINTENANCE

    root = case.root
    add_test(root)
    flags = [str(root), *GH, "--sca", "--source", "osv", "--require-complete", "--fail-on", "high"]
    (scan, readonly), _ = _preview(root, capsys, flags)
    assert set(readonly["jobs"]) == {"depreach-sca"}
    assert "allow-go" not in str(readonly) and "write" not in str(readonly)
    args = [*flags, "--allow-go"]
    (check, maintenance), output = _preview(root, capsys, args)
    assert check == scan and maintenance["jobs"]["depreach-sca"] == readonly["jobs"]["depreach-sca"]
    assert set(maintenance["jobs"]) == {"depreach-sca", "repair"}
    assert "proxy.golang.org" in output.err and "sum.golang.org" in output.err
    assert "example.org/" not in output.out + output.err
    draft = maintenance["jobs"]["repair"]["steps"][1]
    assert draft["with"]["allow-go"] == "true" and draft["with"]["source"] == "osv"
    assert ci_setup.main([*args, "--write"]) == 0
    capsys.readouterr()
    assert [yaml.safe_load((root / name).read_bytes()) for name in (CHECK, MAINTENANCE)] == [check, maintenance]
    assert _preview(root, capsys, args)[0] == [check, maintenance]


@pytest.mark.parametrize("kind", ["empty", "no_tests", "missing_sums", "workspace", "vendor", "mixed",
                                   "nested", "python", "npm", "pnpm", "services"])
def test_sca_go_opt_in_never_grants_a_fallback_repair_job(repo, case, capsys, kind):
    from tests.test_doctor_components import _pnpm

    root = case.root
    add_test(root)
    if kind == "no_tests":
        (root / "app_test.go").unlink()
    elif kind == "missing_sums":
        (root / "go.sum").unlink()
    elif kind == "workspace":
        (root / "go.work").write_bytes(b"go 1.22.0\nuse .\n")
    elif kind == "vendor":
        (root / "vendor").mkdir()
    elif kind == "mixed":
        _python(root / "api")
    else:
        root = repo / "other"
        root.mkdir()
        if kind == "nested":
            (root / "service").mkdir()
            for item in case.root.iterdir():
                (root / "service" / item.name).write_bytes(item.read_bytes())
        elif kind == "services":
            _python(root / "api")
            _npm(root / "web")
        elif kind != "empty":
            {"python": _python, "npm": _npm, "pnpm": _pnpm}[kind](root)
    args = [str(root), *GH, "--sca", "--allow-go"]
    (check, maintenance), output = _preview(root, capsys, args)
    assert set(check["jobs"]) == set(maintenance["jobs"]) == {"depreach-sca"}
    assert "Read-only maintenance" in output.err
    assert not any(key in output.out for key in ("allow-go", "allow-pypi", "allow-npm", "autofix", "write"))


def test_sca_scopes_only_supported_services_and_writes_the_preview(repo, capsys):
    from scripts.sca_workflow import CHECK, MAINTENANCE
    from tests.test_mixed_components import _MOD

    _python(repo / "backend/api", pins="demo==1.0\npytest==8.4.0\n", source=_PYTEST)
    _npm(repo / "frontend/api")
    (repo / "worker").mkdir()
    (repo / "worker/go.mod").write_text(_MOD, encoding="utf-8")
    args = [".", *GH, "--sca"]
    preview, _ = _preview(repo, capsys, args)
    scan, maintenance = preview
    assert set(scan["jobs"]) == {"depreach-sca"}
    drafts = [job for key, job in maintenance["jobs"].items() if key != "depreach-sca"]
    assert len(drafts) == 2
    inputs = {j["steps"][-2]["with"]["project-directory"]: j["steps"][-2]["with"] for j in drafts}
    assert set(inputs) == {"backend/api", "frontend/api"}
    assert inputs["backend/api"]["verify-python"] == "pytest"
    assert inputs["frontend/api"]["verify-node"] == "true"
    assert ci_setup.main([*args, "--write"]) == 0
    capsys.readouterr()
    assert [yaml.safe_load((repo / name).read_bytes()) for name in (CHECK, MAINTENANCE)] == preview
    assert _preview(repo, capsys, args)[0] == preview


@pytest.mark.parametrize("limit", ["MAX_FILES", "MAX_INPUTS"])
def test_sca_does_not_fall_back_to_root_repair_after_discovery_limit(repo, capsys, monkeypatch, limit):
    _python(repo / "api")
    _python(repo / "worker")
    monkeypatch.setattr("scripts.discovery." + limit, 1)
    (check, maintenance), output = _preview(repo, capsys, [".", *GH, "--sca"])
    assert set(check["jobs"]) == set(maintenance["jobs"]) == {"depreach-sca"}
    assert "write" not in output.out
    assert "Read-only maintenance" in output.err and "registry downloads" not in output.err


@pytest.mark.parametrize("filtered", [False, True])
def test_input_limit_is_distinct_from_entry_limit_with_or_without_selector(repo, monkeypatch, filtered):
    from scripts import discovery

    _python(repo / "api")
    _python(repo / "worker")
    monkeypatch.setattr(discovery, "MAX_INPUTS", 1)
    select = (lambda path: path.name == "requirements.txt") if filtered else None
    with pytest.raises(ValueError) as exc:
        discovery.discover(repo, select=select)
    assert type(exc.value) is discovery.RepositoryInputLimit
    assert not isinstance(exc.value, discovery.RepositoryEntryLimit)


@pytest.mark.parametrize("message", [
    "Unsafe path: private-value", "Repository input limit exceeded", "Repository entry limit exceeded",
])
def test_sca_propagates_unrelated_discovery_errors_without_writing(repo, capsys, monkeypatch, message):
    def unsafe(*args, **kwargs):
        raise ValueError(message)

    monkeypatch.setattr("scripts.discovery.discover", unsafe)
    assert ci_setup.main([".", *GH, "--sca", "--write"]) == 4
    result = capsys.readouterr()
    assert not result.out and message not in result.err
    assert "safe project directory" in result.err and not (repo / ".github").exists()


@pytest.mark.parametrize("case", [
    "no_tests", "unknown_runner", "unsupported_lock", "missing_lock", "nested", "root", "same_directory",
    "bad name", "bad${{ runner.os }}", "too_deep", "too_many", "case_collision", "workspace",
])
def test_one_ambiguous_service_keeps_the_whole_generated_configuration_read_only(repo, capsys, case):
    _python(repo / "api")
    directory = {"nested": "api/web", "root": ".", "same_directory": "api", "too_deep": "a/b/c/d/e",
                 "case_collision": "API"}.get(case, case if " " in case else "web")
    _npm(repo / directory)
    if case == "no_tests":
        (repo / "web/test/basic.test.cjs").unlink()
    elif case == "unknown_runner":
        (repo / "web/test/basic.test.cjs").write_bytes(b"describe('private source', () => {})")
    elif case == "unsupported_lock":
        (repo / "web/package-lock.json").write_bytes(b"{}")
    elif case == "missing_lock":
        (repo / "web/package-lock.json").unlink()
    elif case == "workspace":
        (repo / "pnpm-workspace.yaml").write_bytes(b"packages: [web]\n")
    elif case == "too_many":
        for i in range(7):
            _python(repo / f"worker-{i}")
    (check, maintenance), sca = _preview(repo, capsys, [".", *GH, "--sca"])
    assert set(check["jobs"]) == set(maintenance["jobs"]) == {"depreach-sca"}
    assert "Read-only maintenance" in sca.err
    assert "github-token" not in str(maintenance) and "write" not in sca.out
    assert "github-draft" not in sca.out and "project-directory" not in sca.out
    assert "private source" not in sca.out + sca.err and "runner.os" not in sca.out + sca.err
    (scan,), output = _preview(repo, capsys, DAILY)
    assert "Read-only" in output.err
    assert "private source" not in output.out + output.err and "runner.os" not in output.out + output.err
    assert scan["on"] == {"pull_request": {}, "workflow_dispatch": {}, "schedule": CRON}
    comparison, full = _scan_inputs(scan)
    assert comparison["if"] == PR and comparison["with"]["new-only"] == "true"
    assert "schedule" in full["if"] and "base-root" not in full["with"]
    assert ci_setup.main([*DAILY, "--write"]) == 0
    assert yaml.safe_load((repo / SCAN).read_bytes()) == scan and not (repo / UPDATE).exists()


@pytest.mark.parametrize("existing", [SCAN, UPDATE])
def test_preexisting_workflow_prevents_both_writes(repo, capsys, existing):
    _python(repo / "api")
    _npm(repo / "web")
    target = repo / existing
    target.parent.mkdir(parents=True)
    target.write_bytes(b"owner private bytes\xff")
    before = _snapshot(repo)
    _, output = _preview(repo, capsys, DAILY)
    assert "owner private" not in output.out + output.err
    assert ci_setup.main([*DAILY, "--write"]) == 4
    assert _snapshot(repo) == before
