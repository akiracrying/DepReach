"""CLI policy for a pnpm graph with one version shared by both direct parents."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from scripts import ci, ci_data, ci_explain, fleet, isolated_tests, watch
from tests.test_ci import read, write
from tests.test_isolated_tests import IMAGE, _snapshot
from tests.test_pnpm_fix_smoke import _MANIFEST, _NEW, _OLD, _lock, _packages, _project


@pytest.fixture
def case(tmp_path, monkeypatch):
    _, registry = _packages()
    source = tmp_path / "source"
    before, after = _lock(registry, _OLD), _lock(registry, _NEW)
    _project(source, before)
    db = write(tmp_path / "db.json", [{"id": "TEST-1", "affected": [
        {"package": {"name": "demo", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": _NEW}]}]}]}])
    releases = write(tmp_path / "releases.json", list(registry.values()))
    args = [str(source), "--offline", "--advisories", str(db), "--npm-releases", str(releases)]
    root = tmp_path / "runs"
    root.mkdir()
    out = root / "storefront"
    state = SimpleNamespace(args=args, root=source, output=out, registry=registry, db=db, releases=releases,
                            pin=source / "pnpm-lock.yaml", manifest=source / "package.json",
                            before=before, after=after, observed=[], edit=None, fail=None)

    def fake(command, cwd, timeout):
        assert command[:2] == ["fixture-docker", "run"] and IMAGE in command
        assert "--network" in command and "none" in command
        snapshot = _snapshot(command)
        assert (snapshot / "package.json").read_bytes() == _MANIFEST
        state.observed.append((snapshot / "pnpm-lock.yaml").read_bytes())
        assert state.pin.read_bytes() == before
        if len(state.observed) == 2 and state.edit:
            state.edit()
        return int(len(state.observed) == state.fail)

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", fake)
    return state


def _run(case, *flags, status=0):
    assert ci.main([*case.args, *flags, "-o", str(case.output)]) == status
    summary = read(case.output / "summary.json")
    assert summary["exit_code"] == status
    if status or "--apply" not in flags:
        assert not summary["applied"] and case.pin.read_bytes() == case.before
    return summary


def test_preview_graph_in_report_explanation_watch_and_fleet(case, tmp_path):
    project, = _run(case)["projects"]
    assert project["manifest_sha256"] == hashlib.sha256(_MANIFEST).hexdigest()
    directory = case.output / "project-0001"
    proposal = read(directory / "proposal.json")
    assert proposal["required_check"] == "pnpm_node_test_or_custom_image" and not proposal["apply_eligible"]
    assert proposal["rescan"]["removed"] == [{"purl": "pkg:npm/demo@1.0.0", "advisory": "TEST-1"}]
    page = (case.output / "index.html").read_text(encoding="utf-8")
    assert "all incoming version ranges" in page and "pnpm project checker" in page
    assert "pkg:npm/demo@1.0.1" in page and "preview" in page
    preview = tmp_path / "preview.json"
    assert ci_explain.main([str(case.output), "--dry-run", "--model", "offline", "--provider", "openai",
                            "--output", str(preview), "--html", str(tmp_path / "preview.html")]) == 0
    packet, = read(preview)["entries"]
    facts = {f["kind"]: f["value"] for f in packet["evidence"]}
    assert facts["inventory"]["provider"] == "pnpm" and facts["inventory"]["transitive"] == 1
    assert facts["pnpm_graph"] == {"incoming_requirements": 2, "unchanged_children": 0,
                                    "archives_verified": False, "frozen_install_verified": False}
    for secret in ("demo", "wrapper", "sha512-", str(tmp_path)):
        assert secret not in json.dumps(packet["body"])
    assert watch.main([str(case.output), "--offline", "--advisories", str(case.db),
                       "--npm-releases", str(case.releases), "-o", str(tmp_path / "next")]) == 0
    assert not read(tmp_path / "next/watch.json")["events"]
    assert fleet.main([str(case.output.parent), "--require-complete", "-o", str(tmp_path / "fleet")]) == 0
    assert not case.observed


@pytest.mark.parametrize("fail", [None, 1, 2])
def test_both_images_checked_before_writing_and_regression_preserves_input(case, fail):
    case.fail = fail
    summary = _run(case, "--verify-image", IMAGE, "--apply", status=3 if fail else 0)
    assert case.observed == ([case.before] if fail == 1 else [case.before, case.after])
    evidence = read(case.output / "project-0001/proposal.json")
    assert evidence["apply_eligible"] is (not fail) and not evidence["archive_verified"]
    assert evidence["required_check"] == summary["projects"][0]["checker"] == "custom_image"
    expected = {None: "passed", 1: "blocked", 2: "failed"}
    assert evidence["project_tests"] == summary["verification"] == expected[fail]
    assert case.manifest.read_bytes() == _MANIFEST
    if not fail:
        assert summary["applied"] == ["pnpm-lock.yaml"]
        assert case.pin.read_bytes() == case.after


def test_apply_without_checker_never_writes_even_when_all_metadata_matches(case):
    summary = _run(case, "--apply", status=3)
    assert summary["verification_reasons"] == ["requires_pnpm_project_checker"]
    assert not case.observed


@pytest.mark.parametrize("name", [".pnpmfile.cjs", ".pnpmfile.mjs", ".npmrc", "pnpm-workspace.yaml",
                                  "pnpm-workspace.yml", "pnpm-lock.branch.yaml", "bun.lock", "bun.lockb"])
def test_project_configuration_outside_the_profile_stops_before_checks(case, name):
    (case.root / name).write_bytes(b"PRIVATE_USER_DATA")
    # A broken text lock is a malformed second inventory. The binary format stays unsupported.
    summary = _run(case, "--verify-image", IMAGE, "--apply", status=4 if name == "bun.lock" else 3)
    assert not case.observed and summary["findings"] == 1
    assert all(b"PRIVATE_USER_DATA" not in p.read_bytes() for p in case.output.rglob("*") if p.is_file())


@pytest.mark.parametrize("edit", ["manifest", "inputs", "config", "files"])
def test_changed_project_aborts_after_checks(case, edit):
    def mutate():
        if edit == "manifest":
            case.manifest.write_bytes(_MANIFEST + b"\n")
        elif edit == "inputs":
            (case.root / "requirements.txt").write_bytes(b"demo==2.0\n")
        elif edit == "config":
            (case.root / ".npmrc").write_bytes(b"ignored-private-settings")
        else:
            (case.root / "late.txt").write_bytes(b"late")
    case.edit = mutate
    # Config files are omitted from the test snapshot and rechecked separately.
    _run(case, "--verify-image", IMAGE, "--apply", status=4 if edit == "config" else 3)
    assert case.observed == [case.before, case.after]


@pytest.mark.parametrize("bad", ["metadata", "requirements", "manifest", "dev", "mix"])
def test_no_partial_updates_or_missing_declarations(case, bad):
    flags = []
    if bad == "metadata":
        case.registry.pop("bridge@1.0.0")
        write(case.releases, list(case.registry.values()))
    elif bad == "requirements":
        case.registry["wrapper@1.0.0"]["dependencies"]["demo"] = _OLD
        write(case.releases, list(case.registry.values()))
    elif bad == "manifest":
        case.manifest.unlink()
    elif bad == "dev":
        flags.append("--omit-dev")
    else:
        (case.root / "requirements.txt").write_bytes(b"unrelated==1.0\n")
    _run(case, "--apply", "--verify-image", IMAGE, *flags, status=3)
    assert not case.observed


def test_opted_in_metadata_fetches_all_parents_once_and_never_fetches_archives(case, monkeypatch):
    prefix = "https://registry.npmjs.org/"
    calls = []

    def fetch(url):
        assert url.startswith(prefix)
        calls.append(url)
        return case.registry[url[len(prefix):].replace("/", "@")]

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    case.args = [str(case.root), "--advisories", str(case.db), "--allow-npm"]
    summary = _run(case)
    assert summary["projects"][0]["update"] == "proposed"
    assert sorted(calls) == sorted(prefix + key.replace("@", "/") for key in case.registry)
