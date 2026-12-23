"""Exercise the coupled C# / NuGet lock update without a host restore or registry."""
import hashlib
import subprocess
from types import SimpleNamespace

import pytest

from scripts import ci, ci_explain, isolated_tests, watch
from tests.nuget_example import build
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot as _files
from tests.test_fleet import offline
from tests.test_isolated_tests import IMAGE, _snapshot


_LOCK = "packages.lock.json"
_APP = "Sample.csproj"
_VERIFY = ("--verify-image", IMAGE)
_APPLY = (*_VERIFY, "--apply")
_LEAF = "pkg:nuget/Sample.Codec@1.2.3"


def snapshot(root):
    return {path.relative_to(root).as_posix(): data for path, data in _files(root).items()}


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _case(root, transitive=True):
    app, feed, manifest, db = build(root, transitive=transitive)
    return SimpleNamespace(app=app, feed=feed, manifest=manifest, db=db, original=snapshot(app),
                           args=[str(app), "--offline", "--advisories", str(db),
                                 "--nuget-feed", str(feed), "--nuget-releases", str(manifest)])


@pytest.fixture
def case(tmp_path):
    return _case(tmp_path)


@pytest.fixture
def checker(monkeypatch):
    state = SimpleNamespace(stages=[], fail_at=0, hook=None)

    def invoke(command, **kwargs):
        assert command[:2] == ["fixture-docker", "run"] and IMAGE in command
        assert not kwargs["shell"] and "--pull=never" in command
        assert command[command.index("--network") + 1] == "none"
        stage = _snapshot(command)
        assert sorted(p.name for p in stage.iterdir()) == [_APP, _LOCK]
        state.stages.append(snapshot(stage))
        if state.hook and len(state.stages) == 2:
            state.hook()
        return subprocess.CompletedProcess(command, int(len(state.stages) == state.fail_at))

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", invoke)
    return state


def _scan(case, *flags, name="report", expected=0):
    out = case.app.parent / name
    code = ci.main([*case.args, *flags, "-o", str(out)])
    report = read(out / "summary.json")
    assert code == report["exit_code"] == expected, report
    if expected:
        assert not report["applied"]
    return out, report


def _proposal(out):
    return read(out / "project-0001/proposal.json")


@pytest.mark.parametrize("transitive", [True, False])
@pytest.mark.parametrize("mode", ["preview", "verified", "apply"])
def test_scans_then_validates_both_inputs_and_one_package(tmp_path, transitive, mode, checker):
    case = _case(tmp_path, transitive)
    flags = {"preview": (), "verified": _VERIFY, "apply": _APPLY}
    out, summary = _scan(case, *flags[mode])
    assert summary["releases"]["nuget"]["sha256"] == _hash(case.manifest.read_bytes())
    assert summary["coverage"] == "partial" and summary["findings"] == 1
    assert summary["projects"][0]["update"] == "proposed"
    plan = _proposal(out)
    assert plan["status"] == "proposed" and plan["verification"] == "verified_nuget_archives"
    assert plan["archive_verified"] and plan["packages_checked"] == 1 + transitive
    assert plan["incoming_requirements"] == int(transitive)
    assert plan["strategy"] == ("nuget_transitive_pin" if transitive else "nuget_direct_pin")
    assert plan["rescan"]["removed"] == [{"purl": _LEAF, "advisory": "TEST-NUGET-01"}]
    assert plan["rescan"]["remaining"] == [] and plan["rescan"]["status"] == "passed"
    assert plan["apply_eligible"] is (mode != "preview")
    assert plan["project_tests"] == ("not_run" if mode == "preview" else "passed")
    assert plan["before_sha256"] == _hash(case.original[_LOCK])
    assert plan["before_project_sha256"] == _hash(case.original[_APP])
    proposed = read(out / "project-0001/proposed-sbom.json")
    assert any(p["purl"] == _LEAF[:-1] + "4" for p in proposed["components"])
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "NuGet ·" in page and "Verified SHA-512 archives" in page and _APP in page
    assert all(str(case.feed).encode() not in data for data in snapshot(out).values())
    if mode == "preview":
        assert not checker.stages and not (out / "verification.json").exists()
    else:
        before, after = checker.stages
        assert before == case.original and b'Version="[1.2.4]"' in after[_APP]
        assert _hash(after[_APP]) == plan["after_project_sha256"] and _hash(after[_LOCK]) == plan["after_sha256"]
    if mode == "apply":
        assert summary["applied"] == [_APP, _LOCK] and snapshot(case.app) == checker.stages[1]
        again, summary = _scan(case, *_APPLY, name="again")
        assert summary["projects"][0]["update"] == "no_findings"
        assert not summary["applied"] and not read(again / "findings.json") and len(checker.stages) == 2
    else:
        assert not summary["applied"] and snapshot(case.app) == case.original


@pytest.mark.parametrize("options", [
    ["--apply"], ["--github-draft"], ["--base-root", "another"], ["--omit-dev"],
    ["--go-proxy", "feed"], ["--allow-npm"], ["--allow-cargo"], ["--allow-pypi"],
    ["--npm-releases", "other.json"], ["--releases", "other.json"], ["--python-migration", "rule.json"],
    ["--project-directory", "backend"], ["--scan-directory", "backend"], ["--verify-python", "pytest"],
    ["--verify-node"], ["--search-alternatives"], ["--nuget-feed", "relative/path"],
])
def test_no_implicit_authority_or_other_update_paths(case, options, monkeypatch):
    monkeypatch.setattr(ci, "_run", lambda *_: pytest.fail("conflicting flags reached the scanner"))
    with pytest.raises(SystemExit) as exc:
        ci.main([*case.args, *options])
    assert exc.value.code == 2 and snapshot(case.app) == case.original


@pytest.mark.parametrize("filename", ["Directory.Build.props", "Directory.Packages.props", "NuGet.Config",
                                     "Other.csproj", "global.json", "Local.targets"])
def test_implicit_configuration_blocks_project_edit(case, filename, checker):
    (case.app / filename).write_text("private", encoding="utf-8")
    before = snapshot(case.app)
    out, report = _scan(case, *_APPLY, expected=3)
    assert report["findings"] == 1 and _proposal(out)["reason"] == "nuget_project_layout"
    assert not checker.stages and before == snapshot(case.app)


@pytest.mark.parametrize("stage", [1, 2])
def test_failing_checker_never_applies_a_partial_update(case, checker, stage):
    checker.fail_at = stage
    out, report = _scan(case, *_APPLY, expected=3)
    plan = _proposal(out)
    assert report["verification"] == ("blocked" if stage == 1 else "failed")
    assert len(checker.stages) == stage
    verification = read(out / "verification.json")
    assert verification["before"]["status"] == ("failed" if stage == 1 else "passed")
    assert verification["after"]["status"] == ("not_run" if stage == 1 else "failed")
    assert plan["status"] == "blocked" and not plan["apply_eligible"]
    assert snapshot(case.app) == case.original


@pytest.mark.parametrize("changed", ["feed", "manifest", "advisories", "other_config", "csproj", "lock"])
def test_revalidate_live_inputs_after_the_isolated_check(case, checker, changed):
    def edit():
        if changed == "feed":
            target = case.feed / "sample.codec.1.2.4.nupkg"
        elif changed == "other_config":
            target = case.app.parent / "Directory.Packages.props"
            target.write_bytes(b"<Project/>")
        else:
            target = {"manifest": case.manifest, "advisories": case.db, "csproj": case.app / _APP,
                      "lock": case.app / _LOCK}[changed]
        target.write_bytes(target.read_bytes() + b"\n")

    checker.hook = edit
    out, report = _scan(case, *_APPLY, expected=3)
    assert not _proposal(out)["apply_eligible"] and _proposal(out)["status"] == "blocked"
    assert len(checker.stages) == 2
    for filename, contents in case.original.items():
        assert (case.app / filename).read_bytes().strip() == contents.strip()


def test_second_file_write_failure_rolls_back_first_file(case, checker, monkeypatch):
    calls, replace = [], ci._replace

    def replace_one(path, before, after):
        calls.append(path.name)
        if path.name == _LOCK:
            raise OSError("fixture refuses second write")
        replace(path, before, after)

    monkeypatch.setattr(ci, "_replace", replace_one)
    out, report = _scan(case, *_APPLY, expected=4)
    assert calls == [_APP, _LOCK, _APP] and snapshot(case.app) == case.original
    assert report["errors"] == [{"stage": "apply", "kind": "OSError"}]
    assert _proposal(out)["reason"] == "nuget_apply_failed" and not _proposal(out)["apply_eligible"]


@pytest.mark.parametrize("cause", ["no_release", "affected_target", "two_packages", "missing_hash", "wrong_hash"])
def test_preserve_risks_on_blocked_updates(case, checker, cause):
    if cause in ("missing_hash", "wrong_hash"):
        data = read(case.app / _LOCK)
        child = data["dependencies"]["net8.0"]["Sample.Codec"]
        if cause == "missing_hash":
            child.pop("contentHash")
        else:
            child["contentHash"] = data["dependencies"]["net8.0"]["Sample.Gateway"]["contentHash"]
        write(case.app / _LOCK, data)
    else:
        records = read(case.db)
        if cause == "no_release":
            records[0]["affected"][0].update(versions=["1.2.3"], ranges=[])
        else:
            name, version = (("Sample.Gateway", "2.0.0") if cause == "two_packages"
                             else ("sample.codec", "1.2.4"))
            records.append({"id": "TEST-BLOCK", "affected": [
                {"package": {"ecosystem": "NuGet", "name": name}, "versions": [version]}]})
        write(case.db, records)
    before = snapshot(case.app)
    out, report = _scan(case, *_APPLY, expected=3)
    risks = read(out / "project-0001/open-risks.json")
    assert len(risks) == report["findings"] and all(r["status"] == "open" for r in risks)
    assert not _proposal(out)["apply_eligible"] and _proposal(out)["status"] == "blocked"
    assert snapshot(case.app) == before and not checker.stages


@pytest.mark.parametrize("transitive", [True, False])
def test_preview_is_read_only_for_watch_and_explain(tmp_path, transitive, monkeypatch):
    case = _case(tmp_path, transitive)
    out, _ = _scan(case)
    initial = snapshot(out)
    assert ">preview<" in (out / "index.html").read_text(encoding="utf-8")
    page, data = tmp_path / "explanation.html", tmp_path / "explanation.json"
    monkeypatch.setattr(ci_explain, "_ask", lambda *_: pytest.fail("unexpected provider"))
    assert ci_explain.main([str(out), "--provider", "openai", "--model", "offline-preview", "--dry-run",
                            "--output", str(data), "--html", str(page)]) == 0
    entry, = read(data)["entries"]
    evidence = {row["kind"]: row["value"] for row in entry["evidence"]}
    assert evidence["nuget_pin"] == {"promoted_to_direct": transitive, "explicit_pin": True,
                                    "incoming_requirements": int(transitive), "packages_checked": 1 + transitive,
                                    "archives_verified": True}
    assert not evidence["proposal"]["eligible_for_staging"]
    assert evidence["run_batch_checks"]["status"] == "not_run"
    assert "NuGet package pin" in page.read_text(encoding="utf-8")
    for private in (_APP, "Sample.Codec", _LOCK, "Sample.Gateway", "TEST-NUGET-01", _hash(case.manifest.read_bytes())):
        assert private.encode() not in page.read_bytes() + data.read_bytes()
    again = tmp_path / "watch"
    assert watch.main([str(out), "--offline", "--advisories", str(case.db), "-o", str(again)]) == 0
    assert read(again / "summary.json")["findings"] == 1
    assert not list(again.rglob("proposal.json")) and not read(again / "watch.json")["events"]
    assert initial == snapshot(out) and case.original == snapshot(case.app)
