"""Maven updates use a trusted external repository and only write after both checks."""
import hashlib
import subprocess
from types import SimpleNamespace

import pytest

from scripts import ci, ci_explain, isolated_tests, watch
from tests.maven_example import GROUP, _pom, _release, build
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline as offline
from tests.test_isolated_tests import IMAGE, _snapshot


_APPLY = ("--verify-image", IMAGE, "--apply")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _case(tmp_path, transitive=True):
    root, repo, manifest, db = build(tmp_path, transitive=transitive)
    pom = root / "pom.xml"
    return SimpleNamespace(root=root, repo=repo, manifest=manifest, db=db, pom=pom, original=pom.read_bytes(),
                           args=[str(root), "--offline", "--advisories", str(db),
                                 "--maven-repo", str(repo), "--maven-releases", str(manifest)])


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
        assert [p.name for p in stage.iterdir()] == ["pom.xml"]
        state.stages.append((stage / "pom.xml").read_bytes())
        if state.hook and len(state.stages) == 2:
            state.hook()
        return subprocess.CompletedProcess(command, int(len(state.stages) == state.fail_at))

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", invoke)
    return state


def _scan(case, *flags, name="report", expected=0):
    out = case.root.parent / name
    code = ci.main([*case.args, *flags, "-o", str(out)])
    report = read(out / "summary.json")
    assert code == report["exit_code"] == expected, report
    if expected:
        assert not report["applied"]
    return out, report, read(out / "project-0001/proposal.json")


@pytest.mark.parametrize("transitive", [True, False])
@pytest.mark.parametrize("apply", [True, False])
def test_exact_bytes_checked_before_optional_apply(tmp_path, checker, transitive, apply):
    case = _case(tmp_path, transitive)
    flags = _APPLY if apply else _APPLY[:2]
    out, summary, proposal = _scan(case, *flags, "--require-complete")
    assert summary["coverage"] == "complete_for_inputs" and summary["verification"] == "passed"
    assert summary["releases"]["maven"]["sha256"] == _sha(case.manifest.read_bytes())
    assert proposal["verification"] == "verified_maven_archives" and proposal["apply_eligible"]
    assert proposal["packages_checked"] == 2 + transitive and proposal["incoming_requirements"] == 1
    assert proposal["project_tests"] == "passed" and proposal["rescan"]["remaining"] == []
    before, after = checker.stages
    assert before == case.original and after != before and _sha(after) == proposal["after_sha256"]
    assert (b"<dependencyManagement>" in after) is transitive
    assert case.pom.read_bytes() == (after if apply else before)
    assert summary["applied"] == (["pom.xml"] if apply else [])
    if apply:
        rerun, summary, again = _scan(case, *_APPLY, name="repeat")
        assert not summary["applied"] and not read(rerun / "findings.json") and len(checker.stages) == 2
        assert again["status"] == "no_findings"


def test_direct_patch_after_a_transitive_patch_preserves_managed_version(case, checker):
    _scan(case, *_APPLY)
    pinned = case.pom.read_bytes()
    bridge = _release(case.repo, "bridge", "1.0.1", "leaf")
    write(case.manifest, [*read(case.manifest), bridge])
    advisories = read(case.db)
    advisories[0]["id"] = "TEST-MAVEN-BRIDGE"
    advisories[0]["affected"][0]["package"]["name"] = GROUP + ":bridge"
    write(case.db, advisories)
    out, summary, proposal = _scan(case, *_APPLY, name="updated-parent")
    assert summary["applied"] == ["pom.xml"] and proposal["strategy"] == "maven_direct_pin"
    assert len(checker.stages) == 4 and checker.stages[1] == checker.stages[2] == pinned
    expected = pinned.replace(b"<artifactId>bridge</artifactId>\n      <version>1.0.0",
                              b"<artifactId>bridge</artifactId>\n      <version>1.0.1")
    assert expected != pinned and checker.stages[3] == case.pom.read_bytes() == expected
    assert all(row["version"] == "1.0.1" for row in read(out / "project-0001/proposed-sbom.json")["components"])


@pytest.mark.parametrize("flags", [
    ["--apply"], ["--allow-npm"], ["--github-draft"], ["--base-root", "other"],
    ["--go-proxy", "proxy"], ["--omit-dev"], ["--nuget-feed", "feed"], ["--verify-python", "pytest"],
])
def test_dedicated_scan_and_explicit_authority(case, flags):
    with pytest.raises(SystemExit) as exc:
        ci.main([*case.args, *flags])
    assert exc.value.code == 2 and case.pom.read_bytes() == case.original


@pytest.mark.parametrize("failure", [1, 2])
def test_failed_tests_do_not_edit_pom(case, checker, failure):
    checker.fail_at = failure
    out, report, proposal = _scan(case, *_APPLY, expected=3)
    assert report["verification"] == ("blocked" if failure == 1 else "failed")
    assert len(checker.stages) == failure
    assert proposal["status"] == "blocked" and not proposal["apply_eligible"]
    assert case.pom.read_bytes() == case.original


@pytest.mark.parametrize("change", ["pom", "jar", "release", "db", "candidate", "old", "settings"])
def test_inputs_are_rechecked_even_after_successful_tests(case, checker, change):
    def edit():
        if change == "settings":
            (case.root.parent / ".mvn").mkdir()
            return
        path = {"pom": case.pom, "release": case.manifest, "db": case.db,
                "candidate": next(case.repo.rglob("leaf-1.0.1.pom")),
                "old": next(case.repo.rglob("bridge-1.0.0.pom")),
                "jar": next(case.repo.rglob("leaf-1.0.1.jar"))}[change]
        path.write_bytes(path.read_bytes() + b"\n")

    checker.hook = edit
    out, report, proposal = _scan(case, *_APPLY, expected=3)
    assert len(checker.stages) == 2 and proposal["status"] == "blocked"
    # The isolated snapshot also covers the POM and detects this change before the feed recheck.
    expected = "maven_project_tests_blocked" if change == "pom" else "maven_inputs_changed"
    assert not proposal["apply_eligible"] and proposal["reason"] == expected
    assert case.pom.read_bytes() == case.original + (b"\n" if change == "pom" else b"")


@pytest.mark.parametrize("cause", ["jar", "pom", "changed", "candidate", "absent", "config", "parent"])
def test_no_image_or_apply_after_inconsistent_metadata_or_advisory(case, checker, cause):
    if cause == "changed":
        raw = _pom("leaf", "1.0.1", "bridge")
        next(case.repo.rglob("leaf-1.0.1.pom")).write_bytes(raw)
        records = read(case.manifest)
        next(r for r in records if r["version"] == "1.0.1")["pom_sha256"] = _sha(raw)
        write(case.manifest, records)
    elif cause == "candidate":
        write(case.db, [*read(case.db), {"id": "TEST-MAVEN-2", "affected": [
            {"package": {"ecosystem": "Maven", "name": GROUP + ":leaf"}, "versions": ["1.0.1"]}]}])
    elif cause == "absent":
        next(case.repo.rglob("leaf-1.0.1.jar")).rename(case.repo / "moved.jar")
    elif cause == "config":
        (case.root / ".mvn").mkdir()
    elif cause == "parent":
        next(case.repo.rglob("bridge-1.0.0.jar")).write_bytes(b"PK\x03\x04changed")
    else:
        next(case.repo.rglob("leaf-1.0.1." + cause)).write_bytes(b"changed")
    out, report, proposal = _scan(case, *_APPLY, expected=3)
    reason = {"changed": "maven_requirements_changed", "candidate": "candidate_has_findings",
              "absent": "maven_package_missing", "config": "maven_project_layout",
              "parent": "maven_jar_hash_mismatch"}.get(cause, f"maven_{cause}_hash_mismatch")
    assert proposal["status"] == "blocked" and proposal["reason"] == reason
    if cause not in {"config", "parent"}:
        assert report["findings"] == 1 and read(out / "project-0001/open-risks.json")[0]["status"] == "open"
    else:
        assert report["coverage"] == "partial" and report["projects"][0]["provider"] == "maven"
    assert not checker.stages and case.pom.read_bytes() == case.original


@pytest.mark.parametrize("transitive", [True, False])
def test_local_review_and_watch_retain_graph_but_do_not_repeat_update(tmp_path, monkeypatch, transitive):
    case = _case(tmp_path, transitive)
    out, summary, proposal = _scan(case)
    assert not proposal["apply_eligible"]
    initial = snapshot(out)
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Maven ·" in html and "POM and JAR pairs" in html and ">preview<" in html
    assert "Local Maven repository" in html and "NuGet restore" not in html and "Build export only" not in html
    assert "Releases · Maven repository" in html
    assert ("dependencyManagement" in html) is transitive
    page, data = tmp_path / "explanation.html", tmp_path / "explanation.json"
    monkeypatch.setattr(ci_explain, "_ask", lambda *_: pytest.fail("unexpected provider"))
    assert ci_explain.main([str(out), "--provider", "openai", "--model", "offline-preview", "--dry-run",
                            "--output", str(data), "--html", str(page)]) == 0
    entry, = read(data)["entries"]
    evidence = {row["kind"]: row["value"] for row in entry["evidence"]}
    assert evidence["maven_pin"] == {"managed_version": transitive, "release_pairs": 2 + transitive,
                                     "archives_verified": True}
    assert evidence["inventory"]["transitive"] == int(transitive)
    assert not evidence["proposal"]["eligible_for_staging"]
    assert "Maven update" in page.read_text(encoding="utf-8")
    for private in (GROUP, "TEST-MAVEN-01", _sha(case.manifest.read_bytes())):
        assert private.encode() not in page.read_bytes() + data.read_bytes()
    again = tmp_path / "watch"
    assert watch.main([str(out), "--offline", "--advisories", str(case.db), "-o", str(again)]) == 0
    assert not list(again.rglob("proposal.json")) and not read(again / "watch.json")["events"]
    assert read(out / "findings.json")[0]["dependency_paths"] == read(again / "findings.json")[0]["dependency_paths"]
    assert snapshot(out) == initial and case.pom.read_bytes() == case.original
