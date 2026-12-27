"""Verify Bundler CI behavior with offline fixtures and scripted project check outcomes."""
from hashlib import sha256
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from scripts import ci, ci_explain, gem_resolver, isolated_tests, repair_rank, watch
from tests.gem_example import PURL, advisory, build
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_isolated_tests import IMAGE, _snapshot


pytestmark = pytest.mark.usefixtures("offline")
_APPLY = ("--verify-image", IMAGE, "--apply")


def files(root):
    return {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()}


@pytest.fixture
def checker(tmp_path, monkeypatch):
    ruby = tmp_path / ("ruby.exe" if os.name == "nt" else "ruby")
    ruby.write_bytes(b"synthetic ruby")
    ruby.chmod(0o700)
    state = SimpleNamespace(stages=[], calls=[], fail=0, hook=None, ruby=ruby)

    def verify(binary, roots, records):
        assert binary.binary == ruby and "rubygems" in records[0]
        state.calls.append((roots, {r["name"]: r["version"] for r in records}))
        return "4.1.0", "4.1.4"

    def invoke(command, **kwargs):
        assert command[:2] == ["fixture-docker", "run"] and IMAGE in command
        assert not kwargs["shell"] and "--pull=never" in command
        assert command[command.index("--network") + 1] == "none"
        stage = _snapshot(command)
        assert sorted(p.name for p in stage.iterdir()) == ["Gemfile", "Gemfile.lock"]
        state.stages.append(files(stage))
        if state.hook and len(state.stages) == 2:
            state.hook()
        return subprocess.CompletedProcess(command, int(len(state.stages) == state.fail))

    monkeypatch.setattr(gem_resolver, "verify", verify)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(subprocess, "run", invoke)
    return state


@pytest.fixture
def case(tmp_path, checker):
    return build(tmp_path, checker.ruby)


def scan(example, *options, name="out", expected=0):
    out = example.root / name
    code = ci.main([*example.args, *options, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == expected, summary
    if expected:
        assert not summary["applied"]
    return out, summary, read(out / "project-0001/proposal.json")


@pytest.mark.parametrize("layout", ["direct", "diamond", "both"])
@pytest.mark.parametrize("mode", ["preview", "check", "apply"])
def test_locked_patch_only_changes_the_declared_version_and_checksum(tmp_path, checker, layout, mode):
    example = build(tmp_path, checker.ruby, mode=layout, newline="\r\n")
    flags = {"preview": (), "check": _APPLY[:-1], "apply": _APPLY}[mode]
    before = files(example.app)
    candidate = {**before, "Gemfile.lock": example.updated}
    out, summary, proof = scan(example, *flags)
    assert proof["status"] == "proposed" and proof["strategy"] == "bundler_locked_patch"
    assert proof["verification"] == "verified_gem_archives" and proof["archive_verified"]
    assert proof["apply_eligible"] is (mode != "preview")
    assert proof["incoming_requirements"] == {"direct": 1, "diamond": 2, "both": 3}[layout]
    assert proof["packages_checked"] == proof["rescan"]["instances"] == (1 if layout == "direct" else 3)
    assert proof["rescan"]["removed"] == [{"purl": PURL, "advisory": "TEST-LEAF"}]
    assert proof["rescan"]["remaining"] == []
    assert proof["after_sha256"] == sha256(example.updated).hexdigest()
    assert proof["project_sha256"] == sha256(before["Gemfile"]).hexdigest()
    assert proof["manifest_sha256"] == summary["releases"]["bundler"]["sha256"]
    assert proof["previous_archive_sha256"] == example.digests["leaf", "1.2.0"]
    assert proof["candidate_archive_sha256"] == example.digests["leaf", "1.2.1"]
    assert summary["coverage"] == "partial" and summary["findings"] == 1
    assert summary["applied"] == (["Gemfile.lock"] if mode == "apply" else [])
    assert [r["leaf"] for _, r in checker.calls] == ["1.2.0", "1.2.1"] * {"preview": 1, "check": 2, "apply": 3}[mode]
    assert checker.stages == ([] if mode == "preview" else [before, candidate])
    assert files(example.app) == (candidate if mode == "apply" else before)
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Bundler" in page and "RubyGems 4.1.4" in page and "pkg:gem/leaf@1.2.1" in page
    assert read(out / "findings.json")[0]["reachability"]["is_reachable"] is None
    if mode == "apply":
        assert "bundler_lock" in json.dumps(ci_explain._packets(out, 1))
        write(out / "project-0001/open-risks.json", [])
        with pytest.raises(ValueError):
            ci_explain._packets(out, 1)
        _, fresh, rerun = scan(example, *flags, name="again")
        assert not fresh["findings"] and not fresh["applied"] and rerun["status"] == "no_findings"
    else:
        watch._load(out)
        codes, candidates, omitted, _ = repair_rank.collect([out], 3)
        assert codes == [0] and not omitted
        flags = candidates[0]["features"]
        assert flags["ecosystem"] == "bundler" and flags["transitive"] is (layout == "diamond")
        assert flags["before"] == flags["after"] == ("not_run" if mode == "preview" else "passed")
        packet = json.dumps(ci_explain._packets(out, 1))
        assert "bundler_lock" in packet and "incoming_requirements" in packet
        assert all(value not in packet for value in ("leaf", "Gemfile", "pkg:gem", proof["ruby_sha256"]))


@pytest.mark.parametrize("failure", [1, 2])
def test_bad_baseline_and_regression_are_distinct(case, checker, failure):
    before = files(case.app)
    checker.fail = failure
    out, summary, proof = scan(case, *_APPLY, expected=3)
    assert files(case.app) == before and len(checker.stages) == failure
    assert summary["verification"] == ("blocked" if failure == 1 else "failed")
    assert read(out / "verification.json")["reasons"] == ["before_failed" if failure == 1 else "after_failed"]
    assert proof["status"] == "blocked" and not proof["apply_eligible"]


@pytest.mark.parametrize("key", ["db", "ruby", "approved", "old", "new", "parent", "project"])
def test_revalidate_inputs_after_checks(case, checker, key):
    ids = {"old": ("leaf", "1.2.0"), "new": ("leaf", "1.2.1"), "parent": ("right", "1.0.0")}
    file = case.archives / (case.digests[ids[key]] + ".gem") if key in ids else getattr(case, key)
    checker.hook = lambda: file.write_bytes(file.read_bytes() + b" ")
    lock = case.lock.read_bytes()
    _, summary, proof = scan(case, *_APPLY, expected=3)
    assert case.lock.read_bytes() == lock and not proof["apply_eligible"]
    if key == "project":
        assert summary["verification"] == "blocked" and proof["reason"] == "gem_project_tests_blocked"
        assert summary["verification_reasons"] == ["unconfirmed_verification_inputs"]
    else:
        assert summary["verification"] == "passed" and proof["reason"] == "gem_inputs_changed"


@pytest.mark.parametrize("problem", ["parent", "new_dependencies", "pinned_root", "other_branch", "vulnerable",
                                      "checksum", "platform", "gemfile", "archive", "missing", "extra", "metadata"])
def test_rejected_candidate_keeps_the_original_finding(tmp_path, checker, problem):
    example = build(tmp_path, checker.ruby, mode="direct" if problem == "pinned_root" else "diamond",
                    constraint="= 1.2.0" if problem in ("parent", "pinned_root") else "~> 1.2",
                    candidate="1.3.0" if problem == "other_branch" else "1.2.1", changed=problem == "new_dependencies")
    if problem == "vulnerable":
        extra = advisory(ident="TEST-OTHER", fixed=None)
        extra["affected"][0]["versions"] = ["1.2.1"]
        write(example.db, [advisory(), extra])
    if problem == "checksum":
        original = example.digests["left", "1.0.0"].encode()
        example.lock.write_bytes(example.lock.read_bytes().replace(original, b"a" * 64))
    if problem == "platform":
        example.lock.write_bytes(example.lock.read_bytes().replace(b"  ruby\n", b"  ruby\n  x86_64-linux\n"))
    if problem == "gemfile":
        example.project.write_bytes(example.project.read_bytes() + b"gemspec\n")
    if problem == "archive":
        next(example.archives.iterdir()).write_bytes(b"bad")
    if problem == "missing":
        next(example.archives.iterdir()).unlink()
    if problem == "extra":
        (example.archives / "unknown.gem").write_bytes(b"bad")
    if problem == "metadata":
        example.approved.write_bytes(b"{}")
    before = files(example.app)
    out, summary, proof = scan(example, *_APPLY, expected=3)
    assert summary["findings"] == 1 and read(out / "findings.json")[0]["purl"] == PURL
    assert proof["status"] == "blocked" and not proof["apply_eligible"]
    assert not checker.stages and files(example.app) == before
    if problem in ("parent", "pinned_root"):
        assert proof["reason"] == "gem_parent_constraint"


@pytest.mark.parametrize("flags,expected", [(("--fail-on", "any"), 1), (("--require-complete",), 3)])
def test_policy_is_independent_of_patch(case, checker, flags, expected):
    before = files(case.app)
    _, _, proof = scan(case, *_APPLY, *flags, expected=expected)
    assert not proof["apply_eligible"] and files(case.app) == before and not checker.stages


@pytest.mark.parametrize("name", ["gems.rb", "gems.locked", ".bundle/config", "vendor/cache/leaf.gem"])
@pytest.mark.parametrize("late", [False, True])
def test_competing_selection_or_override_cannot_pass(case, checker, name, late):
    def introduce():
        file = case.app / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"fixture")

    if late:
        checker.hook = introduce
    else:
        introduce()
    before = case.lock.read_bytes()
    _, summary, proof = scan(case, *_APPLY, expected=3)
    assert case.lock.read_bytes() == before and not proof["apply_eligible"]
    assert proof["status"] == "blocked" and summary["findings"] == 1
    if not late:
        assert proof["reason"] == "gem_project_layout" and not checker.calls


@pytest.mark.parametrize("flag", ["--gem-archives", "--gem-releases", "--gem-ruby", "--offline", "--advisories"])
def test_complete_external_inputs_required(case, checker, flag):
    index = case.args.index(flag)
    del case.args[index:index + (1 if flag == "--offline" else 2)]
    with pytest.raises(SystemExit) as exc:
        scan(case)
    assert exc.value.code == 2 and not checker.calls


@pytest.mark.parametrize("flags", [["--apply"], ["--github-draft"], ["--omit-dev"], ["--base-root", "other"],
                                   ["--allow-npm"], ["--verify-python", "pytest"], ["--verify-node"],
                                   ["--gem-ruby", "other"], ["--gem-releases", "other"], ["--composer-php", "other"]])
def test_mixed_profiles_rejected(case, checker, flags):
    with pytest.raises(SystemExit) as exc:
        scan(case, *flags)
    assert exc.value.code == 2 and not checker.calls



@pytest.mark.parametrize("when", [1, 2, 3, 4, 5, 6])
def test_interpreter_is_pinned_across_all_native_resolutions(tmp_path, monkeypatch, when):
    ruby = tmp_path / ("ruby.exe" if os.name == "nt" else "ruby")
    ruby.write_bytes(b"fixture")
    ruby.chmod(0o700)
    example = build(tmp_path, ruby)
    original = files(example.app)
    calls = []
    real = gem_resolver.verify

    def invoke(command, **kwargs):
        if command[0] == "fixture-docker":
            return subprocess.CompletedProcess(command, 0)
        assert command[0] == str(ruby) and ruby.read_bytes() == b"fixture"
        rows = json.loads(kwargs["input"])["packages"]
        solved = sorted([[r["name"], r["version"]] for r in rows])
        write(kwargs["cwd"] / "result.json", ["4.1.0", "4.1.4", solved])
        calls.append(solved)
        return subprocess.CompletedProcess(command, 0)

    def verify(*args):
        result = real(*args)
        if len(calls) == when:
            ruby.write_bytes(b"changed")
        return result

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(subprocess, "run", invoke)
    monkeypatch.setattr(gem_resolver, "verify", verify)
    _, _, proof = scan(example, *_APPLY, expected=3)
    assert proof["status"] == "blocked" and not proof["apply_eligible"]
    assert files(example.app) == original and len(calls) == when


@pytest.mark.parametrize("damage", ["network", "missing_hash", "registry", "interpreter", "alias", "instances",
                                    "same", "runtime", "parents", "node"])
def test_rank_and_explain_reject_rehashed_contradictions(case, damage):
    out, summary, proposal = scan(case)
    directory = out / "project-0001"
    project = summary["projects"][0]
    if damage == "network":
        summary["advisories"] = {"source": "osv", "mode": "network"}
    elif damage == "missing_hash":
        project["manifest_sha256"] = proposal["project_sha256"] = None
    elif damage == "registry":
        summary["releases"]["bundler"]["source"] = "packagist"
    elif damage == "interpreter":
        proposal.pop("ruby_sha256")
    elif damage == "alias":
        for name in ("sbom.json", "proposed-sbom.json"):
            body = read(directory / name)
            body["components"][0]["name"] = "other"
            write(directory / name, body)
        project["sbom_sha256"] = sha256((directory / "sbom.json").read_bytes()).hexdigest()
    elif damage == "instances":
        proposal["rescan"]["instances"] = 2
    elif damage == "same":
        proposal["previous_archive_sha256"] = proposal["candidate_archive_sha256"]
    elif damage == "runtime":
        proposal["ruby_version"] = "04.1.0"
    elif damage == "parents":
        proposal["incoming_requirements"] = 1
    else:
        summary["node_version"] = "24.0.0"
    path = write(directory / "proposal.json", proposal)
    project["proposal_sha256"] = sha256(path.read_bytes()).hexdigest()
    repair_rank.record(out, summary)
    write(out / "summary.json", summary)
    for check in (lambda: repair_rank.collect([out], 1), lambda: ci_explain._packets(out, 1)):
        with pytest.raises(ValueError):
            check()
