"""Verify Yarn Classic CI behavior with offline fixtures and scripted project check outcomes."""
from hashlib import sha256
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from scripts import ci, ci_explain, yarn_resolver, isolated_tests, repair_rank, watch
from tests.yarn_fix_fixtures import PURL, advisory, build
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_isolated_tests import IMAGE, _snapshot


pytestmark = pytest.mark.usefixtures("offline")
_APPLY = ("--verify-image", IMAGE, "--apply")


def files(root):
    return {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()}


@pytest.fixture
def checker(tmp_path, monkeypatch):
    folder = tmp_path / "bin"
    folder.mkdir()
    node = folder / ("node.exe" if os.name == "nt" else "node")
    cli = folder / "cli.js"
    node.write_bytes(b"fixture node")
    cli.write_bytes(b"fixture Yarn")
    node.chmod(0o700)
    monkeypatch.setattr(yarn_resolver, "CLI_SHA256", sha256(cli.read_bytes()).hexdigest())
    state = SimpleNamespace(stages=[], calls=[], fail=0, hook=None, node=node, cli=cli)

    def verify(runtime, roots, records):
        assert runtime.confirm() == (node, cli)
        state.calls.append((roots, {r["name"]: r["version"] for r in records}))
        return {"yarn_version": "1.22.22", "node_version": "24.22.3"}

    def invoke(command, **kwargs):
        assert command[:2] == ["fixture-docker", "run"] and IMAGE in command
        assert not kwargs["shell"] and "--pull=never" in command
        assert command[command.index("--network") + 1] == "none"
        stage = _snapshot(command)
        assert sorted(p.name for p in stage.iterdir()) == ["package.json", "yarn.lock"]
        state.stages.append(files(stage))
        if state.hook and len(state.stages) == 2:
            state.hook()
        return subprocess.CompletedProcess(command, int(len(state.stages) == state.fail))

    monkeypatch.setattr(yarn_resolver, "verify", verify)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(subprocess, "run", invoke)
    return state


@pytest.fixture
def case(tmp_path, checker):
    return build(tmp_path, checker.node, checker.cli)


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
    example = build(tmp_path, checker.node, checker.cli, mode=layout, newline="\r\n")
    flags = {"preview": (), "check": _APPLY[:-1], "apply": _APPLY}[mode]
    before = files(example.app)
    candidate = {**before, "yarn.lock": example.updated}
    out, summary, proof = scan(example, *flags)
    assert proof["status"] == "proposed", proof
    assert proof["strategy"] == "yarn_locked_patch"
    assert proof["verification"] == "verified_yarn_archives" and proof["archive_verified"]
    assert proof["apply_eligible"] is (mode != "preview")
    assert proof["incoming_requirements"] == {"direct": 1, "diamond": 2, "both": 3}[layout]
    assert proof["packages_checked"] == proof["rescan"]["instances"] == (1 if layout == "direct" else 3)
    assert proof["rescan"]["removed"] == [{"purl": PURL, "advisory": "TEST-DEMO"}]
    assert proof["rescan"]["remaining"] == []
    assert proof["after_sha256"] == sha256(example.updated).hexdigest()
    assert proof["project_sha256"] == sha256(before["package.json"]).hexdigest()
    assert proof["manifest_sha256"] == summary["releases"]["yarn"]["sha256"]
    assert proof["previous_archive_sha256"] == example.digests["demo", "1.0.0"]
    assert proof["candidate_archive_sha256"] == example.digests["demo", "1.0.1"]
    assert summary["coverage"] == "complete_for_inputs" and summary["findings"] == 1
    assert summary["applied"] == (["yarn.lock"] if mode == "apply" else [])
    assert [r["demo"] for _, r in checker.calls] == ["1.0.0", "1.0.1"] * {"preview": 1, "check": 2, "apply": 3}[mode]
    assert checker.stages == ([] if mode == "preview" else [before, candidate])
    assert files(example.app) == (candidate if mode == "apply" else before)
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Yarn Classic" in page and "Yarn 1.22.22" in page and "pkg:npm/demo@1.0.1" in page
    assert read(out / "findings.json")[0]["reachability"]["is_reachable"] is None
    if mode == "apply":
        assert "yarn_lock" in json.dumps(ci_explain._packets(out, 1))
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
        assert flags["ecosystem"] == "yarn" and flags["transitive"] is (layout == "diamond")
        assert flags["before"] == flags["after"] == ("not_run" if mode == "preview" else "passed")
        packet = json.dumps(ci_explain._packets(out, 1))
        assert "yarn_lock" in packet and "incoming_requirements" in packet
        assert all(value not in packet for value in ("demo", "package.json", "pkg:npm", proof["node_sha256"]))


@pytest.mark.parametrize("failure", [1, 2])
def test_bad_baseline_and_regression_are_distinct(case, checker, failure):
    before = files(case.app)
    checker.fail = failure
    out, summary, proof = scan(case, *_APPLY, expected=3)
    assert files(case.app) == before and len(checker.stages) == failure
    assert summary["verification"] == ("blocked" if failure == 1 else "failed")
    assert read(out / "verification.json")["reasons"] == ["before_failed" if failure == 1 else "after_failed"]
    assert proof["status"] == "blocked" and not proof["apply_eligible"]


@pytest.mark.parametrize("key", ["db", "node", "cli", "approved", "old", "new", "parent", "project"])
def test_revalidate_inputs_after_checks(case, checker, key):
    ids = {"old": ("demo", "1.0.0"), "new": ("demo", "1.0.1"), "parent": ("right", "1.0.0")}
    file = case.archives / (case.digests[ids[key]] + ".tgz") if key in ids else getattr(case, key)
    checker.hook = lambda: file.write_bytes(file.read_bytes() + b" ")
    lock = case.lock.read_bytes()
    _, summary, proof = scan(case, *_APPLY, expected=3)
    assert case.lock.read_bytes() == lock and not proof["apply_eligible"]
    if key == "project":
        assert summary["verification"] == "blocked" and proof["reason"] == "yarn_project_tests_blocked"
        assert summary["verification_reasons"] == ["unconfirmed_verification_inputs"]
    else:
        assert summary["verification"] == "passed" and proof["reason"] == "yarn_inputs_changed"


@pytest.mark.parametrize("problem", ["parent", "new_dependencies", "pinned_root", "other_branch", "vulnerable",
                                      "checksum", "dev", "override", "archive", "missing", "extra", "metadata"])
def test_rejected_candidate_keeps_the_original_finding(tmp_path, checker, problem):
    example = build(tmp_path, checker.node, checker.cli, mode="direct" if problem == "pinned_root" else "diamond",
                    constraint="1.0.0" if problem in ("parent", "pinned_root") else "^1.0.0",
                    candidate="1.3.0" if problem == "other_branch" else "1.0.1", changed=problem == "new_dependencies")
    if problem == "vulnerable":
        extra = advisory(ident="TEST-OTHER", fixed=None)
        extra["affected"][0]["versions"] = ["1.0.1"]
        write(example.db, [advisory(), extra])
    if problem == "checksum":
        example.lock.write_bytes(example.lock.read_bytes().replace(b"sha512-", b"sha512-X", 1))
    if problem in ("dev", "override"):
        key = "devDependencies" if problem == "dev" else "resolutions"
        write(example.project, {**read(example.project), key: {"demo": "1.0.0"}})
    if problem == "archive":
        next(example.archives.iterdir()).write_bytes(b"bad")
    if problem == "missing":
        next(example.archives.iterdir()).unlink()
    if problem == "extra":
        (example.archives / "unknown.tgz").write_bytes(b"bad")
    if problem == "metadata":
        example.approved.write_bytes(b"{}")
    before = files(example.app)
    out, summary, proof = scan(example, *_APPLY, expected=3)
    assert summary["findings"] == 1 and read(out / "findings.json")[0]["purl"] == PURL
    assert proof["status"] == "blocked" and not proof["apply_eligible"]
    assert not checker.stages and files(example.app) == before
    if problem in ("parent", "pinned_root"):
        assert proof["reason"] == "yarn_parent_constraint"
        assert "yarn_parent_constraint" in json.dumps(ci_explain._packets(out, 1))


@pytest.mark.parametrize("policy", ["any", "high"])
def test_original_policy_stops_application_even_with_verified_patch(case, checker, policy):
    before = files(case.app)
    out, summary, proof = scan(case, *_APPLY, "--fail-on", policy, expected=1)
    assert summary["policy"]["triggered"] and not proof["apply_eligible"]
    assert files(case.app) == before and not checker.stages
    codes, candidates, _, _ = repair_rank.collect([out], 1)
    assert codes == [1] and candidates[0]["features"]["before"] == "not_run"


@pytest.mark.parametrize("name", [".yarnrc", ".yarnrc.yml", ".npmrc", ".yarn/plugins/foo.js", ".pnp.js",
                                  "pnpm-workspace.yaml", "binding.gyp", "bunfig.toml", ".NPMRC"])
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
        assert proof["reason"] == "yarn_project_layout" and not checker.calls


@pytest.mark.parametrize("name", ["package.json", "yarn.lock", ".yarnrc", ".yarnrc.yml", ".npmrc"])
@pytest.mark.parametrize("late", [False, True])
def test_parent_workspace_is_not_a_standalone_project(case, checker, name, late):
    def introduce():
        write(case.root / name, {"private": True, "workspaces": ["app"]})

    before = files(case.app)
    if late:
        checker.hook = introduce
    else:
        introduce()
    _, _, proof = scan(case, *_APPLY, expected=3)
    assert files(case.app) == before and not proof["apply_eligible"]
    assert proof["reason"] == ("yarn_inputs_changed" if late else "yarn_project_layout")
    if not late:
        assert not checker.calls


@pytest.mark.parametrize("name", ["package-lock.json", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json"])
def test_second_lock_cannot_select_an_update(case, checker, name):
    (case.app / name).write_bytes(b"fixture")
    before = files(case.app)
    out = case.root / "out"
    assert ci.main([*case.args, *_APPLY, "-o", str(out)]) == 4
    result = read(out / "summary.json")
    assert result["errors"] and not result["applied"] and not checker.calls
    assert files(case.app) == before and not (out / "project-0001/proposal.json").exists()


@pytest.mark.parametrize("fixed", [None, "1.0.1"])
def test_unfixed_risk_and_inventory_only_scans_remain_visible(case, checker, fixed):
    write(case.db, [advisory(fixed=fixed), advisory("right", fixed=None, ident="TEST-RIGHT")])
    out, summary, proof = scan(case, expected=0 if fixed else 3)
    assert summary["findings"] == 2 and not summary["applied"]
    assert len(read(out / "project-0001/open-risks.json")) == 2
    if fixed:
        assert proof["rescan"]["remaining"] == [{"advisory": "TEST-RIGHT", "purl": "pkg:npm/right@1.0.0"}]
        assert repair_rank.collect([out], 1)[1][0]["features"]["remaining"] == 1
    else:
        assert proof["status"] == "blocked" and not checker.calls
    ordinary = case.root / "ordinary"
    count = len(checker.calls)
    assert ci.main([str(case.app), "--offline", "--advisories", str(case.db), "-o", str(ordinary)]) == 0
    project, = read(ordinary / "summary.json")["projects"]
    assert project["update"] == "not_requested" and "proposal_sha256" not in project
    assert len(checker.calls) == count and len(ci_explain._packets(ordinary, 3)[1]) == 2


@pytest.mark.parametrize("flag", ["--yarn-archives", "--yarn-releases", "--yarn-node", "--yarn-cli", "--offline", "--advisories"])
def test_complete_external_inputs_required(case, checker, flag):
    index = case.args.index(flag)
    del case.args[index:index + (1 if flag == "--offline" else 2)]
    with pytest.raises(SystemExit) as exc:
        scan(case)
    assert exc.value.code == 2 and not checker.calls


@pytest.mark.parametrize("flags", [["--apply"], ["--github-draft"], ["--omit-dev"], ["--base-root", "other"],
                                   ["--allow-npm"], ["--verify-python", "pytest"], ["--verify-node"],
                                   ["--yarn-node", "other"], ["--yarn-releases", "other"], ["--yarn-cli", "other"],
                                   ["--npm-releases", "other"], ["--gem-ruby", "other"], ["--composer-php", "other"]])
def test_mixed_profiles_rejected(case, checker, flags):
    with pytest.raises(SystemExit) as exc:
        scan(case, *flags)
    assert exc.value.code == 2 and not checker.calls


@pytest.mark.parametrize("damage", ["network", "missing_hash", "registry", "interpreter", "alias", "instances",
                                    "same", "runtime", "parents", "node", "scope", "orphan",
                                    "new_parent", "conflict", "disconnected", "missing", "extra", "loop",
                                    "cli", "cli_version", "other_selector", "before", "after", "ref", "edge",
                                    "swapped", "order", "extra_key", "extra_action", "no_reasons", "risks",
                                    "same_tools", "same_candidate", "release_hash", "node_hash"])
def test_rank_and_explain_reject_rehashed_contradictions(case, damage):
    out, summary, proposal = scan(case)
    directory = out / "project-0001"
    project = summary["projects"][0]
    if damage == "network":
        summary["advisories"] = {"source": "osv", "mode": "network"}
    elif damage == "missing_hash":
        project["manifest_sha256"] = proposal["project_sha256"] = None
    elif damage == "registry":
        summary["releases"]["yarn"]["source"] = "packagist"
    elif damage == "interpreter":
        proposal.pop("node_sha256")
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
        proposal["node_version"] = "23.1.0"
    elif damage == "cli":
        proposal["yarn_cli_sha256"] = "0" * 64
    elif damage == "cli_version":
        proposal["yarn_version"] = "1.22.19"
    elif damage == "other_selector":
        proposal["yarn_graph"]["packages"]["left"]["demo"] = "~1.0.0"
    elif damage == "swapped":
        rows = proposal["yarn_graph"]["packages"]
        rows["left"], rows["right"] = rows["right"], rows["left"]
    elif damage == "order":
        for name in ("sbom.json", "proposed-sbom.json"):
            body = read(directory / name)
            body["components"].reverse()
            write(directory / name, body)
        project["sbom_sha256"] = sha256((directory / "sbom.json").read_bytes()).hexdigest()
    elif damage == "extra_key":
        proposal["transitive_resolution"] = "offline_pip"
    elif damage == "extra_action":
        proposal["actions"][0]["incoming_constraints"] = 0
    elif damage == "no_reasons":
        del proposal["actions"][0]["reasons"]
    elif damage == "risks":
        project["open_risks_sha256"] = sha256(write(directory / "open-risks.json", []).read_bytes()).hexdigest()
    elif damage == "same_tools":
        proposal["node_sha256"] = proposal["yarn_cli_sha256"]
    elif damage == "same_candidate":
        proposal["candidate_archive_sha256"] = proposal["project_sha256"]
    elif damage == "release_hash":
        proposal["candidate_archive_sha256"] = "e" * 64
    elif damage == "node_hash":
        proposal["node_sha256"] = "c" * 64
    elif damage in ("before", "after"):
        proposal[damage + "_sha256"] = "f" * 64
    elif damage in ("ref", "edge"):
        path = directory / "proposed-sbom.json"
        body = read(path)
        if damage == "ref":
            body["components"][-1]["bom-ref"] = "depreach:yarn:" + "1" * 64
        else:
            body["dependencies"].pop()
        write(path, body)
    elif damage == "parents":
        proposal["incoming_requirements"] = 1
    elif damage == "scope":
        proposal["yarn_graph"]["roots"]["demo"] = "^1.0.0"
        proposal["incoming_requirements"] += 1
    elif damage == "orphan":
        del proposal["yarn_graph"]["roots"]["left"]
    elif damage == "new_parent":
        proposal["yarn_graph"]["packages"]["left"]["other"] = "^1.0.0"
    elif damage == "conflict":
        proposal["yarn_graph"]["packages"]["right"]["demo"] = "1.0.0"
    elif damage == "disconnected":
        proposal["yarn_graph"]["packages"]["left"].clear()
        proposal["yarn_graph"]["packages"]["right"].clear()
    elif damage == "missing":
        del proposal["yarn_graph"]["packages"]["demo"]
    elif damage == "extra":
        proposal["yarn_graph"]["packages"]["extra"] = {}
    elif damage == "loop":
        proposal["yarn_graph"]["packages"]["demo"]["right"] = "^1.0.0"
    else:
        summary["node_version"] = "24.0.0"
    path = write(directory / "proposal.json", proposal)
    project["proposal_sha256"] = sha256(path.read_bytes()).hexdigest()
    repair_rank.record(out, summary)
    write(out / "summary.json", summary)
    for check in (lambda: repair_rank.collect([out], 1), lambda: ci_explain._packets(out, 1)):
        with pytest.raises(ValueError):
            check()
