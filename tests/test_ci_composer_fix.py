"""Exercise the Composer update gate with local archives and simulated project checks."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from scripts import ci, ci_explain, composer_resolver, isolated_tests, watch
from scripts.composer_contract import digest
from tests.composer_example import build, advisory, LEAF, PURL, TARGET, package, add_release
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_isolated_tests import IMAGE, _snapshot


pytestmark = pytest.mark.usefixtures("offline")
_APPLY = ("--verify-image", IMAGE, "--apply")


def _files(path):
    return {f.name: f.read_bytes() for f in path.iterdir() if f.is_file()}


@pytest.fixture
def checker(tmp_path, monkeypatch):
    php, phar = tmp_path / "php", tmp_path / "composer.phar"
    php.write_bytes(b"synthetic PHP")
    phar.write_bytes(b"synthetic PHAR")
    state = SimpleNamespace(stages=[], calls=[], fail=0, hook=None, php=php, phar=phar)

    def verify(binary, tool, root, records):
        assert (binary, tool) == (php, phar)
        assert root.keys() == {"require", "require-dev"}
        assert all(r.keys() == {"name", "version", "scope", "require"} for r in records)
        state.calls.append(records)

    def invoke(command, **kwargs):
        assert command[:2] == ["fixture-docker", "run"] and IMAGE in command
        assert not kwargs["shell"] and "--pull=never" in command
        assert command[command.index("--network") + 1] == "none"
        stage = _snapshot(command)
        assert sorted(p.name for p in stage.iterdir()) == ["composer.json", "composer.lock"]
        state.stages.append(_files(stage))
        if state.hook and len(state.stages) == 2:
            state.hook()
        return subprocess.CompletedProcess(command, int(len(state.stages) == state.fail))

    monkeypatch.setattr(composer_resolver, "verify", verify)
    monkeypatch.setattr(composer_resolver, "PHAR_SHA256", digest(phar.read_bytes()))
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", invoke)
    return state


@pytest.fixture
def case(tmp_path, checker):
    return build(tmp_path, checker.php, checker.phar, mode="both", child=True)


def _scan(example, *flags, name="report", expected=0):
    out = example.root / name
    result = ci.main([*example.args, *flags, "-o", str(out)])
    summary = read(out / "summary.json")
    assert result == summary["exit_code"] == expected, summary
    if expected:
        assert not summary["applied"]
    return out, summary


def _proposal(out):
    return read(out / "project-0001/proposal.json")


@pytest.mark.parametrize("layout", ["direct", "transitive", "diamond", "both", "dev"])
@pytest.mark.parametrize("mode", ["preview", "verify", "apply"])
def test_verify_every_selected_package_and_keep_the_original_gate(tmp_path, checker, layout, mode):
    example = build(tmp_path, checker.php, checker.phar, mode=layout, child=True, prefix="v", kind="ECOSYSTEM")
    before = _files(example.app)
    flags = {"preview": (), "verify": _APPLY[:-1], "apply": _APPLY}
    out, summary = _scan(example, *flags[mode])
    proposal = _proposal(out)
    assert summary["findings"] == 1 and summary["coverage"] == "partial"
    assert summary["projects"][0]["update"] == "proposed" and proposal["archive_verified"]
    assert summary["releases"]["composer"]["sha256"] == digest(example.approved.read_bytes())
    assert proposal["incoming_requirements"] == 1 + (layout in {"both", "diamond"})
    assert proposal["packages_checked"] == 2 + (layout != "direct") + (layout in {"both", "diamond"})
    assert proposal["rescan"]["removed"] == [{"purl": PURL, "advisory": "TEST-CODEC"}]
    assert not proposal["rescan"]["remaining"] and proposal["rescan"]["status"] == "passed"
    assert proposal["rescan"]["versions_checked"] == proposal["packages_checked"]
    assert proposal["apply_eligible"] is (mode != "preview")
    assert [next(r["version"] for r in records if r["name"] == LEAF) for records in checker.calls[:2]] == [
        "1.2.3", "1.2.4"]
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Composer · Verified SHA-256 archives" in page and "Packagist" in page
    assert not any(str(example.archives).encode() in data for data in _files(out).values())
    if mode == "preview":
        assert not checker.stages and not (out / "verification.json").exists()
    else:
        original, candidate = checker.stages
        assert original == before and candidate["composer.json"] == original["composer.json"]
        expected = read(example.approved)["packages"][-1]["package"]
        old = json.loads(original["composer.lock"])
        section = "packages-dev" if layout == "dev" else "packages"
        index = 0 if layout == "direct" else 2 if layout == "diamond" else 1
        old[section][index] = expected
        assert json.loads(candidate["composer.lock"]) == old
        assert proposal["after_sha256"] == digest(candidate["composer.lock"])
    if mode == "apply":
        assert summary["applied"] == ["composer.lock"] and _files(example.app) == candidate
        repeated, report = _scan(example, *_APPLY, name="again")
        assert report["projects"][0]["update"] == "no_findings"
        assert not read(repeated / "findings.json") and not report["applied"] and len(checker.stages) == 2
    else:
        assert _files(example.app) == before


@pytest.mark.parametrize("failure", [1, 2])
def test_failed_baseline_or_regression_never_writes(case, checker, failure):
    checker.fail = failure
    before = _files(case.app)
    out, summary = _scan(case, *_APPLY, expected=3)
    assert _files(case.app) == before and len(checker.stages) == failure
    assert summary["verification"] == ("blocked" if failure == 1 else "failed")
    assert read(out / "verification.json")["reasons"] == ["before_failed" if failure == 1 else "after_failed"]
    assert _proposal(out)["status"] == "blocked" and not _proposal(out)["apply_eligible"]


@pytest.mark.parametrize("layout", ["direct", "diamond", "both"])
def test_one_exact_requirement_blocks_patch(tmp_path, checker, layout):
    example = build(tmp_path, checker.php, checker.phar, mode=layout, constraint="1.2.3")
    before = _files(example.app)
    out, _ = _scan(example, *_APPLY, expected=3)
    assert _proposal(out)["reason"] == "composer_parent_constraint"
    assert _files(example.app) == before and not checker.stages


def test_unknown_fix_stays_open(case, checker):
    write(case.db, [advisory(fixed=None)])
    before = _files(case.app)
    out, summary = _scan(case, *_APPLY, expected=3)
    assert _proposal(out)["reason"] == "no_version_evidence"
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["purl"] == PURL and risk["fix_status"] == "unknown"
    assert _files(case.app) == before and not checker.stages and summary["findings"] == 1


def test_preserve_other_unfixed_package_and_recheck_original(case, checker):
    write(case.db, [advisory(), advisory("example/bridge", fixed=None, ident="TEST-BRIDGE")])
    out, summary = _scan(case, *_APPLY)
    assert summary["findings"] == 2
    rescan = _proposal(out)["rescan"]
    assert rescan["remaining"] == [{"advisory": "TEST-BRIDGE", "purl": "pkg:composer/example/bridge@2.0.0"}]
    assert rescan["removed"] == [{"advisory": "TEST-CODEC", "purl": PURL}]
    fresh = case.root / "watch"
    assert watch.main([str(out), "--offline", "--advisories", str(case.db), "-o", str(fresh)]) == 0
    assert read(fresh / "summary.json")["findings"] == 2 and not list(fresh.rglob("proposal.json"))
    assert not read(fresh / "watch.json")["events"]


@pytest.mark.parametrize("value", ["1.2.4", "v1.2.4", "1.2.4.0", "1.2.4-beta"])
def test_affected_or_unresolved_candidate_never_passes(case, checker, value):
    later = advisory(ident="TEST-LATER", fixed=None)
    later["affected"][0]["versions"] = [value]
    write(case.db, [advisory(), later])
    before = _files(case.app)
    out, _ = _scan(case, *_APPLY, expected=3)
    assert _proposal(out)["reason"] in {"candidate_has_findings", "composer_incomplete_inputs"}
    assert _files(case.app) == before and not checker.stages


@pytest.mark.parametrize("flags,expected", [(("--fail-on", "any"), 1), (("--require-complete",), 3)])
def test_partial_or_finding_gate_is_never_overridden(case, checker, flags, expected):
    before = _files(case.app)
    out, _ = _scan(case, *_APPLY, *flags, expected=expected)
    assert not _proposal(out)["apply_eligible"] and _files(case.app) == before and not checker.stages


@pytest.mark.parametrize("path", ["approved", "php", "phar", "db", "archive"])
def test_external_inputs_changed_after_checks(case, checker, path):
    file = next(case.archives.iterdir()) if path == "archive" else getattr(case, path)
    checker.hook = lambda: file.write_bytes(file.read_bytes() + b" ")
    before = _files(case.app)
    out, _ = _scan(case, *_APPLY, expected=3)
    assert not _proposal(out)["apply_eligible"] and _files(case.app) == before


@pytest.mark.parametrize("flag", [
    "--composer-archives", "--composer-releases", "--composer-php", "--composer-phar", "--offline", "--advisories",
])
def test_update_requires_all_external_inputs(case, checker, flag):
    idx = case.args.index(flag)
    del case.args[idx:idx + (1 if flag == "--offline" else 2)]
    with pytest.raises(SystemExit) as exc:
        _scan(case)
    assert exc.value.code == 2 and not checker.calls


@pytest.mark.parametrize("flags", [["--apply"], ["--github-draft"], ["--omit-dev"], ["--base-root", "other"],
                                   ["--allow-npm"], ["--allow-cargo"], ["--allow-pypi"], ["--verify-python", "pytest"],
                                   ["--verify-node"], ["--composer-php", "other"]])
def test_conflicting_options_rejected(case, checker, flags):
    with pytest.raises(SystemExit) as exc:
        _scan(case, *flags)
    assert exc.value.code == 2 and not checker.stages


@pytest.mark.parametrize("kind", ["archive", "manifest", "unlisted", "missing"])
def test_failed_release_check_preserves_inventory_and_original_findings(case, checker, kind):
    if kind == "archive":
        next(case.archives.iterdir()).write_bytes(b"bad release")
    elif kind == "manifest":
        case.approved.write_bytes(b"not valid")
    elif kind == "unlisted":
        (case.archives / "private.zip").write_bytes(b"private")
    else:
        next(case.archives.iterdir()).unlink()
    before = _files(case.app)
    out, summary = _scan(case, *_APPLY, expected=3)
    assert summary["releases"]["composer"] == {"source": "packagist", "mode": "disabled"}
    assert summary["findings"] == 1 and read(out / "findings.json")[0]["purl"] == PURL
    assert _proposal(out)["reason"] in {"composer_invalid_manifest", "composer_unsafe_feed",
                                        "composer_package_hash_mismatch", "composer_package_missing"}
    assert _files(case.app) == before and not checker.calls and not checker.stages


def test_candidate_must_preserve_child_constraints_even_if_version_still_fits(case, checker):
    feed = read(case.approved)
    old = feed["packages"].pop()
    (case.archives / (old["sha256"] + ".zip")).unlink()
    feed["packages"].append(add_release(case.archives, package(LEAF, TARGET, {"example/utility": "3.*"})))
    write(case.approved, feed)
    before = _files(case.app)
    out, _ = _scan(case, *_APPLY, expected=3)
    assert _proposal(out)["reason"] == "composer_requirements_changed"
    assert _files(case.app) == before and not checker.stages and not checker.calls


@pytest.mark.parametrize("change", ["apply_eligible", "after_sha256", "packages_checked", "incoming_requirements",
                                    "target_purl", "inventory", "project_sha256", "removed", "remaining", "verification"])
def test_modified_proposals_cannot_supply_composer_facts(case, checker, change):
    out, _ = _scan(case, *_APPLY[:-1])
    assert ci_explain._packets(out, 1)[1]
    path = out / "project-0001/proposal.json"
    proof = read(path)
    if change == "verification":
        checks = read(out / "verification.json")
        checks["before"]["status"] = "failed"
        write(out / "verification.json", checks)
    elif change == "inventory":
        inventory = read(path.with_name("proposed-sbom.json"))
        inventory["dependencies"] = []
        write(path.with_name("proposed-sbom.json"), inventory)
    elif change == "removed":
        proof["rescan"]["removed"] = []
    elif change == "remaining":
        proof["rescan"]["remaining"] = proof["rescan"]["removed"]
    elif change == "target_purl":
        proof["actions"][0]["target_purl"] = PURL
    else:
        proof[change] = False if change == "apply_eligible" else 128 if change.endswith(("checked", "requirements")) else "a" * 64
    write(path, proof)
    with pytest.raises(ValueError):
        ci_explain._packets(out, 1)
    summary = read(out / "summary.json")
    summary["projects"][0]["proposal_sha256"] = digest(path.read_bytes())
    write(out / "summary.json", summary)
    with pytest.raises(ValueError):
        ci_explain._packets(out, 1)


def test_redacted_explanation_is_bound_to_original_findings(case, checker):
    out, _ = _scan(case)
    before = _files(out)
    code, packets, omitted = ci_explain._packets(out, 10)
    assert code == 0 and not omitted and len(packets) == 1
    packet = packets[0][2]
    facts = {item["kind"]: item["value"] for item in packet["evidence"]}
    assert facts["composer_lock"] == {"incoming_requirements": 2, "installed_packages": 4,
                                      "both_graphs_resolved": True, "requirements_changed": False}
    assert not facts["proposal"]["eligible_for_staging"]
    assert not packet["includes_code"] and _files(out) == before
    serialized = json.dumps(packet)
    assert all(value not in serialized for value in ("example", "TEST-CODEC", ".zip", ".lock", "github.com"))
    path = out / "project-0001/plan.json"
    plan = read(path)
    plan["actions"][0]["candidate_version"] = "1.2.9"
    write(path, plan)
    with pytest.raises(ValueError, match="plan and findings disagree"):
        ci_explain._packets(out, 10)


@pytest.mark.parametrize("field,value", [
    ("name", "EXAMPLE/App"), ("autoload", False), ("bin", True), ("authors", "invalid"),
    ("authors", [{"name": "Author", "role": 42}]), ("$schema", []), ("_comment", {}),
])
def test_root_fields_omitted_from_solver_must_still_be_consistent(case, checker, field, value):
    from scripts.composer_graph import _content_hash
    root = read(case.project)
    root[field] = value
    write(case.project, root)
    lock = read(case.lock)
    lock["content-hash"] = _content_hash(root)
    write(case.lock, lock)
    before = _files(case.app)
    out, _ = _scan(case, *_APPLY, expected=3)
    assert _proposal(out)["status"] == "blocked"
    assert _files(case.app) == before and not checker.stages and not checker.calls
