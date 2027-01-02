"""Actual offline npm scanner outputs from authored lockfiles."""
import hashlib
import json

import pytest

from scripts import repair_assistant_npm as api
from tests.test_ci_npm import read, repo, scan, write


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def saved(repo):
    report, _ = scan(repo)
    return dict(report=report, report_sha256=pin(report / "summary.json"))


def test_projects(saved):
    assert api.projects(**saved) == [dict(project="project-0001", findings=1, inventory="complete")]
    with pytest.raises(ValueError):
        api.projects(**dict(saved, report_sha256="b" * 64))


@pytest.fixture
def case(saved):
    row, = read(saved["report"] / "findings.json")
    return dict(saved, component=row["component_refs"][-1], finding=row["cve"], project="project-0001")


def test_select(case):
    assert api.select(**case)["purl"].endswith("@1.0.0")
    with pytest.raises(ValueError, match="Ambiguous"):
        api.select(**dict(case, component=""))
    for field in ("component", "finding", "project"):
        with pytest.raises(ValueError):
            api.select(**dict(case, **{field: "other"}))


def test_provenance(case):
    view = api.provenance(**case)
    assert view["direct_dependency"] == view["parent"] == "node_modules/parent"
    assert len(view["path"]) == 2 and view["parent_call"] == view["affected_call"] == "unverified"
    assert view["scanner_status"] == "unsupported"
    path = case["report"] / "findings.json"
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError):
        api.provenance(**case)


def shared(repo, *, metadata=True):
    package = read(repo / "package.json")
    package["dependencies"] = {"parent": "^2", "second": "^2"}
    write(repo / "package.json", package)
    lock = read(repo / "package-lock.json")
    packages = lock["packages"]
    packages[""]["dependencies"] = package["dependencies"]
    del packages["node_modules/parent/node_modules/@example/lib"]
    packages["node_modules/second"] = dict(version="2.0.0", dependencies={"@example/lib": "^1"})
    write(repo / "package-lock.json", lock)
    if metadata:
        report, _ = scan(repo)
    else:
        from scripts import ci

        report = repo.parent / "out"
        assert ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "osv.json"),
                        "-o", str(report)]) == 0
    row, = read(report / "findings.json")
    return dict(report=report, report_sha256=pin(report / "summary.json"), project="project-0001",
                component=row["component_refs"][0], finding=row["cve"])


def test_alternatives(repo):
    view = api.provenance(**shared(repo))
    assert view["alternatives"] == [dict(child="node_modules/@example/lib", selected="node_modules/parent",
                                         others=["node_modules/second"], omitted=0)]
    assert not view["unresolved"]


def planner(case):
    from tests.test_protection_proposal import pair

    folder = case["report"]
    return pair(dict(report_sha256=case["report_sha256"], project=case["project"],
                     proposal_sha256=pin(folder / case["project"] / "proposal.json"),
                     lock_sha256=pin(folder.parent / "source/package-lock.json")))


def test_availability(case):
    assert api.availability(**case)["state"] == "published_hint"
    assert api.availability(**case, planner=planner(case))["state"] == "registry_metadata_candidate"
    with pytest.raises(ValueError):
        api.availability(**case, planner=(planner(case)[0], "b" * 64))


def test_no_version(repo):
    path = repo.parent / "osv.json"
    records = read(path)
    records[0]["affected"][0]["ranges"][0]["events"].pop()
    write(path, records)
    assert api.availability(**shared(repo, metadata=False))["state"] == "unknown"


def test_recommend(case):
    assert api.recommend(**case)["next_step"] == "verify_registry_release"
    step = api.recommend(**case, planner=planner(case))
    assert step["next_step"] == "review_lock_only" and not step["write_authorized"]


def test_parent_review(repo):
    assert api.recommend(**shared(repo, metadata=False))["next_step"] == "compare_parent_paths"


def test_copies(case):
    view = api.copies(**case)
    other, = view["other_affected"]
    assert other["component"] != case["component"] and view["independent_review"]
    reverse = api.copies(**dict(case, component=other["component"]))
    assert reverse["other_affected"][0]["component"] == case["component"]


def test_one_copy(repo):
    assert not api.copies(**shared(repo))["other_affected"]


def test_anonymous(case):
    raw = api.request(**case)
    assert len(raw) <= 4096
    for private in (case["component"], case["finding"], case["project"], "@example", "1.0.0", "node_modules"):
        assert private.encode() not in raw
    packet = json.loads(raw)["data"]
    assert not packet["includes_code"] and packet["evidence"][0]["value"]["instances"] == 2
    with pytest.raises(ValueError):
        api.request(**dict(case, report_sha256="b" * 64))


def test_rank(case):
    from unittest.mock import Mock

    callback = Mock(return_value=b'{"focus":"check_each_instance","evidence_ids":["e1","e2","e3"],"next_steps":[]}')
    args = dict(case, provider=callback)
    assert api.rank(**args)["advice"] == "unavailable"
    callback.assert_not_called()
    args["approved_sha256"] = hashlib.sha256(api.request(**case)).hexdigest()
    view = api.rank(**args)
    assert view["ranked"] == ["check_each_instance"]
    assert view["next_step"] == api.recommend(**case)["next_step"]
    callback.return_value = b'{"focus":"install","command":"run"}'
    assert api.rank(**args)["ranked"] == []


def test_card(case):
    view = api.card(**case)
    assert view["scanner"]["component"] == case["component"]
    assert view["update"]["state"] == "published_hint"
    assert view["optional_advice"] == [] and view["next_action"] == "Verify registry release"
    assert not view["change_authorized"] and "runtime exposure" in view["limits"]
    assert "secret" not in json.dumps(view)


def test_cli(case, capsys):
    from tests.test_protection_advice import snapshot

    before = snapshot(case["report"])
    args = [str(case[k]) for k in ("report", "report_sha256", "project", "component", "finding")]
    capsys.readouterr()
    assert api.main(args[:2]) == 0
    assert json.loads(capsys.readouterr().out)["projects"] == api.projects(
        report=case["report"], report_sha256=case["report_sha256"])
    assert api.main(args) == 0 and json.loads(capsys.readouterr().out) == api.card(**case)
    assert api.main(args + ["private"]) == 1 and "private" not in capsys.readouterr().out
    assert snapshot(case["report"]) == before


def test_multi_parent_scan(repo):
    case = shared(repo, metadata=False)
    view = api.card(**case)
    assert view["update"]["state"] == "published_hint" and view["update"]["hints"] == ["1.1.0"]
    assert view["dependency"]["alternatives"] and view["next_action"] == "Compare parent paths"
    bom = case["report"] / case["project"] / "sbom.json"
    bom.write_bytes(bom.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        api.card(**case)


def test_incomplete_scan(repo):
    lock = read(repo / "package-lock.json")
    lock["packages"]["node_modules/parent"]["dependencies"]["missing"] = "^1"
    write(repo / "package-lock.json", lock)
    case = shared(repo)
    view = api.card(**case)
    assert view["dependency"]["unresolved"] and view["next_action"] == "Collect dependency paths"
    assert not view["change_authorized"]


def test_no_key_and_malformed(repo):
    from tests.test_protection_advice import snapshot

    case = shared(repo, metadata=False)
    initial = snapshot(case["report"])
    baseline = api.card(**case)
    assert baseline["advice_status"] == "not_requested" and not baseline["optional_advice"]
    pin = hashlib.sha256(api.request(**case)).hexdigest()
    for raw in (b"private", b'{"focus":"install","risk":"closed"}', b'{"focus":1,"focus":2}', b"x" * 1025):
        view = api.card(**case, approved_sha256=pin, provider=lambda *_: raw)
        assert view == dict(baseline, advice_status="unavailable")
        assert view["risk"] == "open" and not view["change_authorized"]
    assert snapshot(case["report"]) == initial


def test_module_commands(tmp_path):
    import subprocess
    import sys

    with pytest.MonkeyPatch.context() as patch:
        case = shared(repo.__wrapped__(tmp_path, patch), metadata=False)
    args = [sys.executable, "-B", "-m", "scripts.repair_assistant_npm",
            str(case["report"]), case["report_sha256"]]
    result = subprocess.run(args, capture_output=True, timeout=30, check=True)
    assert json.loads(result.stdout)["projects"][0]["project"] == case["project"]
    result = subprocess.run(args + [case[k] for k in ("project", "component", "finding")],
                            capture_output=True, timeout=30, check=True)
    assert json.loads(result.stdout) == api.card(**case)


def test_cli_scan_and_inconsistent_hint(tmp_path):
    import subprocess
    import sys

    with pytest.MonkeyPatch.context() as patch:
        root = repo.__wrapped__(tmp_path, patch)
    report = tmp_path / "offline"
    subprocess.run([sys.executable, "-B", "-m", "scripts.ci", str(root), "--offline", "--advisories",
                    str(tmp_path / "osv.json"), "-o", str(report)], check=True, timeout=60, capture_output=True)
    row, = read(report / "findings.json")
    args = [sys.executable, "-B", "-m", "scripts.repair_assistant_npm", str(report),
            pin(report / "summary.json"), "project-0001", row["component_refs"][-1], row["cve"]]
    result = subprocess.run(args, check=True, capture_output=True, timeout=30)
    assert json.loads(result.stdout)["dependency"]["parent"] == "node_modules/parent"
    row["source_records"][0]["ranges"][0]["events"][-1]["fixed"] = "1.2.0"
    for folder in (report, report / "project-0001"):
        write(folder / "findings.json", [row])
    summary = read(report / "summary.json")
    write(report / "summary.json", dict(summary, findings_sha256=pin(report / "findings.json")))
    args[5] = pin(report / "summary.json")
    refused = subprocess.run(args, capture_output=True, timeout=30)
    assert refused.returncode == 1 and json.loads(refused.stdout)["status"] == "withheld"


def test_contradictory_plan(case):
    path = case["report"] / case["project"] / "proposal.json"
    original = read(path)
    for change in (dict(strategy="parent_upgrade"), dict(rescan=dict(original["rescan"], completeness="partial")),
                   dict(rescan=dict(original["rescan"], removed=[], remaining=original["rescan"]["removed"]))):
        write(path, dict(original, **change))
        with pytest.raises(ValueError):
            api.card(**case, planner=planner(case))
