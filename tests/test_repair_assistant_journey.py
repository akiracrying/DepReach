"""Offline npm operator decisions with synthetic, independently pinned evidence."""
import pytest

from scripts import repair_assistant_journey as api
from tests.test_protection_proposal import pair
from tests.test_repair_assistant_compare import case, comparison, receipts, repo, saved


def update(args):
    view = api.comparison.compare(**args)
    return pair(dict(schema="depreach.npm-update.v1", binding=api._binding(view),
                     original=view["original_purl"], candidate=view["candidate_purl"]))


def test_decision(comparison):
    view = api.decision(**comparison, update=update(comparison), evidence=receipts(comparison))
    assert (view["update"], view["tests"], view["rescan"]) == ("matched", "passed", "unaffected_in_snapshot")
    assert view["next_check"] == "review_remaining_copies" and not view["change_authorized"]
    bad = api.decision(**comparison, update=pair({}))
    assert bad["update"] == "unverified" and bad["tests"] == "not_run"


def test_contract(comparison):
    import json

    view = api.decision(**comparison)
    assert view == api.decision(**comparison)
    assert view["schema"] == "depreach.npm-review.v1"
    assert view["remaining"]["affected"] == len(view["affected_slots"]) == 1
    assert view["sources"] == [comparison[k]["report_sha256"] for k in ("before", "after")]
    text = json.dumps(view)
    for value in ("node_modules", "@example", "TEST-001", "project-0001", "private.invalid"):
        assert value not in text


def test_parents(repo, case):
    from tests.test_repair_assistant_compare import DIRECT, NESTED, installed, read, rescan

    parent = "node_modules/parent"
    change = dict(read(repo / "package-lock.json")["packages"][parent], version="2.0.1")
    after = rescan(repo, **{parent: change, NESTED: installed("1.1.0")})
    view = api.decision(before=case, after=after, show_parents=True)
    assert view["parents"]["local_names"] == ["parent"] and view["parents"]["partial"]
    assert "local_names" not in api.decision(before=case, after=after)["parents"]
    direct = dict(case, component="npm-instance:" + DIRECT)
    assert not api.decision(before=direct, after=after, show_parents=True)["parents"]["local_names"]


def test_ancestry(repo, case):
    from tests.test_repair_assistant_compare import DIRECT, read, rescan

    ref = dict(case, component="npm-instance:" + DIRECT)
    parent = "node_modules/parent"
    change = dict(read(repo / "package-lock.json")["packages"][parent], dependencies={})
    after = rescan(repo, **{parent: change})
    assert api.decision(before=ref, after=after)["ancestry"] == "same"
    assert api.decision(before=case, after=after)["ancestry"] == "incomplete"


def test_sibling_paths(repo, case):
    from tests.test_repair_assistant_compare import DIRECT, NESTED, installed, read, rescan

    parent = "node_modules/parent"
    change = dict(read(repo / "package-lock.json")["packages"][parent], dependencies={})
    args = dict(before=dict(case, component="npm-instance:" + DIRECT),
                after=rescan(repo, **{parent: change, DIRECT: installed("1.1.0"), NESTED: installed("1.1.0")}))
    record = dict(schema="depreach.wrapper-observation.v1", binding=api.decision(**args)["binding"],
                  expected="c" * 64, observed="c" * 64)
    result = api.decision(**args, update=update(args), evidence=receipts(args), wrapper=pair(record))
    assert result["remaining"]["unconfirmed"] == 1
    assert "verify_all_installations" in result["cleanup"]["pending"]
    assert result["cleanup"]["state"] == "retain"


def test_unchanged(comparison):
    from tests.test_repair_assistant_compare import DIRECT

    args = dict(comparison, before=dict(comparison["before"], component="npm-instance:" + DIRECT))
    assert api.decision(**args, update=update(args))["update"] == "unchanged"


def test_changed_ancestry(repo, case):
    from tests.test_repair_assistant_compare import DIRECT, NESTED, rescan

    after = rescan(repo, **{NESTED: None})
    direct = dict(case, component="npm-instance:" + DIRECT)
    view = api.decision(before=direct, after=after)
    assert view["ancestry"] == "changed" and view["next_check"] == "review_changed_ancestry"
    assert api.decision(before=case, after=after)["ancestry"] == "missing"


def test_recovery(comparison, tmp_path):
    from tests.test_protection_advice import snapshot

    files = snapshot(tmp_path)
    view = api.comparison.compare(**comparison)
    record = dict(schema="depreach.original-snapshot.v1", binding=api._binding(view), report=view["before"],
                  source="a" * 64, inventory=view["original_input"])
    args = dict(comparison, evidence=receipts(comparison, 1))
    assert api.decision(**args, snapshot=pair(record))["recovery"] == "recreate_original_in_disposable_copy_and_retest"
    record["source"] = "b" * 64
    assert api.decision(**args, snapshot=pair(record))["recovery"] == "obtain_verified_original_snapshot"
    assert snapshot(tmp_path) == files


def test_unsupported_adaptation(comparison):
    view = api.decision(**comparison, evidence=receipts(comparison, 1))
    assert view["adaptation"] == "unsupported_npm_wrapper" and not view["change_authorized"]


def test_catalog(tmp_path, monkeypatch, request):
    from tests.test_repair_assistant import approval, upgrade, permitted, failed, repo as python_repo

    root = python_repo.__wrapped__(tmp_path)
    original = failed.__wrapped__(root, tmp_path, monkeypatch, request)
    case = upgrade.__wrapped__(permitted.__wrapped__(original))
    catalog = approval.__wrapped__(original, case)
    result = api.adaptation(**case, approval=catalog)
    assert result["rule_sha256"] == original["rule_sha256"] and not result["change_authorized"]
    bad = dict(catalog, attempt_id="other")
    assert api.adaptation(**case, approval=bad)["status"] == "no_matching_approval"


def test_registry_outcomes(repo, case):
    from tests.test_repair_assistant_compare import rescan

    args = dict(before=case, after=rescan(repo))
    view = api.comparison.compare(**args)
    assert api.decision(**args)["availability"] == "published_hint"
    for status, step in (("registry_lookup_failed", "retry_registry_lookup"),
                         ("incompatible_candidate", "review_parent_constraints")):
        record = dict(schema="depreach.npm-availability.v1", binding=api._binding(view),
                      purl=view["candidate_purl"], outcome=status)
        assert api.decision(**args, registry=pair(record))["next_check"] == step
        assert api.decision(**args, registry=pair(dict(record, binding="other")))["availability"] == "unverified"


def test_control(repo):
    from tests.test_ci_npm import read, scan, write
    from tests.test_repair_assistant_npm import pin

    data = read(repo.parent / "osv.json")
    data[0]["affected"][0]["ranges"][0]["events"].pop()
    write(repo.parent / "osv.json", data)
    policy = repo.parent / "policy.json"
    write(policy, dict(schema_version=1, mitigations=[dict(
        purl="pkg:npm/%40example/lib@1.0.0", advisory="TEST-001", upstream="no_fix_available",
        owner="team", reference="https://example.org/control", review_by="2099-01-01", measures=["Review limits"])]))
    folders = [scan(repo, "--mitigations", str(policy), name=name)[0] for name in ("before", "after")]
    before, after = [dict(report=f, report_sha256=pin(f / "summary.json"), project="project-0001") for f in folders]
    before.update(component=read(folders[0] / "findings.json")[0]["component_refs"][0], finding="TEST-001")
    args = dict(before=before, after=after)
    view = api.decision(**args)
    assert view["availability"] == "host_attested_no_fix"
    row = dict(schema="depreach.npm-control.v1", binding=view["binding"], component=before["component"],
               finding=before["finding"], proposal_sha256="b" * 64, review_by="2099-01-01", decision="review_only")
    for change, state in (({}, "manual_review"), (dict(review_by="2000-01-01"), "expired"),
                          (dict(review_by="2099-01-02"), "withheld"), (dict(component="other"), "withheld"), (dict(decision="apply"), "withheld")):
        result = api.decision(**args, protection=pair(row | change))["protection"]
        assert result["status"] == state and not result["automatic_edit"]


def test_cleanup(repo, case):
    from tests.test_repair_assistant_compare import DIRECT, NESTED, installed, rescan

    args = dict(before=case, after=rescan(repo, **{NESTED: installed("1.1.0"), DIRECT: installed("1.1.0")}))
    record = dict(schema="depreach.wrapper-observation.v1", binding=api.decision(**args)["binding"],
                  expected="c" * 64, observed="c" * 64)
    proof = dict(update=update(args), evidence=receipts(args), wrapper=pair(record))
    clean = api.decision(**args, **proof)["cleanup"]
    assert clean["state"] == "review_inverse" and not clean["removal_authorized"]
    for change in (dict(wrapper=pair(dict(record, observed="a" * 64))), dict(evidence=None)):
        assert api.decision(**args, **(proof | change))["cleanup"]["state"] == "retain"


def test_cli(comparison, tmp_path, capsys):
    import json
    from tests.test_repair_assistant_npm import pin

    before, after = comparison["before"], comparison["after"]
    args = [str(before[k]) for k in ("report", "report_sha256", "project", "component", "finding")]
    args.extend(str(after[k]) for k in ("report", "report_sha256", "project"))
    packet = tmp_path / "host.json"
    raw, digest = update(comparison)
    packet.write_text(json.dumps(dict(schema="depreach.npm-inputs.v1", update=[raw.decode(), digest])))
    capsys.readouterr()
    assert api.main(args + [str(packet), pin(packet)]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["update"] == "matched" and "Risk remains open" in err
    assert "node_modules" not in out + err
    assert api.main(args + [str(packet), "a" * 64]) == 1
    assert not capsys.readouterr().out


def test_cli_scans(tmp_path):
    import json
    import subprocess
    import sys
    from tests.test_ci_npm import read, write, installed
    from tests.test_protection_advice import snapshot
    from tests.test_repair_assistant_compare import NESTED, pin

    with pytest.MonkeyPatch.context() as patch:
        root = repo.__wrapped__(tmp_path, patch)

    def scan(name):
        folder = tmp_path / name
        subprocess.run([sys.executable, "-B", "-m", "scripts.ci", str(root), "--offline", "--advisories",
                        str(tmp_path / "osv.json"), "-o", str(folder)], check=True, capture_output=True, timeout=60)
        return [str(folder), pin(folder / "summary.json"), "project-0001"]

    old = scan("original")
    finding, = read(tmp_path / "original/findings.json")
    base = [sys.executable, "-B", "-m", "scripts.repair_assistant_journey", *old]
    direct, nested = finding["component_refs"]
    path = root / "package-lock.json"
    lock = read(path)
    lock["packages"]["node_modules/parent"]["version"] = "2.0.1"
    write(path, lock)
    maintenance = scan("maintenance")
    lock["packages"][NESTED] = installed("1.1.0")
    write(path, lock)
    partial = scan("partial")
    initial = snapshot(tmp_path)
    for component, new, expected in ((direct, maintenance, "review_selected_dependency"),
                                     (nested, partial, "review_remaining_copies")):
        result = subprocess.run([*base, component, finding["cve"], *new], check=True,
                                capture_output=True, timeout=30)
        view = json.loads(result.stdout)
        assert view["next_check"] == expected and not view["change_authorized"]
    stale = subprocess.run([*base, nested, finding["cve"], partial[0], maintenance[1], partial[2]],
                           capture_output=True, timeout=30)
    assert stale.returncode == 1 and not stale.stdout
    assert snapshot(tmp_path) == initial
