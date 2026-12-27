"""Reproduce the original KEV and severity scope from two offline CI artifacts."""
from copy import deepcopy
from hashlib import sha256

import pytest
from packaging.markers import default_environment

from scripts import risk_comparison, risk_replay, watch
from scripts.fleet_sources import Budget, load_service
from tests.test_ci_risk import _OTHER, _epss, _kev, _project, _read, _scan, _watch, _write, repo


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _pair(repo, *, scenario="unchanged", expect=0, flags=("--new-only",)):
    root = repo.parent
    before = root / "baseline"
    if scenario == "empty":
        before.mkdir()
    else:
        _project(before, version="1.1.0" if scenario == "new" else "1.0.0", nested=scenario == "removed")
    _project(repo, nested=scenario == "added", version="1.1.0" if scenario == "resolved" else "1.0.0",
             wrapper="2.1.0" if scenario == "unrelated" else "2.0.0")
    if scenario == "unrelated":
        db = root / "osv.json"
        _write(db, [*_read(db), {"id": _OTHER, "affected": [
            {"package": {"name": "wrapper", "ecosystem": "npm"}, "versions": ["2.1.0"]}]}])
    return _scan(repo, "--kev", _kev(root), "--epss", _epss(root, compressed=True),
                 "--fail-on-kev", "--base-root", before, *flags, expect=expect)


@pytest.mark.parametrize("scenario,code", [
    ("unchanged", 0), ("added", 1), ("new", 1), ("removed", 0),
    ("unrelated", 0), ("empty", 3), ("resolved", 0),
])
def test_original_selection_uses_full_observations_and_two_base_files(repo, scenario, code):
    folder, summary = _pair(repo, scenario=scenario, expect=code)
    assert summary["risk_base_sha256"] == _digest(folder / "base/summary.json")
    assert summary["risk"]["triggered"] is (code == 1)
    assert summary["comparison"]["added_instances"] == int(scenario == "added")
    assert summary["comparison"]["removed_instances"] == int(scenario == "removed")
    assert summary["comparison"]["new"] == int(scenario in ("new", "unrelated"))
    assert summary["comparison"]["comparable"] is (scenario != "empty")
    snapshots = risk_replay.Snapshots(repo.parent / "kev.json", repo.parent / "scores.csv.gz", outside=(folder,))
    reads = []

    def checked(path):
        reads.append(path.relative_to(folder).as_posix())
        return watch._read(path)

    rows = _read(folder / "findings.json")
    original = deepcopy((summary, rows))
    risk_comparison.validate(folder, summary, rows, checked, snapshots=snapshots)
    assert reads == ["base/summary.json", "base/findings.json"]
    assert (summary, rows) == original
    assert watch._load(folder)[0]["summary"]["exit_code"] == code
    assert load_service(folder, "api", Budget())[0]["exit_code"] == code


@pytest.mark.parametrize("flags,code", [
    ((), 1), (("--fail-on", "any"), 1), (("--fail-on", "any", "--new-only"), 0),
])
def test_compare_every_finding_unless_explicitly_narrowed(repo, flags, code):
    folder, summary = _pair(repo, flags=flags, expect=code)
    assert summary["policy"]["triggered"] is (code == 1 and bool(flags))
    assert summary["risk"]["triggered"] is (code == 1)
    risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


@pytest.mark.parametrize("field", ["risk_base_sha256", "supply_base_sha256"])
def test_either_outer_digest_must_match_the_original_bytes(repo, field):
    folder, summary = _pair(repo)
    assert summary[field] == _digest(folder / "base/summary.json")
    summary[field] = "f" * 64
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


def test_legacy_comparison_still_rechecks_the_inner_digest(repo):
    folder, summary = _pair(repo)
    summary.pop("risk_base_sha256")
    summary.pop("supply_base_sha256")
    rows = _read(folder / "findings.json")
    risk_comparison.validate(folder, summary, rows, watch._read)
    findings = folder / "base/findings.json"
    findings.write_bytes(findings.read_bytes() + b" ")
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, rows, watch._read)


@pytest.fixture(scope="module")
def python_environment():
    # Windows may query host details through a subprocess before the offline guard.
    default_environment()


def test_python_comparison_requires_no_npm_artifacts(python_environment, repo):
    root = repo.parent
    before = root / "baseline"
    head = root / "python"
    for folder in (head, before):
        folder.mkdir()
        (folder / "requirements.txt").write_text("demo==1.0.0\n", encoding="utf-8")
    advisory, = _read(root / "osv.json")
    advisory["affected"] = [{"package": {"ecosystem": "PyPI", "name": "demo"}, "versions": ["1.0.0"]}]
    _write(root / "osv.json", [advisory])
    folder, summary = _scan(head, "--kev", _kev(root), "--fail-on-kev", "--new-only", "--base-root", before)
    assert "supply_base_sha256" not in summary
    assert summary["comparison"]["unchanged"] == 1
    assert not summary["risk"]["triggered"]
    risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


def test_copies_in_baseline_must_fit_the_inventory(repo):
    folder, summary = _pair(repo, scenario="removed")
    base = folder / "base/summary.json"
    original = _read(base)
    project, = original["projects"]
    assert project["instances"] == len(project["packages"]) + 1
    project["instances"] -= 1
    _write(base, original)
    summary["supply_base_sha256"] = summary["risk_base_sha256"] = _digest(base)
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


@pytest.mark.parametrize("mutate", [
    lambda s: s.update(comparison={}),
    lambda s: s.update(risk_base_sha256="0" * 64),
    lambda s: s.update(inventory_reused=True),
    lambda s: s.update(errors=[{"stage": "scan"}]),
    lambda s: s.update(schema_version=True),
    lambda s: s.update(scope="untrusted"),
    lambda s: s.update(include_dev=1),
    lambda s: s.update(target_os="other"),
    lambda s: s.update(excluded_directories=[]),
    lambda s: s.update(project_directory="other"),
    lambda s: s.update(versions_checked=3),
    lambda s: s.update(projects_scanned=True),
    lambda s: s.update(findings=True),
    lambda s: s.update(status="observed", exit_code=0),
    lambda s: s.update(coverage="partial"),
    lambda s: s["advisories"].update(sha256="0" * 64),
    lambda s: s["projects"][0].update(findings=True),
    lambda s: s["projects"][0].update(instances=True),
    lambda s: s["projects"][0].update(versions_checked=True),
    lambda s: s["projects"][0].update(packages=[]),
    lambda s: s["projects"][0].update(status="failed"),
    lambda s: s["policy"].update(fail_on="high"),
    lambda s: s["policy"].update(new_only=False),
    lambda s: s["policy"].update(require_complete=True),
    lambda s: s["policy"].update(triggered=True),
    lambda s: s["risk"].update(fail_on_kev=False),
    lambda s: s["risk"].update(triggered=False),
    lambda s: s["risk"].update(max_age_days=8),
    lambda s: s["risk"]["sources"]["kev"].update(sha256="a" * 64),
    lambda s: s["risk"]["sources"]["epss"].update(records=3),
])
def test_resealed_baseline_cannot_change_comparison_inputs(repo, mutate):
    folder, summary = _pair(repo)
    base = folder / "base/summary.json"
    original = _read(base)
    mutate(original)
    _write(base, original)
    summary["supply_base_sha256"] = summary["risk_base_sha256"] = _digest(base)
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


@pytest.mark.parametrize("mutate", [
    lambda row: row["risk"]["epss"].update(max_probability=0.88),
    lambda row: row["risk"]["kev"]["matches"][0].update(date_added="2000-01-01"),
    lambda row: row.update(component_refs=[]),
    lambda row: row.update(component_refs=["npm-instance:other"]),
    lambda row: row["installation_paths"][0].update(input_sha256="b" * 64),
    lambda row: row["installation_paths"][0].update(scope="other"),
    lambda row: row["installation_paths"][0].update(lockfile="npm-shrinkwrap.json"),
    lambda row: row["installation_paths"][0].update(tree_complete=False),
    lambda row: row["installation_paths"][0]["steps"][0].update(to="nested/node_modules/demo"),
    lambda row: row["installation_paths"][0]["steps"][0].update(purl="pkg:npm/wrapper@2.0.0"),
    lambda row: row.update(fingerprint="a" * 64),
    lambda row: row.update(severity="invalid"),
    lambda row: row.update(manifest="missing"),
    lambda row: row.update(purl="pkg:npm/unlisted@1.2.3"),
])
def test_resealed_baseline_observations_must_agree_across_both_runs(repo, mutate):
    folder, summary = _pair(repo)
    base = folder / "base/summary.json"
    findings = folder / "base/findings.json"
    row, = _read(findings)
    mutate(row)
    _write(findings, [row])
    _write(base, dict(_read(base), findings_sha256=_digest(findings)))
    summary["supply_base_sha256"] = summary["risk_base_sha256"] = _digest(base)
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


@pytest.mark.parametrize("mutate", [
    lambda s: s["comparison"].update(comparable=1),
    lambda s: s["comparison"].update(added_instances=True),
    lambda s: s["comparison"].update(added_instances=0),
    lambda s: s["comparison"].pop("removed_instances"),
    lambda s: s["comparison"].update(extra=1),
    lambda s: s["risk"].update(triggered=False),
    lambda s: s["policy"].update(triggered=True),
    lambda s: s.update(exit_code=3, status="incomplete"),
])
def test_saved_comparison_cannot_override_the_reproduced_gate(repo, mutate):
    folder, summary = _pair(repo, scenario="added", expect=1)
    mutate(summary)
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, _read(folder / "findings.json"), watch._read)


@pytest.mark.parametrize("flags", [(), ("--new-only",)])
def test_without_risk_no_baseline_reads_are_required(repo, flags):
    _project(repo.parent / "base")
    folder, summary = _scan(repo, "--base-root", repo.parent / "base", *flags)
    assert "risk_base_sha256" not in summary
    rows = _read(folder / "findings.json")
    risk_comparison.validate(folder, summary, rows, pytest.fail)
    summary["risk_base_sha256"] = _digest(folder / "base/summary.json")
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, rows, pytest.fail)


def test_baseline_may_be_inspected_as_an_independent_run(repo):
    folder, _ = _pair(repo)
    base = folder / "base"
    summary = _read(base / "summary.json")
    rows = _read(base / "findings.json")
    assert summary["policy"]["new_only"] and summary["risk"]["triggered"]
    risk_comparison.validate(base, summary, rows, pytest.fail)
    summary["risk_base_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        risk_comparison.validate(base, summary, rows, pytest.fail)


@pytest.mark.parametrize("copy_path", [False, True])
def test_forged_copy_cannot_hide_a_new_kev_installation(repo, copy_path):
    folder, summary = _pair(repo, scenario="added", expect=1)
    base = folder / "base/summary.json"
    findings = folder / "base/findings.json"
    original = _read(base)
    project, = original["projects"]
    before, = _read(findings)
    after, = _read(folder / "findings.json")
    # Copy either the wrong root path or a real head path. The latter
    # contradicts the wrapper's saved dependency on the hoisted copy.
    project["instances"] += 1
    before["component_refs"] = after["component_refs"]
    extra = deepcopy(after["installation_paths"][1] if copy_path else before["installation_paths"][0])
    extra.update(component_ref=before["component_refs"][1], input_sha256=project["input_sha256"])
    before["installation_paths"].append(extra)
    _write(findings, [before])
    _write(base, dict(original, findings_sha256=_digest(findings)))
    summary["supply_base_sha256"] = summary["risk_base_sha256"] = _digest(base)
    summary["comparison"]["added_instances"] = 0
    summary["risk"]["triggered"] = False
    summary.update(status="observed", exit_code=0)
    _write(folder / "summary.json", summary)
    with pytest.raises(ValueError):
        watch._load(folder)
    with pytest.raises(ValueError):
        load_service(folder, "api", Budget())


@pytest.mark.parametrize("limit", ["MAX_PATH_DEPTH", "MAX_ALTERNATE_PARENTS"])
def test_truncated_paths_preserve_real_installation_counts(repo, monkeypatch, limit):
    monkeypatch.setattr("scripts.npm_paths." + limit, 0)
    folder, summary = _pair(repo, scenario="added", expect=1)
    rows = _read(folder / "findings.json")
    assert _read(folder / "base/findings.json")[0]["installation_paths"][0]["truncated"]
    risk_comparison.validate(folder, summary, rows, watch._read)


@pytest.mark.parametrize("mutate", [
    lambda s: s["policy"].update(fail_on="any", triggered=True),
    lambda s: s["policy"].update(new_only=1),
    lambda s: s["policy"].update(triggered=True),
    lambda s: s.update(status="scanned"),
    lambda s: s.update(status="incomplete", exit_code=3),
    lambda s: s.update(inventory_reused=True, unconfirmed=[]),
    lambda s: s.update(inventory_reused=True, unconfirmed=[], status="policy_failed", exit_code=1),
])
def test_standalone_ci_reproduces_the_original_gate(repo, mutate):
    folder, summary = _scan(repo, "--kev", _kev(repo.parent))
    rows = _read(folder / "findings.json")
    risk_comparison.validate(folder, summary, rows, pytest.fail)
    mutate(summary)
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, rows, pytest.fail)


def test_standalone_kev_failure_cannot_be_relabelled_incomplete(repo):
    folder, summary = _scan(repo, "--kev", _kev(repo.parent), "--fail-on-kev", expect=1)
    summary.update(status="incomplete", exit_code=3)
    with pytest.raises(ValueError):
        risk_comparison.validate(folder, summary, _read(folder / "findings.json"), pytest.fail)


@pytest.mark.parametrize("added", [False, True])
def test_real_watch_uses_event_policy_instead_of_ci_severity(repo, added):
    kev = _kev(repo.parent)
    folder, _ = _scan(repo, "--kev", kev, "--fail-on-kev", expect=1)
    if added:
        db = repo.parent / "osv.json"
        _write(db, [*_read(db), {"id": _OTHER, "affected": [
            {"package": {"name": "wrapper", "ecosystem": "npm"}, "versions": ["2.0.0"]}]}])
    recheck, _ = _watch(folder, "recheck", "--kev", kev, "--fail-on-event", "any", expect=int(added))
    summary = _read(recheck / "summary.json")
    assert summary["inventory_reused"] and bool(summary["event_policy"]["matched"]) is added
    risk_comparison.validate(recheck, summary, _read(recheck / "findings.json"), pytest.fail)
