"""Combine genuine offline CI and watch reports via the public command dispatcher."""
import hashlib
import re
import sys

import pytest

import depreach
from scripts import ci, watch
from tests.test_ci import read, write
from tests.test_ci_risk import _ALIAS, _dist, _epss, _kev, _project
from tests.test_watch_events import _policy


_PURL = "pkg:npm/demo@1.0.0"
_OTHER = "pkg:npm/demo@1.0.1"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    if sys.platform == "win32":
        # Avoid CPython's optional shell probe when packaging evaluates markers.
        info = sys.getwindowsversion()
        version = f"{info.major}.{info.minor}.{info.build}"
        monkeypatch.setattr("platform.win32_ver", lambda: (str(info.major), version, info.service_pack, ""))

    def forbidden(*args, **kwargs):
        pytest.fail("A fleet view must not contact a provider or execute a project")

    for path in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, forbidden)


@pytest.fixture
def reports(tmp_path):
    root = tmp_path / "private-reports"
    root.mkdir()
    return root


def _record(level="HIGH", identifier="TEST-1"):
    return {"id": identifier, "aliases": [_ALIAS] if identifier == "TEST-1" else [],
            "database_specific": {"severity": level}, "summary": "<private-description>",
            "references": [{"type": "WEB", "url": "https://private-reference.invalid/details"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}


def _ci(folder, records, *, version="1.0.0", nested=False, multiple=False, flags=(), expected=0):
    inputs = folder.parent.parent / ("private-checkout-" + folder.name)
    inputs.mkdir()
    for name in (("app", "jobs") if multiple else (".",)):
        _project(inputs / name, version=version, nested=nested)
    db = write(inputs.with_suffix(".json"), records)
    code = ci.main([str(inputs), "--offline", "--advisories", str(db), *flags, "-o", str(folder)])
    assert code == read(folder / "summary.json")["exit_code"] == expected
    inputs.rename(inputs.with_name("gone-" + folder.name))
    return folder


def _withdraw(reports):
    # This service saw two copies of one dependency. Loss of the advisory is
    # neither a fix nor evidence that a sibling is affected at its old severity.
    initial = reports.parent / "initial"
    initial.mkdir()
    before = _ci(initial / "before", [_record("CRITICAL")], nested=True)
    db = write(reports.parent / "empty.json", [])
    output = reports / "rechecked"
    assert watch.main([str(before), "--offline", "--advisories", str(db), "--fail-on-event",
                       "advisory_unconfirmed", "-o", str(output)]) == 1
    assert read(output / "findings.json") == []
    pending, = read(output / "summary.json")["unconfirmed"]
    assert pending["severity"] == "CRITICAL" and len(pending["component_refs"]) == 2
    return output


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot(folder):
    return {path.relative_to(folder): (_digest(path), path.stat().st_mtime_ns)
            for path in folder.rglob("*") if not path.is_symlink() and path.is_file()}


@pytest.fixture
def fleet(reports, monkeypatch, capsys):
    def run(*, fail=None, strict=False, expected=0, triggered=False):
        output = reports.parent / f"view-{fail}-{strict}"
        options = ["--fail-on", fail] if fail is not None else []
        if strict:
            options.append("--require-complete")
        before = _snapshot(reports)
        monkeypatch.setattr(sys, "argv", ["depreach", "fleet", str(reports), "-o", str(output), *options])
        capsys.readouterr()
        code = depreach.main()
        stdout, stderr = capsys.readouterr()
        assert _snapshot(reports) == before
        assert code == expected, stdout + stderr
        evidence = read(output / "fleet.json")
        assert evidence["format"] == "depreach.fleet" and evidence["schema_version"] == 1
        assert evidence["exit_code"] == expected
        if expected:
            assert evidence["status"] == {1: "policy_failed", 3: "incomplete", 4: "error"}[expected]
        assert evidence["policy"] == {"fail_on": fail or "never", "require_complete": strict,
                                      "triggered": triggered}
        assert evidence["counts"]["services"] == len(evidence["services"])
        assert evidence["counts"]["groups"] == len(evidence["groups"])
        html = (output / "index.html").read_text(encoding="utf-8")
        markdown = (output / "summary.md").read_text(encoding="utf-8")
        stats = evidence["counts"]
        assert html and f"{stats['available']} of {stats['services']} services available" in markdown
        assert f"{stats['findings']} current findings" in markdown and f"{stats['unconfirmed']} unconfirmed" in markdown
        assert all(link.startswith("#") for link in re.findall(r'\b(?:href|src)="([^"]+)"', html))
        combined = stdout + stderr + "".join(p.read_text(encoding="utf-8") for p in output.rglob("*") if p.is_file())
        assert not any(token in combined for token in (
            "private-", reports.parent.name, "registry.npmjs.org", "node_modules/", "fixture-description",
        ))
        return evidence

    return run


def test_same_package_and_advisory_count_once_across_services_projects_and_installs(reports, fleet):
    policy = _policy("TEST-1", purl=_PURL, review_by="2099-12-31")
    rule = write(reports.parent / "policy.json", policy)
    api = _ci(reports / "api", [_record("LOW")], nested=True, expected=1,
              flags=["--fail-on", "any", "--mitigations", str(rule),
                     "--kev", str(_kev(reports.parent)), "--epss", str(_epss(reports.parent))])
    assert "private-owner" in (api / "project-0001/open-risks.json").read_text(encoding="utf-8")
    assert "private-description" in (api / "findings.json").read_text(encoding="utf-8")
    _ci(reports / "worker", [_record(), _record("LOW", "TEST-2")], multiple=True)
    _ci(reports / "web", [_record("CRITICAL")], version="1.0.1")

    view = fleet(strict=True)
    assert view["coverage"] == "complete_for_inputs"
    assert view["counts"] == {"services": 3, "available": 3, "unavailable": 0, "partial": 0,
                              "projects": 4, "findings": 6, "unconfirmed": 0, "groups": 3,
                              "kev": 1, "critical": 1}
    services = {s["name"]: s for s in view["services"]}
    assert services["api"]["exit_code"] == 1 and services["worker"]["projects"] == 2
    for name, item in services.items():
        assert item["source"] == "ci" and item["status"] == "complete" and not item["applied"]
        assert item["summary_sha256"] == _digest(reports / name / "summary.json")
    groups = view["groups"]
    assert [(g["purl"], g["advisory"], g["severity"]) for g in groups] == [
        (_PURL, _ALIAS, "HIGH"), (_OTHER, _ALIAS, "CRITICAL"), (_PURL, "TEST-2", "LOW")]
    shared, newer, unrelated = groups
    assert shared["services"] == ["api", "worker"] and shared["findings"] == 3
    assert shared["kev"] and shared["epss"] == pytest.approx(0.61)
    assert newer["services"] == ["web"] and unrelated["services"] == ["worker"]
    assert not newer["kev"] and newer["epss"] is None
    assert {(o["service"], o["manifest"], o["instances"], o["state"]) for o in shared["occurrences"]} == {
        ("api", "package-lock.json", 2, "current"),
        ("worker", "app/package-lock.json", 1, "current"),
        ("worker", "jobs/package-lock.json", 1, "current"),
    }
    active, = [o for o in shared["occurrences"] if o["service"] == "api"]
    assert active["mitigation_status"] == "active" and active["fix_status"] == "no_fix_available"
    gated = fleet(fail="critical", expected=1, triggered=True)
    assert gated["groups"] == groups and gated["counts"] == view["counts"]


def test_pending_watch_record_is_retained_and_never_opens_a_current_gate(reports, fleet):
    _withdraw(reports)
    view = fleet(fail="any")
    service, = view["services"]
    assert service["source"] == "watch" and service["exit_code"] == 1
    assert service["status"] == view["coverage"] == "partial" and "unconfirmed_findings" in service["reasons"]
    assert service["unconfirmed"] == 1 and service["findings"] == 0
    assert view["counts"]["critical"] == view["counts"]["findings"] == 0
    group, = view["groups"]
    assert group["severity"] == "UNKNOWN" and group["unconfirmed"] == 1
    occurrence, = group["occurrences"]
    assert occurrence["state"] == "unconfirmed" and occurrence["instances"] == 2
    assert occurrence["severity"] == "CRITICAL" and not occurrence["kev"] and occurrence["epss"] is None
    strict = fleet(fail="any", strict=True, expected=3)
    assert strict["groups"] == view["groups"]


def test_alias_in_common_does_not_merge_different_reported_advisory_ids(reports, fleet):
    a = _ci(reports / "a", [_record("LOW")])
    b = _ci(reports / "b", [dict(_record("LOW"), aliases=["CVE-2099-1122"])])
    for service in (a, b):
        assert read(service / "findings.json")[0]["aliases"] == ["TEST-1"]
    report = fleet(fail="high")
    assert {(g["purl"], g["advisory"], g["findings"]) for g in report["groups"]} == {
        (_PURL, _ALIAS, 1), (_PURL, "CVE-2099-1122", 1)}


def test_mixed_group_uses_only_current_severity_and_does_not_inherit_watch_failure(reports, fleet):
    _withdraw(reports)
    _ci(reports / "observed", [_record("HIGH")])
    view = fleet(fail="critical")
    group, = view["groups"]
    assert group["severity"] == "HIGH" and view["counts"]["critical"] == 0
    assert group["findings"] == group["unconfirmed"] == 1
    assert {(o["service"], o["state"]) for o in group["occurrences"]} == {
        ("observed", "current"), ("rechecked", "unconfirmed")}
    assert fleet(fail="high", expected=1, triggered=True)["groups"] == [group]
    assert fleet(fail="high", strict=True, expected=3, triggered=True)["groups"] == [group]


def test_current_watch_and_pre_apply_inventory_remain_distinct_service_observations(reports, fleet):
    record = _record("LOW")
    record["affected"][0]["ranges"][0]["events"].append({"fixed": "1.1.0"})
    releases = write(reports.parent / "releases.json", [
        {"name": "demo", "version": "1.1.0", "dist": _dist("demo", "1.1.0")}])
    applied = _ci(reports / "patched", [record], flags=["--npm-releases", str(releases), "--apply"])
    assert read(applied / "summary.json")["applied"] == ["package-lock.json"]
    lock = read(reports.parent / "gone-patched/package-lock.json")
    assert lock["packages"]["node_modules/demo"]["version"] == "1.1.0"
    initial = reports.parent / "initial"
    initial.mkdir()
    before = _ci(initial / "before", [])
    db = write(reports.parent / "now.json", [record])
    assert watch.main([str(before), "--offline", "--advisories", str(db), "--fail-on-event",
                       "new_advisory", "-o", str(reports / "new")]) == 1
    view = fleet(fail="high")
    assert {(s["name"], s["source"], s["applied"]) for s in view["services"]} == {
        ("patched", "ci", True), ("new", "watch", False)}
    original, = [s for s in view["services"] if s["applied"]]
    assert original["status"] == "partial" and "applied_requires_rescan" in original["reasons"]
    group, = view["groups"]
    assert group["purl"] == _PURL and group["findings"] == 2 and group["services"] == ["new", "patched"]
    assert [(row["state"], row["candidate_version"]) for row in group["occurrences"]] == [
        ("current", "1.1.0"), ("current", "1.1.0")]
    assert fleet(fail="any", expected=1, triggered=True)["groups"] == [group]


def test_partial_inventory_without_pending_findings_requires_an_explicit_gate(reports, fleet):
    source = reports.parent / "private-source"
    source.mkdir()
    (source / "requirements.txt").write_bytes(b"demo==1.0  # private-marker\n")
    db = write(reports.parent / "db.json", [])
    assert ci.main([str(source), "--offline", "--advisories", str(db), "--require-complete",
                    "-o", str(reports / "python")]) == 3
    report = fleet(fail="never")
    service, = report["services"]
    assert service["status"] == report["coverage"] == "partial" and service["exit_code"] == 3
    assert report["counts"]["partial"] == 1 and not report["counts"]["unconfirmed"]
    assert not report["groups"]
    assert fleet(strict=True, expected=3)["counts"] == report["counts"]


def test_corrupt_or_missing_inputs_do_not_hide_valid_siblings_or_contribute_to_the_gate(reports, fleet):
    paths = ["findings.json", "project-0001/sbom.json", "project-0001/open-risks.json"]
    for index, path in enumerate(paths):
        folder = _ci(reports / f"bad-{index}", [_record("CRITICAL")])
        # Semantically identical JSON is still a different snapshot.
        target = folder / path
        target.write_bytes(target.read_bytes() + b" ")
    missing = _ci(reports / "missing", [_record("CRITICAL")])
    (missing / "findings.json").rename(reports.parent / "private-removed.json")
    _ci(reports / "healthy", [_record("LOW", "TEST-OK")], version="1.0.1")
    report = fleet(fail="critical", expected=4)
    assert report["counts"]["available"] == 1 and report["counts"]["unavailable"] == 4
    assert report["counts"]["findings"] == 1 and report["counts"]["critical"] == 0
    group, = report["groups"]
    assert (group["services"], group["purl"], group["advisory"]) == (["healthy"], _OTHER, "TEST-OK")
    assert {s["name"] for s in report["services"] if s["status"] == "unavailable" and s["reasons"]} == {
        "bad-0", "bad-1", "bad-2", "missing"}
    assert fleet(fail="any", strict=True, expected=4, triggered=True)["groups"] == [group]


def test_hardlinked_evidence_is_not_a_standalone_saved_run(reports, fleet):
    folder = _ci(reports / "linked", [_record()])
    try:
        (reports.parent / "private-copy.json").hardlink_to(folder / "findings.json")
    except OSError:
        pytest.skip("File system has no hard link support")
    report = fleet(expected=4)
    assert report["services"][0]["status"] == "unavailable" and not report["groups"]


def test_invalid_service_label_is_replaced_and_non_directory_is_not_silently_ignored(reports, fleet):
    _ci(reports / "private-invalid label", [_record("CRITICAL")])
    (reports / "plain-file").write_bytes(b"private-file")
    _ci(reports / "service.v2-rc_1", [])
    report = fleet(fail="any", expected=4)
    assert report["counts"]["available"] == 1 and report["counts"]["unavailable"] == 2
    names = {row["name"]: row["status"] for row in report["services"]}
    assert names.get("invalid#1") == "unavailable" and names["service.v2-rc_1"] == "complete"
    assert not report["groups"]


def test_directory_symlink_is_not_followed_even_when_its_target_is_a_valid_sibling(reports, fleet):
    original = _ci(reports / "owned", [_record()])
    try:
        (reports / "linked").symlink_to(original, target_is_directory=True)
    except OSError:
        pytest.skip("File system has no directory symlink support")
    report = fleet(expected=4)
    assert report["counts"]["available"] == 1 and report["counts"]["unavailable"] == 1
    assert report["counts"]["findings"] == 1 and report["groups"][0]["services"] == ["owned"]


@pytest.mark.skipif(sys.platform == "win32", reason="Requires names the Windows file system cannot represent")
def test_case_collisions_and_reserved_names_are_unavailable_even_on_posix(reports, fleet):
    names = ("Billing", "billing", "NUL.json", "com1", "Aux", "tail.")
    for name in names:
        if (reports / name).exists():
            pytest.skip("Case insensitive file system")
        (reports / name).mkdir()
    report = fleet(expected=4)
    assert report["coverage"] == "unknown" and report["counts"]["unavailable"] == len(names)
    assert {s["name"] for s in report["services"]} == {f"invalid#{n}" for n in range(1, len(names) + 1)}
    assert all(s["reasons"] == ["invalid_service_name"] for s in report["services"])


def _rejected(reports, output, capsys, monkeypatch):
    before = _snapshot(reports.parent)
    monkeypatch.setattr(sys, "argv", ["depreach", "fleet", str(reports), "--output", str(output)])
    capsys.readouterr()
    assert depreach.main() == 4
    stdout, stderr = capsys.readouterr()
    assert stderr and "private-" not in stdout + stderr and reports.parent.name not in stdout + stderr
    assert _snapshot(reports.parent) == before


def test_empty_collection_and_preexisting_or_overlapping_outputs_are_never_written(reports, capsys, monkeypatch):
    outside = reports.parent / "private-results"
    _rejected(reports, outside, capsys, monkeypatch)
    assert not outside.exists()
    service = _ci(reports / "api", [_record()])
    outside.mkdir()
    (outside / "fleet.json").write_bytes(b"private-sentinel")
    for path in (outside, reports, reports / "new", service / "nested"):
        _rejected(reports, path, capsys, monkeypatch)
    assert not (reports / "new").exists() and not (service / "nested").exists()


def test_accept_exactly_one_hundred_services_never_truncate_the_next_one(reports, fleet, capsys, monkeypatch):
    first = _ci(reports / "service-000", [_record()])
    # Only the input artifacts belong in a minimal exported service bundle.
    files = ("summary.json", "findings.json", "project-0001/sbom.json", "project-0001/open-risks.json")
    export = {name: (first / name).read_bytes() for name in files}
    for number in range(1, 100):
        service = reports / f"service-{number:03d}"
        (service / "project-0001").mkdir(parents=True)
        for name, raw in export.items():
            (service / name).write_bytes(raw)
    report = fleet(strict=True)
    assert report["counts"]["services"] == report["counts"]["available"] == 100
    group, = report["groups"]
    assert len(group["services"]) == len(group["occurrences"]) == group["findings"] == 100
    (reports / "service-100").mkdir()
    new = reports.parent / "private-overflow"
    _rejected(reports, new, capsys, monkeypatch)
    assert not new.exists()
