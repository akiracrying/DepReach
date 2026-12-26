import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

import depreach
from scripts import composition_analysis as composition
from scripts import html_report, npm_inventory, remediation


def _finding(version="1.2.0", **fields):
    return {"purl": f"pkg:pypi/demo@{version}", "installed_version": version, "cve": "TEST-1",
            "vdb_fix_versions": ["1.3.0"], **fields}


def _mock_database(monkeypatch, hits):
    monkeypatch.setattr(composition, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(composition, "search_by_any", lambda purl, **kw: hits.get(purl, []))


def test_cli_preview_from_vdb_is_read_only_and_refuses_overwrite(tmp_path, monkeypatch):
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "Demo", "purl": "pkg:pypi/demo@1.2.0", "bom-ref": "one"}]}))
    _mock_database(monkeypatch, {"pkg:pypi/demo@1.2.0": [
        {"cve_id": "TEST-1", "source_data": {}, "purl_prefix": "pkg:pypi/demo", "fix_version": "1.3.0"}]})
    findings = composition.check_vulnerabilities_from_sbom(str(tmp_path), str(sbom))
    report = tmp_path / "report.json"
    original = json.dumps(findings).encode()
    report.write_bytes(original)
    req = tmp_path / "requirements.txt"
    raw = b"# dependencies\r\nDemo == 1.2.0  # private comment\r\n"
    req.write_bytes(raw)
    output = tmp_path / "plan.json"
    argv = ["depreach", "fix", "--dry-run", "-i", str(report), "--requirements", str(req), "-o", str(output)]
    monkeypatch.setattr(sys, "argv", argv)
    assert depreach.main() == 0
    data = json.loads(output.read_bytes())
    assert data["report_sha256"] == hashlib.sha256(original).hexdigest()
    assert data["requirements_sha256"] == hashlib.sha256(raw).hexdigest()
    item, = data["actions"]
    assert item["pin_preview"] == {"line": 2, "before": "Demo==1.2.0", "after": "Demo==1.3.0"}
    assert item["verification"] == "not_run" and item["status"] == "review_candidate"
    assert b"private comment" not in output.read_bytes()
    for path in (report, req, output):
        monkeypatch.setattr(sys, "argv", [*argv[:-1], str(path)])
        with pytest.raises(SystemExit, match="2"):
            depreach.main()
    assert req.read_bytes() == raw and report.read_bytes() == original


@pytest.mark.parametrize("value", ["<=2", "1.2.0", "0.3", "2.0rc1", "99.99.9", "88.88.8",
                                   "99.99.9.0", "88.88.8.0", "*", "https://example.invalid",
                                   "1.3.0+build", None, {}, 2])
def test_unusable_version_is_not_a_candidate(value):
    action, = remediation.build_plan([_finding(vdb_fix_versions=[value])])["actions"]
    assert action["status"] == "no_version_evidence"
    assert action["candidate_version"] is None


def test_version_hints_must_match_exact_package_and_ecosystem():
    assert remediation.version_hint("pkg:npm/%40co/foo@1.2.3", "pkg:npm/%40co/foo", "1.3.0") == "1.3.0"
    assert remediation.version_hint("pkg:npm/foo@1.2.3", "pkg:npm/foo", "1.3") is None
    assert remediation.version_hint("pkg:npm/foo@1.2.3", "pkg:npm/bar", "1.3.0") is None
    assert remediation.version_hint("pkg:npm/foo@1.2.3", "pkg:pypi/foo", "1.3.0") is None


def test_old_report_or_unsupported_range_does_not_invent_release():
    row = _finding(affected_version="<1.3.0", ai_reviews=[{"suggestion": "upgrade"}])
    del row["vdb_fix_versions"]
    action, = remediation.build_plan([row])["actions"]
    assert action["candidate_version"] is None and "mitigations" in action["next_action"]


def test_equivalent_pep440_version_is_still_affected():
    plan = remediation.build_plan([_finding(vdb_fix_versions=["2.0"]), _finding("2.0.0")], b"demo==1.2.0")
    assert plan["actions"][0]["status"] == "candidate_has_findings"
    assert "pin_preview" not in plan["actions"][0]


def test_python_name_aliases_share_advisories_and_cannot_hide_affected_target():
    source = _finding(purl="pkg:pypi/demo.lib@1.2.0")
    target = _finding("1.3.0", purl="pkg:pypi/demo-lib@1.3.0")
    req = b"demo_lib==1.2.0"
    assert remediation.version_hint(source["purl"], "pkg:pypi/demo-lib", "1.3.0") == "1.3.0"
    assert remediation.build_plan([source], req)["actions"][0]["pin_preview"]["after"] == "demo_lib==1.3.0"
    actions = remediation.build_plan([source, target], req)["actions"]
    assert next(a for a in actions if a["purl"] == source["purl"])["status"] == "candidate_has_findings"
    other = _finding(purl="pkg:pypi/demo_lib@1.2.0", cve="TEST-3", vdb_fix_versions=["1.4.0"])
    combined, = remediation.build_plan([source, other], req)["actions"]
    assert combined["status"] == "conflicting_versions"


def test_rejects_mismatched_component_ref_and_namespaced_pypi():
    with pytest.raises(ValueError):
        remediation.build_plan([_finding(purl="pkg:pypi/team/demo@1.2.0")], b"demo==1.2.0")
    ref = "npm-instance:node_modules/parent/node_modules/leaf"
    purl = "pkg:npm/leaf@1.2.0"
    path = {"status": "resolved", "component_ref": ref,
            "steps": [{"from": "", "to": "node_modules/leaf", "purl": purl}]}
    with pytest.raises(ValueError, match="Installation path"):
        remediation.build_plan([_finding(purl=purl, component_refs=[ref], installation_paths=[path])])


@pytest.mark.parametrize("raw", [b"demo==1.2.0 --hash=sha256:123", b"demo==1.2.0; python_version>'3'",
                                 b"demo==1.2.0\ndemo==1.2.0", b"demo==1.2.0\n-r more.txt",
                                 b"demo==1.2.1", b"demo>=1.2.0", b"demo[http]==1.2.0"])
def test_no_pin_preview_for_complex_or_drifted_manifest(raw):
    action, = remediation.build_plan([_finding()], raw)["actions"]
    assert "pin_preview" not in action
    assert action["pin_preview_unavailable"]


def test_conflicting_versions_and_already_affected_target(tmp_path, monkeypatch):
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "Demo", "purl": "pkg:pypi/demo@1.2.0"}]}))
    _mock_database(monkeypatch, {"pkg:pypi/demo@1.2.0": [
        {"cve_id": "TEST-1", "source_data": {}, "purl_prefix": "pkg:pypi/demo", "fix_version": v}
        for v in ["2.0.0", "1.3.0", "1.3.0"]]})
    rows = composition.check_vulnerabilities_from_sbom(str(tmp_path), str(sbom))
    assert len(rows) == 1 and rows[0]["vdb_fix_versions"] == ["1.3.0", "2.0.0"]
    assert remediation.build_plan(rows)["actions"][0]["status"] == "conflicting_versions"
    blocked = remediation.build_plan([_finding(), _finding("1.3.0", cve="TEST-2")])
    assert blocked["actions"][0]["status"] == "candidate_has_findings"
    same = remediation.build_plan([_finding(), _finding(cve="TEST-2", vdb_fix_versions=[])])
    assert same["actions"][0]["status"] == "no_version_evidence"


def test_invalid_or_empty_input(tmp_path, capsys):
    for rows in ({}, [{}], [None], [_finding(installed_version="0")], [_finding(component_refs=None)]):
        with pytest.raises(ValueError):
            remediation.build_plan(rows)
    source = tmp_path / "empty.json"
    source.write_text("[]")
    with pytest.raises(SystemExit, match="2"):
        remediation.main(["-i", str(source)])
    assert remediation.main(["--dry-run", "-i", str(source)]) == 0
    assert json.loads(capsys.readouterr().out)["actions"] == []


def test_preview_stdout_does_not_create_files(tmp_path):
    source = tmp_path / "report.json"
    source.write_text("[]")
    result = subprocess.run([sys.executable, str(Path(depreach.__file__).resolve()), "fix",
                             "--dry-run", "-i", source.name], capture_output=True, cwd=tmp_path, check=True)
    assert json.loads(result.stdout)["actions"] == []
    assert list(tmp_path.iterdir()) == [source]


def test_two_locked_copies_then_one_remaining(tmp_path, monkeypatch):
    package = {"name": "app", "dependencies": {"left": "1", "right": "1"}}
    purl = "pkg:npm/leaf@1.0.0"
    _mock_database(monkeypatch, {purl: [
        {"cve_id": "TEST-2", "source_data": {}, "purl_prefix": "pkg:npm/leaf", "fix_version": "1.1.0"}]})
    (tmp_path / "package.json").write_text(json.dumps(package))
    for label, versions, parents in [
            ("before", ["1.0.0", "1.0.0"], ["left", "right"]),
            ("after", ["1.1.0", "1.0.0"], ["right"]),
            ("no_matches", ["1.1.0", "1.1.0"], [])]:
        packages = {"": package}
        for parent, version in zip(["left", "right"], versions):
            root = f"node_modules/{parent}"
            packages[root] = {"version": "1.0.0", "dependencies": {"leaf": "^1"}}
            packages[root + "/node_modules/leaf"] = {"version": version}
        (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
        output = tmp_path / label
        code = npm_inventory.main(["--input", str(tmp_path), "--output", str(output), "--scan"])
        assert code == (3 if parents else 0)
        summary = json.loads((output / "scan-summary.json").read_bytes())
        assert summary["inventory"]["tree_complete"] is True
        assert summary["inventory"]["installed_tree_verified"] is False
        assert summary["inventory"]["version_range_validation"] == "not_performed"
        assert summary["inventory"]["source_artifacts_verified"] is False
        assert summary["inventory"]["completeness"] != "complete"
        assert summary["inventory"]["instances"] == 4
        assert summary["findings"]["matched"] == int(bool(parents))
        report = output / "vulnerabilities.json"
        actions = remediation.build_plan(json.loads(report.read_bytes()))["actions"]
        html = (output / "report.html").read_text(encoding="utf-8")
        assert 'id="scan-coverage"' in html
        assert "no known vulnerabilities" not in html and "installed components" not in html
        if not parents:
            assert actions == []
            continue
        action, = actions
        assert action["candidate_version"] == "1.1.0"
        assert [i["root_dependency"] for i in action["instances"]] == parents
        assert all(i["relationship"] == "transitive" for i in action["instances"])
        assert all(i["declaration_group"] == "dependencies" for i in action["instances"])
        assert "root dependency" in action["next_action"]


def test_resuming_mismatched_sbom_and_stale_summary(tmp_path, monkeypatch):
    _mock_database(monkeypatch, {})
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{"":{}}}')
    out = tmp_path / "out"
    assert npm_inventory.main(["--input", str(tmp_path), "--output", str(out), "--scan"]) == 0
    sbom = out / "sbom.json"
    summary = out / "scan-summary.json"
    args = ["--input", str(out / "vulnerabilities.json"), "--sbom", str(sbom), "--summary", str(summary)]
    assert html_report.main([*args, "--output", str(out / "refresh.html")]) == 0
    assert 'id="scan-coverage"' in (out / "refresh.html").read_text(encoding="utf-8")
    sbom.write_text("{}")
    with pytest.raises(SystemExit, match="2"):
        html_report.main([*args, "--output", str(out / "bad.html")])
    with pytest.raises(ValueError, match="SBOM does not match"):
        npm_inventory.scan_npm_inventory(json.loads((out / "inventory.json").read_bytes()), out)
    assert not summary.exists()
