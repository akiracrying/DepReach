import json
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

import depreach
from scripts import bom, composition_analysis, scan_summary


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """Keep the CLI, inventory annotations, matching, filtering and exports real."""
    monkeypatch.chdir(tmp_path)
    app = tmp_path / "app"
    app.mkdir()
    (app / "requirements.txt").write_text("demo==1\n", encoding="utf-8")
    output = tmp_path / "reports" / "app"
    output.mkdir(parents=True)
    components = [{"name": "demo", "purl": "pkg:pypi/demo@1", "bom-ref": "first"}]

    def generate(command, **kwargs):
        assert command[1:3] == ["-m", "cyclonedx_py"]
        path = Path(command[command.index("-o") + 1])
        path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components}), encoding="utf-8")

    monkeypatch.setattr(bom, "subprocess", Mock(wraps=bom.subprocess, run=generate))
    monkeypatch.setattr(depreach, "_run_with_timed_status", lambda _, fn, **kw: fn())
    monkeypatch.setattr(depreach, "prepare_source_context", lambda *a, **kw: pytest.fail("unexpected fetch"))
    monkeypatch.setattr(depreach, "update_vdb", lambda **kw: pytest.fail("unexpected VDB update"))
    monkeypatch.setattr(composition_analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(composition_analysis, "_process_one_component", lambda comp: [])
    monkeypatch.setattr(scan_summary, "snapshot_time", lambda: "2026-03-19T11:00:00+00:00")
    return output, components


def test_zero_matches_still_explains_partial_inventory(scan, capsys):
    output, _ = scan
    assert depreach.run("app", skip_update=True) == ([], 0)
    assert read(output / "report.json") == []
    summary = scan_summary.load_summary(str(output / "scan-summary.json"),
                                        str(output / "app_sbom.json"), str(output / "report.json"))
    assert summary["schema_version"] == 1
    assert summary["inventory"] == {
        "provider": "pinned_requirements", "instances": 1, "unique_versions": 1,
        "completeness": "partial", "sources_complete": None,
        "reasons": ["transitive_closure_not_established"],
    }
    assert summary["findings"] == {"matched": 0, "ignored": 0, "reported": 0}
    assert summary["vdb"]["update_status"] == "skipped"
    for text in (capsys.readouterr().out, (output / "report.html").read_text(encoding="utf-8")):
        assert "completeness: partial" in text
        assert "transitive closure" in text
        assert "2026-03-19T11:00:00+00:00" in text
        assert "trusted environment" in text


@pytest.mark.parametrize("filename, provider", [("poetry.lock", "poetry"), ("Pipfile.lock", "pipenv")])
def test_lockfile_provider_preserved_without_claiming_completeness(scan, filename, provider):
    output, _ = scan
    Path("app", filename).write_text("{}", encoding="utf-8")
    depreach.run("app", skip_update=True)
    inventory = read(output / "scan-summary.json")["inventory"]
    assert inventory["provider"] == provider
    assert inventory["completeness"] == "unknown"


def test_every_finding_ignored_and_purl_queried_once(scan, monkeypatch):
    output, components = scan
    components.append({**components[0], "bom-ref": "second"})
    queries = []

    def match(comp):
        queries.append(comp["purl"])
        return [{"purl": comp["purl"], "package": "demo", "cve": "CVE-TEST"}]

    monkeypatch.setattr(composition_analysis, "_process_one_component", match)
    assert depreach.run("app", skip_update=True, ignore="Demo") == ([], 0)
    summary = read(output / "scan-summary.json")
    assert queries == ["pkg:pypi/demo@1"]
    assert summary["inventory"]["instances"] == 2
    assert summary["inventory"]["unique_versions"] == 1
    assert summary["findings"] == {"matched": 1, "ignored": 1, "reported": 0}


def test_failed_update_with_usable_local_database(scan, monkeypatch, capsys):
    output, _ = scan
    monkeypatch.setattr(depreach, "update_vdb", lambda **kwargs: "failed")
    assert depreach.run("app") == ([], 0)
    log = capsys.readouterr().out
    assert "VDB update failed" in log and "VDB updated" not in log
    assert read(output / "scan-summary.json")["vdb"]["update_status"] == "failed"
    assert "Retry the VDB update" in (output / "report.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("stage", ["database", "html", "sarif"])
def test_failed_rescan_removes_stale_summary_and_no_partial_files(scan, monkeypatch, stage):
    output, _ = scan
    depreach.run("app", skip_update=True, sarif_path="result.sarif")
    assert (output / "scan-summary.json").is_file()

    def fail(*args, **kwargs):
        raise RuntimeError("Vulnerability database is empty")

    if stage == "database":
        monkeypatch.setattr(composition_analysis, "ensure_vdb_available", fail)
    else:
        monkeypatch.setattr(depreach, "generate_html_report" if stage == "html" else "write_sarif", fail)
    monkeypatch.setattr(sys, "argv", ["depreach", "-i", "app", "-o", "report.json",
                                     "--sarif", "result.sarif", "--skip-update"])
    assert depreach.main() == 4
    assert not (output / "scan-summary.json").exists()
    assert not list(Path(".").rglob(".depreach-*"))


def test_summary_name_collision_with_report_and_unrelated_file(scan, capsys):
    output, _ = scan
    unrelated = output / "scan-summary.1.json"
    unrelated.write_text("private file", encoding="utf-8")
    depreach.run("app", "scan-summary.json", skip_update=True)
    assert read(output / "scan-summary.json") == []
    assert unrelated.read_text(encoding="utf-8") == "private file"
    assert read(output / "scan-summary.2.json")["report_file"] == "scan-summary.json"
    assert "scan-summary.2.json" in capsys.readouterr().out

    original = (output / "scan-summary.2.json").read_bytes()
    depreach.run("app", "another.json", skip_update=True)
    assert (output / "scan-summary.2.json").read_bytes() == original
    assert read(output / "scan-summary.3.json")["report_file"] == "another.json"


@pytest.mark.parametrize("file", ["report.json", "app_sbom.json", "scan-summary.json"])
def test_replay_rejects_mismatched_inputs_and_malformed_summary(scan, file):
    output, _ = scan
    depreach.run("app", skip_update=True)
    (output / file).write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="summary"):
        scan_summary.load_summary(output / "scan-summary.json", output / "app_sbom.json", output / "report.json")


def test_failed_atomic_write_preserves_previous_target(tmp_path):
    path = tmp_path / "unrelated.json"
    path.write_text("existing", encoding="utf-8")
    with pytest.raises(TypeError):
        scan_summary.write_json(path, ["partial", object()])
    assert path.read_text(encoding="utf-8") == "existing"
    assert list(tmp_path.iterdir()) == [path]


def test_silent_html_export_failure_does_not_publish_success(scan, monkeypatch):
    output, _ = scan
    html = output / "report.html"
    html.write_text("existing", encoding="utf-8")
    monkeypatch.setattr(depreach, "generate_html_report", lambda *args, **kwargs: None)
    with pytest.raises(RuntimeError, match="HTML report generation failed"):
        depreach.run("app", skip_update=True)
    assert html.read_text(encoding="utf-8") == "existing"
    assert not (output / "scan-summary.json").exists()
    assert not list(output.glob(".depreach-*"))


def test_replay_rejects_non_numeric_counts_and_unknown_fields(scan):
    output, _ = scan
    depreach.run("app", skip_update=True)
    path = output / "scan-summary.json"
    original = read(path)
    for fields in ({"instances": True}, {"extra": "secret"}, {"reasons": [{"key": "value"}]}):
        broken = {**original, "inventory": {**original["inventory"], **fields}}
        scan_summary.write_json(path, broken)
        with pytest.raises(ValueError, match="summary"):
            scan_summary.load_summary(path, output / "app_sbom.json", output / "report.json")
        # A foreign file at the standard location remains untouched on the next attempt.
        assert scan_summary.start_summary(output) != path
        assert read(path) == broken


def test_npm_summary_separates_lockfile_and_installed_tree(tmp_path, monkeypatch):
    from scripts.npm_inventory import main
    app = tmp_path / "app"
    app.mkdir()
    (app / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    (app / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{"":{"name":"demo"}}}', encoding="utf-8")
    output = tmp_path / "out"
    monkeypatch.setattr(composition_analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(scan_summary, "snapshot_time", lambda: None)
    assert main(["--input", str(app), "--output", str(output), "--scan"]) == 0
    summary = scan_summary.load_summary(output / "scan-summary.json", output / "sbom.json",
                                        output / "vulnerabilities.json")
    inventory = summary["inventory"]
    assert inventory["provider"] == "package-lock.json"
    assert inventory["tree_complete"] is True
    assert inventory["completeness"] == "unknown"
    assert inventory["installed_tree_verified"] is False
    assert inventory["source_artifacts_verified"] is False
    assert inventory["sources_complete"] is None
    assert inventory["version_range_validation"] == "not_performed"
    html = (output / "report.html").read_text(encoding="utf-8")
    assert "installed tree unverified" in html
    assert "source archives: not verified" in html
