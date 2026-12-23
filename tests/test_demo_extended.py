"""Verify the additional demo through the normal, entirely offline CI pipeline."""
import hashlib
import json
import stat
import sys
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
from packaging.markers import default_environment

from scripts import demo, demo_extended, demo_report, fleet


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("The demo cannot install, run project code or contact a provider")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("scripts.isolated_tests.run_checks", forbidden)
    monkeypatch.setitem(sys.modules, "app", None)
    monkeypatch.setitem(sys.modules, "demo", None)


def _read(path):
    return json.loads(path.read_bytes())


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.append(dict(attrs)["href"])


def test_readme_demo_does_not_change_project_detection_or_generated_workflows(tmp_path, capsys):
    from scripts.discovery import discover
    from tests.test_ci_profile import _python
    from tests.test_ci_setup import GH
    from tests.test_component_setup import _preview, _scan_inputs

    _python(tmp_path)
    args = [str(tmp_path), *GH, "--autopilot"]
    before, _ = _preview(tmp_path, capsys, args)
    assert len(before) == 3
    root = tmp_path / ".depreach-ci/demo"
    assert demo.main(["--extended", "--ai-preview", "-o", str(root)]) == 0
    capsys.readouterr()
    assert (root / "fleet/index.html").is_file()
    assert discover(tmp_path) == ([tmp_path / "requirements.txt"], [])
    after, _ = _preview(tmp_path, capsys, args)
    assert before == after
    workflow, _ = _preview(tmp_path, capsys, [str(tmp_path), *GH, "--fail-on", "never",
                                             "--ai-preview", "--ai-scope", "dependencies"])
    step, = _scan_inputs(workflow[0])
    assert step["with"]["ai-scope"] == "dependencies" and step["with"]["ai-mode"] == "preview"


def test_extended_cli_keeps_the_ordinary_demo_and_links_the_fleet(tmp_path, capsys):
    root = tmp_path / "extended"
    assert demo.main(["--extended", "-o", str(root)]) == 0
    assert (root / "index.html").is_file()
    reports = ("before", "after", "watch", "rust-before", "rust-after", "migration", "control")
    for folder in reports:
        assert (root / folder / "index.html").is_file()
        assert (root / folder / "summary.json").is_file()
    assert _read(root / "before/summary.json")["findings"] == 3
    assert _read(root / "after/summary.json")["findings"] == 1
    assert _read(root / "migration/migration.json")["status"] == "preview"
    page = (root / "index.html").read_text(encoding="utf-8")
    assert "Explore four scenarios" in page and "The risk remains open" in page
    assert "Proposed only" in page and "Project unchanged · Tests not run · Effect unverified" in page
    parser = _Links()
    parser.feed(page)
    assert {folder + "/index.html" for folder in reports} <= set(parser.links)
    assert {"fleet/index.html", "fleet/fleet.json"} <= set(parser.links)
    assert "depreach fleet services -o fleet-review" in page
    assert {"control/mitigation-control.json", "control/project-0001/open-risks.json"} <= set(parser.links)
    for href in parser.links:
        target = (root / href).resolve()
        assert target.is_relative_to(root.resolve()) and target.is_file()
    output = capsys.readouterr()
    assert "proposal only" in output.out and "Risk open" in output.out
    artifacts = [(output.out + output.err + page).encode()]
    artifacts.extend(path.read_bytes() for path in (root / "control").rglob("*") if path.is_file())
    for artifact in artifacts:
        assert not any(token in artifact for token in (b"renderPreviews", b"keepHistory", b"sample-renderer"))


def test_demo_fleet_replays_only_the_latest_checked_json_per_service(tmp_path):
    root = tmp_path / "extended"
    assert demo.main(["--extended", "-o", str(root)]) == 0
    labels = {"storefront": "watch", "inventory": "rust-after", "converter": "migration", "renderer": "control"}
    services = root / "services"
    assert {folder.name for folder in services.iterdir()} == set(labels)
    for label, source in labels.items():
        folder = services / label
        expected = {"summary.json", "findings.json"}
        for i in range(1, 4 if label == "storefront" else 2):
            expected.update({f"project-{i:04d}/sbom.json", f"project-{i:04d}/open-risks.json"})
        if label == "converter":
            expected.add("project-0001/proposal.json")
        assert {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()} == expected
        for path in expected:
            copy = folder / path
            assert not copy.is_symlink() and copy.stat().st_nlink == 1
            assert copy.read_bytes() == (root / source / path).read_bytes()

    report = _read(root / "fleet/fleet.json")
    assert report["counts"] == {"services": 4, "available": 4, "unavailable": 0, "partial": 4,
                                "projects": 6, "findings": 4, "unconfirmed": 0, "groups": 4, "kev": 1, "critical": 0}
    assert {row["name"]: row["findings"] for row in report["services"]} == {
        "storefront": 2, "inventory": 0, "converter": 1, "renderer": 1}
    assert {g["advisory"]: g["services"] for g in report["groups"]} == {
        "EXAMPLE-GO": ["storefront"], "EXAMPLE-LATER": ["storefront"], "CVE-2099-1111": ["converter"],
        "EXAMPLE-CONTROL": ["renderer"]}
    assert report["groups"][0]["kev"] and report["groups"][0]["epss"] == 0.125
    before = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in services.rglob("*") if p.is_file()}
    output = root / "fleet-review"
    assert fleet.main([str(services), "-o", str(output)]) == 0
    assert _read(output / "fleet.json") == report
    assert (output / "index.html").read_bytes() == (root / "fleet/index.html").read_bytes()
    assert {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in services.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("issue", ["hard_link", "modified_report", "existing_services", "fleet_failed"])
def test_fleet_errors_stop_the_walkthrough_before_publishing_the_overview(tmp_path, monkeypatch, issue):
    root = tmp_path / "extended"
    run = demo_extended.run

    def prepare(folder):
        assert run(folder) == 0
        if issue == "hard_link":
            lstat = Path.lstat

            def linked(path, *args, **kwargs):
                if path == folder / "watch/findings.json":
                    return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2, st_file_attributes=0)
                return lstat(path, *args, **kwargs)

            monkeypatch.setattr(Path, "lstat", linked)
        elif issue == "modified_report":
            target = folder / "migration/project-0001/sbom.json"
            target.write_bytes(target.read_bytes() + b" ")
        elif issue == "existing_services":
            (folder / "services").mkdir()
            (folder / "services/unrelated").write_bytes(b"untouched")
        return 0

    def refuse(args):
        assert issue == "fleet_failed"
        assert args == [str(root / "services"), "-o", str(root / "fleet")]
        return 3

    monkeypatch.setattr(demo_extended, "run", prepare)
    monkeypatch.setattr(fleet, "main", refuse)
    assert demo.main(["--extended", "-o", str(root)]) == (3 if issue == "fleet_failed" else 4)
    assert not (root / "index.html").exists()
    if issue == "existing_services":
        assert (root / "services/unrelated").read_bytes() == b"untouched"
    elif issue in {"modified_report", "hard_link"}:
        assert not (root / "services").exists()


def test_extended_examples_use_local_inputs_and_only_write_the_rust_lock(tmp_path, monkeypatch, capsys):
    original = demo_extended.ci.main
    scans = []

    def scan(args):
        source = Path(args[0])
        assert "--offline" in args
        for opt in ("--advisories", "--cargo-releases", "--releases", "--python-migration", "--kev", "--epss",
                    "--mitigations", "--mitigation-rule"):
            if opt in args:
                assert Path(args[args.index(opt) + 1]).parent == tmp_path / "extended-data"
        if source.name == "control-app":
            assert {"--mitigations", "--mitigation-rule"} <= set(args)
            assert not any(opt.startswith("--verify-") for opt in args)
        scans.append((source, "--apply" in args))
        return original(args)

    monkeypatch.setattr(demo_extended.ci, "main", scan)
    assert demo_extended.run(tmp_path) == 0
    assert "synthetic" in capsys.readouterr().out
    rust, python = tmp_path / "rust", tmp_path / "python-app"
    flags = tmp_path / "control-app"
    assert scans == [(rust, True), (rust, False), (python, False), (flags, False)]
    before, after, migration = (tmp_path / name for name in ("rust-before", "rust-after", "migration"))
    control, data = tmp_path / "control", tmp_path / "extended-data"
    for directory in (before, after, migration, control):
        assert (directory / "index.html").is_file()
        assert _read(directory / "summary.json")["coverage"] == "partial"
        assert not _read(directory / "summary.json")["errors"]

    original_match, = _read(before / "findings.json")
    assert original_match["cve"] == "EXAMPLE-RUST"
    assert [s["purl"] for s in original_match["dependency_paths"][0]["steps"]] == [
        "pkg:cargo/outer@1.0.0", "pkg:cargo/leaf@1.2.0",
    ]
    assert _read(before / "summary.json")["applied"] == ["Cargo.lock"]
    proposal = _read(before / "project-0001/proposal.json")
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    assert proposal["verification"] == "metadata_only" and proposal["project_tests"] == "not_run"
    assert proposal["after_sha256"] == hashlib.sha256((rust / "Cargo.lock").read_bytes()).hexdigest()
    assert _read(after / "findings.json") == []
    assert _read(after / "summary.json")["projects"][0]["packages"] == [
        "pkg:cargo/leaf@1.2.1", "pkg:cargo/outer@1.0.0",
    ]

    app = (python / "app.py").read_bytes()
    assert app == b"import demo\n\ndef convert(x):\n    return demo.old(x)\n"
    assert (python / "requirements.txt").read_bytes() == b"demo==1.2.0\n"
    assert {path.name for path in python.iterdir()} == {"app.py", "requirements.txt"}
    summary = _read(migration / "summary.json")
    assert not summary["applied"] and summary["findings"] == 1
    assert set(summary["risk"]["sources"]) == {"epss", "kev"}
    assert all(src["transport"] == "local" for src in summary["risk"]["sources"].values())
    finding, = _read(migration / "findings.json")
    assert finding["cve"] == "CVE-2099-1111" and "EXAMPLE-MIGRATION" in finding["aliases"]
    assert finding["risk"]["kev"]["status"] == "listed" and finding["risk"]["epss"]["max_probability"] == 0.125
    assert finding["reachability"]["is_reachable"] is None
    record = _read(migration / "migration.json")
    assert record["status"] == "preview" and record["target_purl"] == "pkg:pypi/demo@1.3.0"
    assert record["before_sha256"] == hashlib.sha256(app).hexdigest()
    edit, = record["edits"]
    assert app[edit["start_byte"]:edit["end_byte"]] == b"old" and edit["after"] == "new"
    regression = (migration / "regression.py").read_bytes()
    assert b"app.convert" in regression and record["regression_sha256"] == hashlib.sha256(regression).hexdigest()
    html = (migration / "index.html").read_text(encoding="utf-8")
    assert "KEV listed" in html and "EPSS 12.5%" in html

    assert {path.name for path in flags.iterdir()} == {"feature-flags.json", "requirements.txt"}
    assert (flags / "requirements.txt").read_bytes() == b"demo-render==1.0.0\n"
    raw = (flags / "feature-flags.json").read_bytes()
    assert json.loads(raw)["options"] == {"renderPreviews": True, "keepHistory": True}
    rule = _read(data / "control-rule.json")
    assert rule["keys"] == ["options", "renderPreviews"]
    assert rule["before_sha256"] == hashlib.sha256(raw).hexdigest()
    assert rule["after_sha256"] == hashlib.sha256(raw.replace(b"true", b"false", 1)).hexdigest()
    assert rule["mitigations_sha256"] == hashlib.sha256((data / "control-policy.json").read_bytes()).hexdigest()
    summary = _read(control / "summary.json")
    assert summary["findings"] == 1 and not summary["applied"] and "verification" not in summary
    assert not (control / "verification.json").exists()
    change = _read(control / "mitigation-control.json")
    assert change == summary["mitigation_control"] and change["status"] == "proposed"
    assert change["effect"] == "unverified" and change["project_tests"] == "not_run"
    assert change["rule_sha256"] == hashlib.sha256((data / "control-rule.json").read_bytes()).hexdigest()
    risk, = _read(control / "project-0001/open-risks.json")
    finding, = _read(control / "findings.json")
    assert finding["purl"] == risk["purl"] == "pkg:pypi/demo-render@1.0.0"
    assert finding["cve"] == risk["advisory"] == "EXAMPLE-CONTROL"
    assert risk["status"] == "open" and risk["fix_status"] == "no_fix_available"
    assert risk["candidate_version"] is None and risk["next_action"]["kind"] == "verify_mitigation"
    assert risk["mitigation_status"] == "active" and risk["mitigation"]["review_by"] == change["review_by"]
    assert "The advisory remains open" in (control / "index.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("existing", ["rust/Cargo.lock", "control-app/feature-flags.json", "extended-data/control-rule.json"])
def test_preexisting_checkout_is_never_used_for_the_example(tmp_path, monkeypatch, existing):
    original = tmp_path / existing
    original.parent.mkdir()
    original.write_bytes(b"existing content")
    monkeypatch.setattr(demo_extended.ci, "main", lambda args: pytest.fail("Unexpected scan"))
    assert demo_extended.run(tmp_path) == 4
    assert original.read_bytes() == b"existing content"


def test_failed_ci_step_stops_demo_with_the_same_status(tmp_path, monkeypatch):
    calls = []

    def fail(args):
        calls.append(args)
        return 3

    monkeypatch.setattr(demo_extended.ci, "main", fail)
    assert demo_extended.run(tmp_path) == 3 and len(calls) == 1


@pytest.mark.parametrize("change", ["unexpected_write", "incorrect_count", "changed_flag", "closed_risk"])
def test_demo_does_not_report_success_for_inconsistent_outputs(tmp_path, monkeypatch, change):
    original = demo_extended.ci.main

    def inconsistent(args):
        status = original(args)
        if "--python-migration" in args and change in {"unexpected_write", "incorrect_count"}:
            if change == "unexpected_write":
                (tmp_path / "python-app/app.py").write_bytes(b"unexpected change\n")
            else:
                summary = tmp_path / "rust-after/summary.json"
                summary.write_text(json.dumps({**_read(summary), "findings": 1}), encoding="utf-8")
        if "--mitigation-rule" in args:
            if change == "changed_flag":
                (tmp_path / "control-app/feature-flags.json").write_bytes(b"{}")
            elif change == "closed_risk":
                report = tmp_path / "control/project-0001/open-risks.json"
                risk, = _read(report)
                report.write_text(json.dumps([{**risk, "status": "closed"}]), encoding="utf-8")
        return status

    monkeypatch.setattr(demo_extended.ci, "main", inconsistent)
    assert demo_extended.run(tmp_path) == 4


def test_overview_refuses_to_describe_an_applied_control_as_a_preview(tmp_path):
    folder = tmp_path / "extended"
    assert demo.main(["--extended", "-o", str(folder)]) == 0
    report = folder / "control/mitigation-control.json"
    report.write_text(json.dumps({**_read(report), "status": "applied"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unexpected demo outcome"):
        demo_report.write_overview(folder)
