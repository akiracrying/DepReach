"""Verify the additional demo through the normal, entirely offline CI pipeline."""
import hashlib
import json
import sys
from pathlib import Path

import pytest
from packaging.markers import default_environment

from scripts import demo, demo_extended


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


def test_extended_cli_keeps_the_ordinary_demo_and_adds_three_reports(tmp_path):
    root = tmp_path / "extended"
    assert demo.main(["--extended", "-o", str(root)]) == 0
    assert (root / "index.html").is_file()
    for folder in ("before", "after", "watch", "rust-before", "rust-after", "migration"):
        assert (root / folder / "index.html").is_file()
        assert (root / folder / "summary.json").is_file()
    assert _read(root / "before/summary.json")["findings"] == 3
    assert _read(root / "after/summary.json")["findings"] == 1
    assert _read(root / "migration/migration.json")["status"] == "preview"


def test_extended_examples_use_local_inputs_and_only_write_the_rust_lock(tmp_path, monkeypatch, capsys):
    original = demo_extended.ci.main
    scans = []

    def scan(args):
        source = Path(args[0])
        assert "--offline" in args
        for opt in ("--advisories", "--cargo-releases", "--releases", "--python-migration", "--kev", "--epss"):
            if opt in args:
                assert Path(args[args.index(opt) + 1]).parent == tmp_path / "extended-data"
        scans.append((source, "--apply" in args))
        return original(args)

    monkeypatch.setattr(demo_extended.ci, "main", scan)
    assert demo_extended.run(tmp_path) == 0
    assert "synthetic" in capsys.readouterr().out
    rust, python = tmp_path / "rust", tmp_path / "python-app"
    assert scans == [(rust, True), (rust, False), (python, False)]
    before, after, migration = (tmp_path / name for name in ("rust-before", "rust-after", "migration"))
    for directory in (before, after, migration):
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


def test_preexisting_checkout_is_never_used_for_the_example(tmp_path, monkeypatch):
    rust = tmp_path / "rust"
    rust.mkdir()
    lock = rust / "Cargo.lock"
    lock.write_bytes(b"existing lock")
    monkeypatch.setattr(demo_extended.ci, "main", lambda args: pytest.fail("Unexpected scan"))
    assert demo_extended.run(tmp_path) == 4
    assert lock.read_bytes() == b"existing lock"


def test_failed_ci_step_stops_demo_with_the_same_status(tmp_path, monkeypatch):
    calls = []

    def fail(args):
        calls.append(args)
        return 3

    monkeypatch.setattr(demo_extended.ci, "main", fail)
    assert demo_extended.run(tmp_path) == 3 and len(calls) == 1


@pytest.mark.parametrize("change", ["unexpected_write", "incorrect_count"])
def test_demo_does_not_report_success_for_inconsistent_outputs(tmp_path, monkeypatch, change):
    original = demo_extended.ci.main

    def inconsistent(args):
        status = original(args)
        if "--python-migration" in args:
            if change == "unexpected_write":
                (tmp_path / "python-app/app.py").write_bytes(b"unexpected change\n")
            else:
                summary = tmp_path / "rust-after/summary.json"
                summary.write_text(json.dumps({**_read(summary), "findings": 1}), encoding="utf-8")
        return status

    monkeypatch.setattr(demo_extended.ci, "main", inconsistent)
    assert demo_extended.run(tmp_path) == 4
