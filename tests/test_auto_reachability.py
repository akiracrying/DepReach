"""Verify automatic entry point selection through the offline CI and explain commands."""
import shutil

import pytest

from scripts.npm_paths import instance_ref
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, _scan, bundle, project
from tests.test_ci_explain import snapshot
from tests.test_ci_explain_reach import _explain
from tests.test_fleet import offline
from tests.test_node_reviewed import INNER, OTHER


def _static_only(bundle):
    directory = bundle.config.parent
    for name in ("coverage.json", "installed"):
        (directory / name).rename(directory.parent / ("unused-" + name))


@pytest.mark.parametrize("mode", ["static", "covered", "stale"])
def test_automatic_entry_matches_explicit_evidence_and_preserves_gate(bundle, monkeypatch, capsys, mode):
    directory = bundle.config.parent
    if mode == "static":
        _static_only(bundle)
    if mode == "stale":
        bundle.source.write_bytes(bundle.source.read_bytes() + b"\n")
    explicit = bundle.review + (bundle.extra if mode != "static" else [])
    direct, *baseline = _scan(bundle, monkeypatch, "manual", *explicit)
    # Even an unrelated malformed descriptor must never select the trusted inputs.
    bundle.config.rename(directory / "bundle.json").write_bytes(b"invalid descriptor")
    before = snapshot(bundle.root), snapshot(directory)
    actual, row, risk, sarif = _scan(bundle, monkeypatch, "automatic", "--reachability-dir", str(directory))
    assert [row, risk, sarif] == baseline
    assert direct["policy"] == actual["policy"]
    service, = actual["projects"]
    assert service == {**direct["projects"][0], "entrypoint_discovery": {"mode": "automatic", "count": 1}}
    static = row["reviewed_static_evidence"]
    assert static["status"] == "reviewed_static_path" and static["witnesses"]
    assert not static["runtime_proven"] and static["is_reachable"] is None
    run = bundle.root.parent / "automatic"
    assert "Automatic entry point discovery" in (run / "index.html").read_text(encoding="utf-8")
    if mode == "static":
        assert "test_evidence" not in row
    else:
        expected = "unknown" if mode == "stale" else bundle.observed
        assert row["test_evidence"]["status"] == expected
        assert row["test_evidence"]["is_reachable"] is None
        assert not row["test_evidence"]["runtime_proven"]
    preview, _ = _explain(run, monkeypatch, capsys, "--dry-run")
    assert preview["dry_run"] and preview["status"] == "preview"
    entry, = preview["entries"]
    assert entry["evidence"][0]["value"]["paths"] == len(static["witnesses"])
    assert (snapshot(bundle.root), snapshot(directory)) == before


def test_declared_import_only_entry_takes_precedence_over_a_conventional_call(bundle, monkeypatch):
    _static_only(bundle)
    if bundle.ecosystem == "pypi":
        (bundle.root / "pyproject.toml").write_bytes(b'[project.scripts]\nlaunch = "cli:start"\n')
        (bundle.root / "cli.py").write_bytes(b"from outer.api import forward\n\ndef start():\n    return 0\n")
    else:
        manifest = bundle.root / "package.json"
        write(manifest, {**read(manifest), "main": "./cli.cjs"})
        (bundle.root / "cli.cjs").write_bytes(b"const outer = require('outer');\n")
    summary, row, _, _ = _scan(bundle, monkeypatch, "declared", "--reachability-dir", str(bundle.config.parent))
    assert not summary["skipped"]
    assert summary["projects"][0]["entrypoint_discovery"] == {"mode": "automatic", "count": 1}
    evidence = row["reviewed_static_evidence"]
    assert evidence["status"] == "unknown" and evidence["is_reachable"] is None
    assert evidence["reasons"] and not evidence["witnesses"]


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_one_npm_call_cannot_prove_a_call_into_another_copy(bundle, monkeypatch, capsys):
    _static_only(bundle)
    # Both parents import the exact same version. Only the nested copy is called.
    (bundle.root / "main.cjs").write_bytes(
        b"const lib = require('inner');\nconst outer = require('outer'); outer.start();\n")
    _, row, _, sarif = _scan(bundle, monkeypatch, "two-copies", "--reachability-dir", str(bundle.config.parent))
    assert set(row["component_refs"]) == {instance_ref(INNER), instance_ref(OTHER)}
    evidence = row["reviewed_static_evidence"]
    witness, = evidence["witnesses"]
    assert witness["component_ref"] == instance_ref(INNER)
    assert "reviewed_instance_path_unconfirmed" in evidence["reasons"]
    assert evidence["is_reachable"] is None and not evidence["runtime_proven"]
    assert sarif["runs"][0]["results"][0]["properties"]["reviewedStaticEvidence"] == evidence
    data, _ = _explain(bundle.root.parent / "two-copies", monkeypatch, capsys, "--dry-run")
    static = data["entries"][0]["evidence"][0]["value"]
    assert static["instances"] == 2 and static["paths"] == 1


@pytest.mark.parametrize("case", [
    "relative", "internal", "missing_catalog", "missing_archives", "missing_install", "missing_coverage",
    "ambiguous", "missing_entry", "mixed_root", "apply", "draft", "compare", "repeated", "explicit",
])
def test_ambiguous_or_unsafe_request_is_rejected_before_output(bundle, tmp_path, monkeypatch, capsys, case):
    directory = bundle.config.parent
    output = tmp_path / "unused-output"
    missing = {"missing_catalog": "reviewed.json", "missing_archives": "archives",
               "missing_install": "installed", "missing_coverage": "coverage.json"}
    if case in missing:
        (directory / missing[case]).rename(tmp_path / "absent")
    elif case == "internal":
        directory = shutil.copytree(directory, bundle.root / "private-bundle")
    elif case == "relative":
        monkeypatch.chdir(tmp_path)
        directory = directory.relative_to(tmp_path)
    elif case == "ambiguous":
        name = "main.py" if bundle.ecosystem == "pypi" else "index.js"
        (bundle.root / name).write_bytes(b"def main(): pass\n" if name.endswith(".py") else b"module.exports = {};")
    elif case == "missing_entry":
        name = "app.py" if bundle.ecosystem == "pypi" else "main.cjs"
        (bundle.root / name).rename(tmp_path / "disabled")
    elif case == "mixed_root":
        name = "package-lock.json" if bundle.ecosystem == "pypi" else "requirements.txt"
        (bundle.root / name).write_bytes(b"")
    flags = {
        "apply": ["--apply"], "draft": ["--github-draft"], "compare": ["--base-root", str(bundle.root)],
        "repeated": ["--reachability-dir", str(directory)], "explicit": ["--reviewed-evidence", str(bundle.config)],
    }
    before = snapshot(tmp_path)
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, bundle.root, bundle.db, output, "--reachability-dir", str(directory), *flags.get(case, []))
    assert exc.value.code == 2 and not output.exists()
    assert snapshot(tmp_path) == before
    assert "private-bundle" not in capsys.readouterr().err


@pytest.mark.parametrize("name", ["reviewed.json", "coverage.json"])
def test_malformed_evidence_cannot_be_silently_dropped(bundle, monkeypatch, tmp_path, name):
    directory = bundle.config.parent
    (directory / name).write_bytes(b'{"private-source-marker":')
    output = tmp_path / "bad-report"
    before = snapshot(directory)
    code = _cli(monkeypatch, bundle.root, bundle.db, output, "--reachability-dir", str(directory))
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == 4 and summary["errors"] and not summary["applied"]
    assert not any(b"private-source-marker" in raw for raw in snapshot(output).values())
    assert snapshot(directory) == before


def test_automatic_entry_does_not_hide_another_unlocked_service(bundle, tmp_path, monkeypatch):
    _static_only(bundle)
    if bundle.ecosystem == "pypi":
        (bundle.root / "pyproject.toml").write_bytes(b'[project.scripts]\nlaunch = "app:main"\n')
    service = bundle.root / "other"
    service.mkdir()
    (service / "Cargo.toml").write_bytes(b"[package]\n")
    output = tmp_path / "multiple"
    before = snapshot(bundle.root)
    code = _cli(monkeypatch, bundle.root, bundle.db, output, "--reachability-dir", str(bundle.config.parent))
    summary = read(output / "summary.json")
    error, = summary["errors"]
    assert code == summary["exit_code"] == 4 and error["stage"] == "reviewed_evidence"
    assert not summary["projects"] and not summary["applied"] and not summary["findings"]
    assert snapshot(bundle.root) == before
