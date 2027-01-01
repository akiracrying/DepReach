from dataclasses import replace
from datetime import datetime, timezone

import subprocess
import sys

import pytest

from scripts import ci, protection_cleanup as api, temporary_protection_demo as fixture
from tests.test_protection_evidence import _digest, _example, _read, _write
from tests.test_temporary_protection import PROTECTED, SOURCE


def _copy(number, service, version):
    return api.Installation(
        f"project-{number:04d}", service + "/uv.lock",
        "pkg:pypi/fictional-preview@1.0.0", "python:fictional-preview@1.0.0#1",
        "pkg:pypi/fictional-preview@" + version, "python:fictional-preview@" + version + "#1",
    )


def _reports(base, variant=None):
    _example(base)
    root = base / "app"
    (root / "web/audio.py").write_bytes(PROTECTED)
    snapshot = base / "snapshot.json"
    records = _read(snapshot)
    records[0]["affected"][0] = dict(package=records[0]["affected"][0]["package"], ranges=[
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}])
    if variant == "unrelated":
        records[0]["id"] = "OTHER"
    _write(snapshot, records)
    for service, version in (("web", "1.1.0"), ("worker", "1.2.0")):
        if service == "worker" and variant == "dropped":
            (root / service / "uv.lock").unlink()
            (root / service / "pyproject.toml").unlink()
            continue
        if service == "worker" and variant == "mixed":
            version = "1.0.0"
        lock = fixture._lock(version)
        if service == "worker" and variant == "replacement":
            lock = lock.replace(b"demo-app", b"other-service")
            (root / service / "pyproject.toml").write_bytes(fixture.PROJECT.replace(b"demo-app", b"other-service"))
        if service == "worker" and variant == "renamed":
            lock = lock.replace(b"fictional-preview", b"unrelated")
            (root / service / "pyproject.toml").write_bytes(
                fixture.PROJECT.replace(b"fictional-preview", b"unrelated"))
        (root / service / "uv.lock").write_bytes(lock)
    current = base / "current"
    assert ci.main([str(root), "--offline", "--advisories", str(snapshot), "-o", str(current)]) == 0
    return dict(root=root, source="web/audio.py", rule_path=base / "rule.json", rule_sha256=_digest(base / "rule.json"),
                prior_report=base / "report", prior_sha256=_digest(base / "report/summary.json"),
                current_report=current, current_sha256=_digest(current / "summary.json"),
                scanned_on=datetime.now(timezone.utc).date().isoformat(), snapshot=snapshot,
                installations=(_copy(1, "web", "1.1.0"), _copy(2, "worker", "1.2.0")))


@pytest.mark.parametrize("service", ["web", "worker"])
def test_clean_upgrade_at_same_path_cannot_replace_service(tmp_path, service):
    args = _reports(tmp_path)
    root = args["root"]
    for filename in ("pyproject.toml", "uv.lock"):
        path = root / service / filename
        original = path.read_bytes()
        assert b"demo-app" in original
        path.write_bytes(original.replace(b"demo-app", b"other-service"))

    current = tmp_path / "replacement"
    assert ci.main([str(root), "--offline", "--advisories", str(args["snapshot"]), "-o", str(current)]) == 0
    args.update(current_report=current, current_sha256=_digest(current / "summary.json"))
    assert _read(current / "findings.json") == []
    item, = [i for i in args["installations"] if i.manifest == service + "/uv.lock"]
    before = _read(args["prior_report"] / item.project / "sbom.json")
    after = _read(current / item.project / "sbom.json")
    assert before["metadata"]["component"]["name"] == "demo-app"
    assert after["metadata"]["component"]["name"] == "other-service"
    assert any(c["purl"] == item.fixed_purl and c["bom-ref"] == item.fixed_ref for c in after["components"])
    with pytest.raises(ValueError, match="Cleanup proposal withheld"):
        api.propose(**args)


@pytest.mark.parametrize("field,value", [
    ("name", ""), ("name", None), ("type", "library"), ("bom-ref", "other"), ("version", ""),
])
def test_invalid_root_even_if_repeated_in_both_reports(field, value):
    component = {"type": "application", "name": "demo-app", "bom-ref": "python:root", "version": "0.1.0"}
    component[field] = value
    with pytest.raises(ValueError):
        api._service({"metadata": {"component": component}})


def test_two_independently_reviewed_versions_return_only_bytes(tmp_path, monkeypatch):
    args = _reports(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    def forbidden(*args, **kwargs):
        pytest.fail("No network, execution or new scan")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr(ci, "main", forbidden)
    assert api.propose(**args) == SOURCE
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("variant", ["mixed", "dropped", "renamed", "unrelated"])
def test_negative_rescan_is_insufficient(tmp_path, variant):
    args = _reports(tmp_path, variant)
    if variant != "mixed":
        assert _read(args["current_report"] / "findings.json") == []
    with pytest.raises(ValueError, match="Cleanup proposal withheld"):
        api.propose(**args)


@pytest.mark.parametrize("problem", [
    "prior_sha256", "current_sha256", "rule_sha256", "stale", "partial", "scope", "duplicate",
    "wrong_version", "wrong_ref", "old_ref", "different_package", "wrong_manifest",
    "source", "lock", "snapshot", "prior_risk", "sbom", "missing_findings", "wrong_project",
])
def test_evidence_and_scope_drift(tmp_path, problem):
    args = _reports(tmp_path)
    first, second = args["installations"]
    if problem.endswith("_sha256"):
        args[problem] = "0" * 64
    elif problem == "stale":
        args["scanned_on"] = "2001-01-01"
    elif problem == "partial":
        path = args["current_report"] / "summary.json"
        args["current_sha256"] = _digest(_write(path, dict(_read(path), coverage="partial")))
    elif problem == "scope":
        args["installations"] = (first,)
    elif problem == "duplicate":
        args["installations"] = (first, second, second)
    elif problem == "source":
        (tmp_path / "app/web/audio.py").write_bytes(PROTECTED + b"\n")
    elif problem == "lock":
        (tmp_path / "app/worker/uv.lock").write_bytes(fixture._lock("1.0.0"))
    elif problem == "snapshot":
        args["snapshot"].write_bytes(fixture.SNAPSHOT)
    elif problem == "prior_risk":
        (args["prior_report"] / "project-0002/open-risks.json").write_bytes(b"[]")
    elif problem == "sbom":
        (args["current_report"] / "project-0002/sbom.json").write_bytes(b"{}")
    elif problem == "missing_findings":
        (args["current_report"] / "project-0002/findings.json").unlink()
    else:
        changes = {
            "wrong_version": dict(fixed_purl=first.fixed_purl),
            "wrong_ref": dict(fixed_ref=first.fixed_ref),
            "old_ref": dict(affected_ref="python:fictional-preview@1.0.0#2"),
            "different_package": dict(fixed_purl="pkg:pypi/other@1.2.0"),
            "wrong_manifest": dict(manifest=first.manifest),
            "wrong_project": dict(project=first.project),
        }
        args["installations"] = (first, replace(second, **changes[problem]))
    with pytest.raises(ValueError, match="Cleanup proposal withheld"):
        api.propose(**args)


def test_late_drift_withholds_bytes(tmp_path, monkeypatch):
    args = _reports(tmp_path)
    transition = api._transition

    def change(*values):
        name = transition(*values)
        (args["root"] / "web/audio.py").write_bytes(SOURCE)
        return name

    monkeypatch.setattr(api, "_transition", change)
    with pytest.raises(ValueError, match="Cleanup proposal withheld"):
        api.propose(**args)


def _arguments(base, args):
    scope = {key: args[key] for key in ("prior_sha256", "current_sha256", "rule_sha256", "scanned_on")}
    scope["installations"] = [vars(item) for item in args["installations"]]
    _write(base / "cleanup.json", scope)
    return list(map(str, [args["root"], "--source", args["source"], "--rule", args["rule_path"],
                          "--prior-report", args["prior_report"], "--current-report", args["current_report"],
                          "--snapshot", args["snapshot"], "--scope", base / "cleanup.json",
                          "--candidate-dir", base / "export"]))


@pytest.mark.parametrize("variant", [None, "mixed", "replacement"])
def test_cleanup_module(tmp_path, variant):
    args = _reports(tmp_path, variant)
    command = [sys.executable, "-B", "-m", "scripts.protection_cleanup", *_arguments(tmp_path, args)]
    result = subprocess.run(command, capture_output=True, timeout=60)
    destination = tmp_path / "export"
    assert (args["root"] / args["source"]).read_bytes() == PROTECTED
    if variant:
        assert result.returncode == 1 and result.stderr.strip() == b"Cleanup proposal withheld."
        assert not destination.exists()
        return
    assert result.returncode == 0 and b"isolated testing" in result.stdout
    assert {p.name for p in destination.iterdir()} == {"candidate.py", "review.json"}
    assert (destination / "candidate.py").read_bytes() == SOURCE
    assert _read(destination / "review.json") == api.protection.preview(
        args["root"], args["source"], args["rule_path"], "limit_bytes", inverse=True)
    (destination / "candidate.py").write_bytes(b"keep")
    assert api.main(command[4:]) == 1
    assert (destination / "candidate.py").read_bytes() == b"keep"


@pytest.mark.parametrize("case", ["duplicate", "extra", "large", "inside", "missing", "stale",
                                   "wrong", "report_output", "changed"])
def test_reject_invalid_cleanup_scope(tmp_path, monkeypatch, case):
    args = _reports(tmp_path)
    argv = _arguments(tmp_path, args)
    path = tmp_path / "cleanup.json"
    data = _read(path)
    if case == "duplicate":
        path.write_bytes(b'{"scanned_on":"old",' + path.read_bytes()[1:])
    elif case == "large":
        path.write_bytes(path.read_bytes() + b" " * 65536)
    elif case == "inside":
        argv[-3] = str(_write(args["root"] / "scope.json", data))
    elif case == "report_output":
        argv[-1] = str(args["current_report"] / "export")
    elif case == "changed":
        export = api.protection._export

        def change(*params):
            path.write_bytes(path.read_bytes() + b" ")
            export(*params)

        monkeypatch.setattr(api.protection, "_export", change)
    else:
        if case == "extra":
            data["source"] = "other.py"
        elif case == "missing":
            data["installations"].pop()
        elif case == "stale":
            data["scanned_on"] = "2001-01-01"
        else:
            data["prior_sha256"] = "0" * 64
        _write(path, data)
    assert api.main(argv) == 1
    assert not (tmp_path / "export").exists() and not (args["current_report"] / "export").exists()
