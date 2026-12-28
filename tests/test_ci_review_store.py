"""Exercise indexed and explicit sealed builds through the offline CI entry point."""
import hashlib
import shutil
import tempfile

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, _scan, bundle, project
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_review_provenance import _REPO, _REVISION, _digest, _options, sealed


def _index(store, *rows):
    path = write(store / "index.json", {"schema_version": 1, "builds": rows})
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def indexed(sealed, tmp_path):
    store = tmp_path / "private-store"
    digest = _digest(sealed)
    directory = store / digest
    shutil.copytree(sealed.config.parent, directory)
    row = dict(repository=_REPO, revision=_REVISION, run_id="438", manifest_sha256=digest)
    other = dict(row, revision="c" * 40, manifest_sha256="d" * 64)
    pin = _index(store, other, row)
    options = ["--evidence-store", str(store), "--evidence-index-sha256", pin,
               "--evidence-repository", _REPO, "--evidence-revision", _REVISION]
    return directory, row, options


def test_index_selects_the_same_verified_build_and_policy(sealed, indexed, monkeypatch):
    directory, row, options = indexed
    before = snapshot(sealed.root), snapshot(directory.parent)
    # V8 script URLs are absolute. Compare both modes at the same restored location.
    direct = _options(sealed)
    direct[1] = str(directory)
    explicit, *baseline = _scan(sealed, monkeypatch, "explicit", *direct)
    automatic, *actual = _scan(sealed, monkeypatch, "indexed", *options)
    assert actual == baseline  # Findings, open risks and SARIF.
    for key in ("projects", "policy", "status", "exit_code", "versions_checked", "coverage",
                "findings", "evidence_provenance"):
        assert automatic[key] == explicit[key]
    provenance = automatic["evidence_provenance"]
    assert provenance["status"] == "verified" and provenance["runtime_proven"] is False
    assert provenance["ecosystem"] == sealed.ecosystem
    for key in ("manifest_sha256", "run_id", "revision"):
        assert provenance[key] == row[key]
    finding = actual[0]
    assert finding["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    assert finding["test_evidence"]["status"] == ("unknown" if sealed.ecosystem == "npm" else sealed.observed)
    out = sealed.root.parent / "indexed"
    assert "Approved evidence verified" in (out / "index.html").read_text(encoding="utf-8")
    for raw in snapshot(out).values():
        assert all(value.encode() not in raw for value in (_REPO, "private-store", options[3]))
    assert before == (snapshot(sealed.root), snapshot(directory.parent))


def test_default_output_is_external_and_verified(sealed, indexed, tmp_path, monkeypatch):
    directory, row, options = indexed
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.chdir(sealed.root)
    before = snapshot(sealed.root), snapshot(directory.parent)
    assert ci.main([".", "--offline", "--advisories", str(sealed.db), *options]) == 0
    summary, = tmp_path.glob("depreach-*/summary.json")
    provenance = read(summary)["evidence_provenance"]
    assert provenance["status"] == "verified" and provenance["manifest_sha256"] == row["manifest_sha256"]
    assert before == (snapshot(sealed.root), snapshot(directory.parent))


def _reject(sealed, options, monkeypatch, capsys, reason, output=None):
    def forbidden(*args, **kwargs):
        pytest.fail("Rejected evidence must not fall back to a scan")

    monkeypatch.setattr(ci, "_scan_projects", forbidden)
    output = output or sealed.root.parent / "rejected"
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, sealed.root, sealed.db, output, *options)
    assert exc.value.code == 2 and not output.exists()
    error = capsys.readouterr().err
    assert reason in error
    assert all(value not in error for value in (_REPO, "private-store", "private-bundle", "private-value"))


@pytest.mark.parametrize("change", ["wrong_pin", "ambiguous", "no_match", "wrong_repo", "missing_build",
                                    "wrong_run", "receipt", "missing_receipt", "installed", "coverage",
                                    "source", "target"])
def test_no_fallback_to_unverified_or_other_builds(sealed, indexed, monkeypatch, capsys, change):
    directory, row, options = indexed
    reason = "Cannot select a unique approved build"
    if change == "wrong_pin":
        options[3] = "0" * 64
    elif change == "ambiguous":
        options[3] = _index(directory.parent, row, dict(row, run_id="439", manifest_sha256="a" * 64))
    elif change == "no_match":
        options[-1] = "b" * 40
    elif change == "wrong_repo":
        options[5] = _REPO.upper()
    elif change == "missing_build":
        directory.rename(directory.with_name("e" * 64))
    elif change == "wrong_run":
        options[3] = _index(directory.parent, dict(row, run_id="439"))
        reason = "evidence_identity_mismatch"
    elif change == "receipt":
        path = directory / "provenance.json"
        write(path, {**read(path), "repository": "example/private-value"})
        reason = "evidence_digest_mismatch"
    elif change == "missing_receipt":
        (directory / "provenance.json").unlink()
        reason = "Cannot verify approved evidence"
    elif change == "target":
        options += ["--target-cpu", "arm64"] if sealed.ecosystem == "npm" else ["--python-version", "3.9"]
        reason = "evidence_target_mismatch"
    else:
        path = {"installed": directory / sealed.source.relative_to(sealed.config.parent),
                "coverage": directory / "coverage.json",
                "source": sealed.root / ("app.py" if sealed.ecosystem == "pypi" else "main.cjs")}[change]
        path.write_bytes(path.read_bytes() + b"\n")
        reason = "evidence_inputs_changed"
    _reject(sealed, options, monkeypatch, capsys, reason)


def test_receipt_replaced_during_scan_cannot_receive_verified_results(sealed, indexed, monkeypatch, tmp_path):
    directory, _, options = indexed
    original = ci._scan_projects

    def replace_receipt(*args, **kwargs):
        result = original(*args, **kwargs)
        path = directory / "provenance.json"
        write(tmp_path / "replacement.json", {**read(path), "run_id": "439"}).replace(path)
        return result

    monkeypatch.setattr(ci, "_scan_projects", replace_receipt)
    output = tmp_path / "changed"
    assert _cli(monkeypatch, sealed.root, sealed.db, output, *options) == 4
    report = read(output / "summary.json")
    assert report["errors"][0]["stage"] == "evidence_provenance"
    assert "evidence_provenance" not in report and not report["projects"] and not report["findings"]
    assert "Approved evidence verified" not in (output / "index.html").read_text(encoding="utf-8")
    assert not (output / "project-0001").exists()
    assert not list(output.rglob("plan.json"))
    assert not list(output.rglob("open-risks.json"))
    assert not [row["purl"] for path in output.glob("*/findings.json") for row in read(path)]


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("flag", ["store", "index-sha256", "repository", "revision"])
@pytest.mark.parametrize("action", ["omit", "repeat"])
def test_exactly_one_of_each_index_argument(sealed, indexed, monkeypatch, capsys, flag, action):
    _, _, options = indexed
    i = options.index("--evidence-" + flag)
    if action == "omit":
        del options[i:i + 2]
    else:
        options.extend(options[i:i + 2])
    _reject(sealed, options, monkeypatch, capsys, "Use --evidence-store")


@pytest.mark.parametrize("bundle", ["pypi"], indirect=True)
@pytest.mark.parametrize("flag", ["--reachability-dir", "--reviewed-evidence", "--evidence-run-id",
                                  "--evidence-sha256", "--apply", "--python-reviewed-targets"])
def test_store_rejects_mixed_inputs_even_when_they_agree(sealed, indexed, monkeypatch, capsys, flag):
    directory, row, options = indexed
    extra = {"--reachability-dir": str(directory), "--reviewed-evidence": str(sealed.config),
             "--evidence-run-id": row["run_id"], "--evidence-sha256": row["manifest_sha256"],
             "--python-reviewed-targets": str(directory / "reviewed.json")}
    options += [flag] if flag == "--apply" else [flag, extra[flag]]
    reason = "dedicated read-only scan" if flag in {"--apply", "--python-reviewed-targets"} else "Use --evidence-store"
    _reject(sealed, options, monkeypatch, capsys, reason)


@pytest.mark.parametrize("location", ["store", "checkout"])
def test_output_cannot_overlap_approved_inputs(sealed, indexed, monkeypatch, capsys, location):
    directory, _, options = indexed
    if location == "store":
        output = directory.parent / "reports"
        reason = "Cannot select a unique approved build"
    else:
        output = sealed.root / "reports"
        reason = "outside the project"
    _reject(sealed, options, monkeypatch, capsys, reason, output)
