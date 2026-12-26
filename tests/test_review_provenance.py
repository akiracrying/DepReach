"""Verify the approval boundary on two fully offline reviewed captures."""
import hashlib
import json
import shutil
import sys

import pytest

import depreach
from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, _scan, bundle, project
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline


_REPO = "example/private-repository"
_REVISION = "ab" * 20
_BUILD = ["--repository", _REPO, "--revision", _REVISION, "--run-id", "438"]
_APPROVAL = ["--evidence-repository", _REPO, "--evidence-revision", _REVISION, "--evidence-run-id", "438"]
_NODE = ["--target-os", "linux", "--target-cpu", "x64", "--node-version", "24.22.3", "--libc", "glibc"]


def _receipt(bundle):
    return bundle.config.with_name("provenance.json")


def _digest(bundle):
    return hashlib.sha256(_receipt(bundle).read_bytes()).hexdigest()


def _artifact(bundle, monkeypatch, *args, operation="seal", directory=None):
    target = _NODE if bundle.ecosystem == "npm" and operation == "seal" else []
    monkeypatch.setattr(sys, "argv", ["depreach", "evidence", operation, str(bundle.root), "--reachability-dir",
                                      str(directory or bundle.config.parent), *_BUILD, *target, *args])
    return depreach.main()


def _options(bundle):
    return ["--reachability-dir", str(bundle.config.parent), *_APPROVAL, "--evidence-sha256", _digest(bundle)]


@pytest.fixture
def sealed(bundle, monkeypatch, capsys):
    bundle.config.unlink()
    assert _artifact(bundle, monkeypatch) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "sealed", "manifest_sha256": _digest(bundle)}
    return bundle


def test_seal_verify_and_ci_are_equivalent_to_explicit_review(sealed, monkeypatch, capsys):
    b = sealed
    receipt = read(_receipt(b))
    assert receipt["format"] == "depreach.review-artifact" and receipt["schema_version"] == 1
    assert receipt["instances"] == (3 if b.ecosystem == "npm" else 2)
    assert receipt["targets"] == 1 and receipt["coverage"] is True
    assert str(b.root) not in str(receipt) and "inner" not in str(receipt)
    assert _artifact(b, monkeypatch, "--sha256", _digest(b), operation="verify") == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "verified" and not summary["runtime_proven"]
    assert summary["revision"] == _REVISION and summary["manifest_sha256"] == _digest(b)
    before = snapshot(b.root), snapshot(b.config.parent)
    target = _NODE if b.ecosystem == "npm" else []
    manual, *baseline = _scan(b, monkeypatch, "manual", *b.review, *b.extra, *target)
    automatic, *actual = _scan(b, monkeypatch, "approved", *_options(b))
    assert actual == baseline and manual["policy"] == automatic["policy"]
    assert automatic["evidence_provenance"] == summary
    assert automatic["projects"][0]["instances"] == receipt["instances"]
    assert actual[0]["test_evidence"]["status"] == b.observed
    out = b.root.parent / "approved"
    assert "Approved evidence verified" in (out / "index.html").read_text(encoding="utf-8")
    assert "Approved evidence" in (out / "summary.md").read_text(encoding="utf-8")
    assert not any(_REPO.encode() in raw for raw in snapshot(out).values())
    assert before == (snapshot(b.root), snapshot(b.config.parent))


def test_reproducible_across_new_directories_and_never_overwrites(sealed, tmp_path, monkeypatch):
    b = sealed
    copy = tmp_path / "restored"
    shutil.copytree(b.config.parent, copy)
    assert _artifact(b, monkeypatch, directory=copy) == 2
    assert (copy / "provenance.json").read_bytes() == _receipt(b).read_bytes()
    (copy / "provenance.json").unlink()
    assert _artifact(b, monkeypatch, directory=copy) == 0
    assert (copy / "provenance.json").read_bytes() == _receipt(b).read_bytes()


def test_standalone_verification_rejects_duplicate_identity(sealed, monkeypatch):
    with pytest.raises(SystemExit) as exc:
        _artifact(sealed, monkeypatch, "--revision", _REVISION, "--sha256", _digest(sealed), operation="verify")
    assert exc.value.code == 2


@pytest.mark.parametrize("change", ["repo", "revision", "run", "target", "digest", "no_approval", "partial",
                                    "duplicate", "unrelated", "missing", "extra_key", "catalog", "coverage",
                                    "archive", "source", "installation", "manifest", "extra_file"])
def test_stale_or_mixed_inputs_stop_before_creating_output(sealed, change, tmp_path, monkeypatch, capsys):
    b = sealed
    opts = _options(b)
    root, directory, path = b.root, b.config.parent, _receipt(b)
    if change == "repo":
        opts[3] = "example/unrelated"
    elif change == "revision":
        opts[5] = "bc" * 20
    elif change == "run":
        opts[7] = "1234"
    elif change == "target":
        opts += ["--target-cpu", "arm64"] if b.ecosystem == "npm" else ["--python-version", "3.9"]
    elif change == "digest":
        opts[-1] = "0" * 64
    elif change == "no_approval":
        opts = opts[:2]
    elif change == "partial":
        opts = opts[:-2]
    elif change == "duplicate":
        opts.extend(opts[-2:])
    elif change == "unrelated":
        opts = opts[2:]
    elif change == "missing":
        path.unlink()
    elif change == "extra_key":
        write(path, {**read(path), "unexpected": "private-value"})
        opts[-1] = _digest(b)
    elif change == "extra_file":
        (directory / "secret").write_bytes(b"private-value")
    else:
        selected = {
            "catalog": directory / "reviewed.json", "coverage": directory / "coverage.json",
            "source": root / ("main.cjs" if b.ecosystem == "npm" else "app.py"),
            "installation": b.source, "manifest": root / ("package-lock.json" if b.ecosystem == "npm"
                                                          else "requirements.txt"),
            "archive": next((directory / "archives").iterdir()),
        }[change]
        selected.write_bytes(selected.read_bytes() + b"\n")
    output = tmp_path / "failed"
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, root, b.db, output, *opts)
    assert exc.value.code == 2 and not output.exists()
    error = capsys.readouterr().err
    assert "private-value" not in error and "private-bundle" not in error and _REPO not in error
    if change in {"repo", "revision", "run"}:
        assert "evidence_identity_mismatch" in error


def test_seal_refuses_bad_archive_even_before_the_digest_is_approved(bundle, monkeypatch):
    bundle.config.unlink()
    archive = next((bundle.config.parent / "archives").iterdir())
    archive.write_bytes(b"invalid")
    assert _artifact(bundle, monkeypatch) == 2 and not _receipt(bundle).exists()


def test_changes_during_review_do_not_receive_verified_status(sealed, monkeypatch, tmp_path):
    original = ci._scan_projects

    def replace_files(*args, **kwargs):
        result = original(*args, **kwargs)
        sealed.source.write_bytes(sealed.source.read_bytes() + b"\n")
        return result

    monkeypatch.setattr(ci, "_scan_projects", replace_files)
    out = tmp_path / "race"
    assert _cli(monkeypatch, sealed.root, sealed.db, out, *_options(sealed)) == 4
    report = read(out / "summary.json")
    assert "evidence_provenance" not in report and report["errors"][0]["stage"] == "evidence_provenance"
    assert "Approved evidence verified" not in (out / "index.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_extensionless_shadow_invalidates_sealed_module_lookup(bundle, tmp_path, monkeypatch, capsys):
    bundle.config.unlink()
    app = bundle.root / "main.cjs"
    (bundle.root / "shim.js").write_bytes(app.read_bytes())
    app.write_bytes(b"require('./shim');\n")
    assert _artifact(bundle, monkeypatch) == 0
    (bundle.root / "shim").write_bytes(b"")
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, bundle.root, bundle.db, tmp_path / "shadowed", *_options(bundle))
    assert exc.value.code == 2 and "evidence_inputs_changed" in capsys.readouterr().err


def test_approved_reports_stay_outside_the_analyzed_source_tree(sealed, tmp_path, monkeypatch):
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.chdir(sealed.root)
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, sealed.root, sealed.db, sealed.root / ".depreach-ci" / "inside", *_options(sealed))
    assert exc.value.code == 2
    before = snapshot(sealed.root)
    for _ in range(2):
        assert ci.main([".", "--offline", "--advisories", str(sealed.db), *_options(sealed)]) == 0
    outputs = list(tmp_path.glob("depreach-*/summary.json"))
    assert len(outputs) == 2 and all(read(p)["evidence_provenance"]["status"] == "verified" for p in outputs)
    assert before == snapshot(sealed.root)


def test_temporarily_changed_sources_cannot_receive_a_verified_result(sealed, tmp_path, monkeypatch):
    import os
    original = ci._scan_projects
    source = sealed.root / ("app.py" if sealed.ecosystem == "pypi" else "main.cjs")
    raw = source.read_bytes()

    def transient(*args, **kwargs):
        source.write_bytes(raw + b"\n")
        try:
            return original(*args, **kwargs)
        finally:
            source.write_bytes(raw)
            os.utime(source, (100, 100))

    monkeypatch.setattr(ci, "_scan_projects", transient)
    out = tmp_path / "transient"
    assert _cli(monkeypatch, sealed.root, sealed.db, out, *_options(sealed)) == 4
    report = read(out / "summary.json")
    assert "evidence_provenance" not in report and not report["projects"] and not report["findings"]
    assert not list(out.glob("*/findings.json"))
