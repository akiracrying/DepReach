"""Profile-specific evidence receipts for authored, offline TypeScript sources."""
import hashlib
import json
import shutil
from types import SimpleNamespace

import pytest

from scripts import review_files, review_provenance as proof
from tests.test_ci import read, write
from tests.test_ci_node_evidence import project
from tests.test_review_provenance import _BUILD, _NODE


_MARKER = {"schema_version": 1, "typescript_profile": "node24-strip"}


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def capture(project, tmp_path):
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    (tmp_path / "trusted-cache").rename(trusted / "archives")
    (tmp_path / "targets.json").rename(trusted / "reviewed.json")
    write(trusted / "typescript.json", _MARKER)
    write(project / "package.json", dict(read(project / "package.json"), main="./main.cts"))
    (project / "main.cts").write_bytes(b"const dep = require('inner');\r\ndep.run('x');\r\n")
    return project, trusted


def _seal(root, trusted, target=_NODE):
    return proof.main(["seal", str(root), "--reachability-dir", str(trusted), *_BUILD, *target])


def _verify(root, trusted, digest):
    return proof.main(["verify", str(root), "--reachability-dir", str(trusted), *_BUILD, "--sha256", digest])


@pytest.fixture
def sealed(capture, capsys):
    root, trusted = capture
    assert _seal(root, trusted) == 0
    digest = _digest(trusted / "provenance.json")
    assert json.loads(capsys.readouterr().out) == {"status": "sealed", "manifest_sha256": digest}
    return root, trusted, digest


def test_sealed_typescript_is_reproducible_after_transfer(sealed, capsys, tmp_path):
    root, trusted, digest = sealed
    receipt = read(trusted / "provenance.json")
    assert receipt["schema_version"] == 2 and receipt["typescript_profile"] == "node24-strip"
    assert receipt["coverage"] is False and receipt["files"] == 3 and receipt["instances"] == 1
    assert receipt["target"]["node_version"] == "24.22.3"
    assert "main.cts" not in str(receipt) and "inner" not in str(receipt)
    files = review_files.evidence_files(trusted, "npm")
    assert files["typescript.json"] == _digest(trusted / "typescript.json")
    assert receipt["files_sha256"] == hashlib.sha256(proof._encode(files)).hexdigest()

    checkout = shutil.copytree(root, tmp_path / "checkout")
    restored = shutil.copytree(trusted, tmp_path / "restored")
    assert _verify(checkout, restored, digest) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["typescript_profile"] == receipt["typescript_profile"]
    assert summary["manifest_sha256"] == digest and summary["status"] == "verified"
    assert summary["runtime_proven"] is summary["coverage"] is False
    (restored / "provenance.json").unlink()
    assert _seal(checkout, restored) == 0
    assert _digest(restored / "provenance.json") == digest


@pytest.mark.parametrize("version", ["22.20.0", "25.0.0", "024.0.1", "24.01.0", "24.0", None])
def test_seal_requires_exact_node24_target(capture, version):
    root, trusted = capture
    target = list(_NODE)
    if version is None:
        del target[4:6]
    else:
        target[5] = version
    assert _seal(root, trusted, target) == 2
    assert not (trusted / "provenance.json").exists()


@pytest.mark.parametrize("change", ["marker_bytes", "removed", "downgrade", "profile", "marker_extra",
                                    "source", "different_entry", "manifest", "extra", "coverage", "archive", "digest"])
def test_verify_rejects_stale_profile_inputs(sealed, change, capsys):
    root, trusted, digest = sealed
    marker = trusted / "typescript.json"
    if change == "marker_bytes":
        marker.write_bytes(marker.read_bytes() + b"\n")
    elif change in {"removed", "downgrade"}:
        marker.unlink()
        if change == "downgrade":
            write(root / "package.json", dict(read(root / "package.json"), main="main.cjs"))
    elif change == "profile":
        write(marker, dict(_MARKER, typescript_profile="private-profile-value"))
    elif change == "marker_extra":
        write(marker, dict(_MARKER, extra=True))
    elif change == "source":
        (root / "main.cts").write_bytes((root / "main.cts").read_bytes().replace(b"\r\n", b"\n"))
    elif change == "different_entry":
        (root / "other.cts").write_bytes((root / "main.cts").read_bytes())
        write(root / "package.json", dict(read(root / "package.json"), main="other.cts"))
    elif change == "manifest":
        lock = root / "package-lock.json"
        lock.write_bytes(lock.read_bytes() + b"\n")
    elif change == "extra":
        write(trusted / "extra.json", {})
    elif change == "coverage":
        write(trusted / "coverage.json", {})
        write(trusted / "installed" / "package.json", {})
    elif change == "archive":
        archive, = (trusted / "archives").iterdir()
        archive.write_bytes(archive.read_bytes() + b"\n")
    else:
        digest = "f" * 64
    assert _verify(root, trusted, digest) == 2
    result = capsys.readouterr()
    assert not result.out and "private-profile-value" not in result.err and str(trusted) not in result.err


@pytest.mark.parametrize("change", ["schema", "profile", "missing", "target", "coverage"])
def test_even_an_approved_receipt_must_describe_the_capture(sealed, change):
    root, trusted, _ = sealed
    path = trusted / "provenance.json"
    receipt = read(path)
    if change == "schema":
        receipt["schema_version"] = 1
    elif change == "profile":
        receipt["typescript_profile"] = "javascript"
    elif change == "missing":
        del receipt["typescript_profile"]
    elif change == "target":
        receipt["target"]["node_version"] = "22.20.0"
    else:
        receipt["coverage"] = True
    path.write_bytes(proof._encode(receipt))
    assert _verify(root, trusted, _digest(path)) == 2


@pytest.mark.parametrize("change", ["dropped", "profile", "entry", "absent_file", "extra", "missing_marker",
                                    "no_profile_or_marker"])
def test_resolved_fields_must_match_marker_and_entry(capture, change, monkeypatch):
    root, trusted = capture
    fields = proof.load_directory(trusted, root, root / ".depreach-ci")
    if change == "dropped":
        del fields["npm_typescript"]
    elif change == "profile":
        fields["npm_typescript"] = "unknown"
    elif change == "entry":
        fields["npm_entry_file"] = ["main.cjs"]
    elif change == "absent_file":
        fields["npm_entry_file"] = ["missing.cts"]
    elif change == "extra":
        fields["npm_coverage"] = trusted / "coverage.json"
    else:
        (trusted / "typescript.json").unlink()
        if change == "no_profile_or_marker":
            del fields["npm_typescript"]
    monkeypatch.setattr(proof, "load_directory", lambda *args: fields)
    assert _seal(root, trusted) == 2
    assert not (trusted / "provenance.json").exists()


def test_marker_bytes_must_match_the_manifest_during_seal(capture, monkeypatch):
    root, trusted = capture
    marker = trusted / "typescript.json"

    def changed(*args, **kwargs):
        files = review_files.evidence_files(*args, **kwargs)
        marker.write_bytes(marker.read_bytes() + b"\n")
        return files

    monkeypatch.setattr(proof, "evidence_files", changed)
    assert _seal(root, trusted) == 2 and not (trusted / "provenance.json").exists()


@pytest.mark.parametrize("field,value", [("npm_typescript", None), ("npm_entry_file", ["main.cjs"]),
                                         ("node_version", "24.0.0"), ("target_cpu", "arm64"), ("libc", "musl")])
def test_analysis_settings_cannot_drift_after_verification(sealed, field, value, tmp_path):
    root, trusted, digest = sealed
    output = tmp_path / "result"
    fields = proof.load_directory(trusted, root, output)
    args = SimpleNamespace(root=root, output=output, reachability_dir=trusted,
                           **dict.fromkeys((*proof._NODE, *proof._PYTHON)), **fields,
                           evidence_repository=[_BUILD[1]], evidence_revision=[_BUILD[3]],
                           evidence_run_id=[_BUILD[5]], evidence_sha256=[digest])
    proof.configure(args, fields)
    assert proof.confirm(args, root, output)["typescript_profile"] == "node24-strip"
    setattr(args, field, value)
    with pytest.raises(proof.InvalidReceipt):
        proof.confirm(args, root, output)


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_marker_is_disallowed_in_python_or_coverage_captures(tmp_path, ecosystem):
    write(tmp_path / "reviewed.json", {})
    write(tmp_path / "typescript.json", _MARKER)
    write(tmp_path / "archives" / ("a.whl" if ecosystem == "pypi" else "a.tgz"), {})
    if ecosystem == "npm":
        write(tmp_path / "coverage.json", {})
        write(tmp_path / "installed" / "package.json", {})
    with pytest.raises(ValueError, match="invalid_review_files"):
        review_files.evidence_files(tmp_path, ecosystem)
