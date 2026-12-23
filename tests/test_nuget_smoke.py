"""Verify the paired NuGet write gate with a local, explicitly provisioned Linux checker."""
import base64
import hashlib
import json
import os
import sys

import pytest

from scripts import ci
from tests.nuget_example import build
from tests.test_ci import read


_PROJECT, _LOCK = "Sample.csproj", "packages.lock.json"
_IMAGE = os.environ.get("DEPREACH_SMOKE_IMAGE")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _files(root):
    return {path.name: path.read_bytes() for path in root.iterdir()}


@pytest.fixture(params=[False, True], ids=["direct", "transitive"])
def example(tmp_path, request, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The checker must use only the local Docker image and synthetic inputs")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)
    transitive = request.param
    app, feed, manifest, db = build(tmp_path, transitive=transitive)
    # Define the only acceptable bytes independently of the proposal generator.
    project = (app / _PROJECT).read_bytes()
    if transitive:
        pin = b'    <PackageReference Include="Sample.Codec" Version="[1.2.4]" />\n'
        edited = project.replace(b"  </ItemGroup>", pin + b"  </ItemGroup>")
    else:
        edited = project.replace(b'Version="1.2.3"', b'Version="[1.2.4]"')
    lock = read(app / _LOCK)
    digest = hashlib.sha512((feed / "sample.codec.1.2.4.nupkg").read_bytes()).digest()
    lock["dependencies"]["net8.0"]["Sample.Codec"] = {
        "type": "Direct", "requested": "[1.2.4, 1.2.4]", "resolved": "1.2.4",
        "contentHash": base64.b64encode(digest).decode("ascii"),
    }
    after = {_PROJECT: edited, _LOCK: json.dumps(lock, indent=2).encode()}
    assert all(raw != (app / path).read_bytes() for path, raw in after.items())
    args = [str(app), "--offline", "--advisories", str(db), "--nuget-feed", str(feed),
            "--nuget-releases", str(manifest)]
    return app, args, after, transitive


def _proposal(output, before, after, transitive):
    proposal = read(output / "project-0001/proposal.json")
    assert proposal["strategy"] == ("nuget_transitive_pin" if transitive else "nuget_direct_pin")
    assert proposal["packages_checked"] == (2 if transitive else 1)
    assert proposal["incoming_requirements"] == int(transitive)
    assert proposal["verification"] == "verified_nuget_archives" and proposal["archive_verified"]
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    for stage, values in (("before", before), ("after", after)):
        assert proposal[stage + "_project_sha256"] == _sha(values[_PROJECT])
        assert proposal[stage + "_sha256"] == _sha(values[_LOCK])
    return proposal


def test_offline_preview_matches_the_container_contract_without_writing(tmp_path, example, monkeypatch):
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("No processes in a preview"))
    app, args, after, transitive = example
    before = _files(app)
    output = tmp_path / "preview"
    assert ci.main([*args, "-o", str(output)]) == 0
    proposal = _proposal(output, before, after, transitive)
    assert proposal["status"] == "proposed" and not proposal["apply_eligible"]
    assert proposal["project_tests"] == "not_run" and _files(app) == before


@pytest.mark.skipif(sys.platform != "linux" or not _IMAGE, reason="requires an explicit local Linux checker image")
@pytest.mark.parametrize("mode", ["accept", "reject"])
def test_linux_checker_requires_the_exact_project_and_lock_pair(tmp_path, example, mode):
    app, args, after, transitive = example
    original = _files(app)
    hashes = [_sha(pair[name]) for pair in (original, after) for name in (_PROJECT, _LOCK)]
    (app / "nuget-contract.txt").write_bytes((" ".join([*hashes, mode]) + "\n").encode())
    (app / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    before = _files(app)
    output = tmp_path / "report"
    args += ["--verify-image", _IMAGE, "--verify-timeout", "30", "--apply"]
    code = ci.main([*args, "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == (3 if mode == "reject" else 0), summary["errors"]
    assert summary["findings"] == 1
    proposal = _proposal(output, before, after, transitive)
    checks = read(output / "verification.json")
    assert checks["image"] == _IMAGE
    assert checks["before"]["status"] == "passed" and checks["before"]["exit_code"] == 0
    assert checks["before"]["command"] == checks["after"]["command"]
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == checks["after"]["status"] == summary["verification"] == proposal["project_tests"]
    if mode == "reject":
        # 45 is only returned for the exact updated pair, never a partial edit.
        assert checks["status"] == "failed" and checks["after"]["exit_code"] == 45
        assert checks["reasons"] == summary["verification_reasons"] == ["after_failed"]
        assert not summary["applied"] and not proposal["apply_eligible"]
        assert proposal["status"] == "blocked" and proposal["reason"] == "nuget_project_tests_failed"
        assert _files(app) == before
    else:
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert checks["reasons"] == [] and checks["verified_inputs"] == summary["verified_inputs"]
        assert proposal["apply_eligible"] and summary["applied"] == [_PROJECT, _LOCK]
        assert _files(app) == {**before, **after}
        repeat = tmp_path / "repeat"
        assert ci.main([*args, "-o", str(repeat)]) == 0
        clean = read(repeat / "summary.json")
        assert clean["projects"][0]["update"] == "no_findings"
        assert not clean["applied"] and not read(repeat / "findings.json")
        assert not (repeat / "verification.json").exists() and _files(app) == {**before, **after}
