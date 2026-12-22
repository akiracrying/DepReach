"""Use real Go metadata and a pinned offline Docker checker for a synthetic module update."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_go_fix import _inputs, _lines, _sha
from tests.test_ci_go_plan import _hint
from tests.test_go_native import _fixture, _module


_GO = Path(os.environ.get("DEPREACH_GO_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not _GO.is_absolute() or not os.getenv("DEPREACH_SMOKE_IMAGE"),
    reason="requires explicitly provisioned Go and a local Linux Docker checker image",
)


def _go(folder, env, *args):
    return subprocess.run([_GO, *args], cwd=folder, env=env, timeout=60, check=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE).stdout


def _selected(app, env, mode):
    # Inspect Go's result independently of DepReach's package graph projection.
    data = _go(app, env, "list", "-deps", "-json", f"-mod={mode}", "-buildvcs=false",
               "-modcacherw", "./...").decode("utf-8").strip()
    decoder, selected = json.JSONDecoder(), []
    while data:
        package, end = decoder.raw_decode(data)
        if package["ImportPath"] == "example.org/leaf/codec":
            selected.append(package["Module"])
        data = data[end:].lstrip()
    module, = selected
    assert module["Path"] == "example.org/leaf" and "Replace" not in module
    return module["Version"]


def _receipts(tmp_path, env):
    # Keep any sums written by go mod download outside the application.
    folder = tmp_path / "receipt-project"
    folder.mkdir()
    (folder / "go.mod").write_bytes(b"module example.org/receipts\n\ngo 1.22.0\n")
    documents, sums = [], []
    for package in ("example.org/bridge@v1.0.0", "example.org/leaf@v1.2.3", "example.org/leaf@v1.2.4"):
        raw = _go(folder, env, "mod", "download", "-json", package)
        record = json.loads(raw)
        assert record["Path"] + "@" + record["Version"] == package and "Error" not in record
        documents.append(raw)
        sums.append(_lines(record))
    path = tmp_path / "downloads.json"
    path.write_bytes(b"\n".join(documents))
    return path, sums


@pytest.mark.parametrize("mode", ["accept", "reject"])
def test_real_go_checksums_and_container_agree_on_both_files(tmp_path, mode, monkeypatch):
    app, env = _fixture(tmp_path)
    proxy = tmp_path / "proxy"
    assert env["GOPROXY"] == proxy.as_uri() and env["GOSUMDB"] == "off"
    (app / "app.go").write_bytes(b'package app\n\nimport _ "example.org/bridge"\n')
    assert _selected(app, env, "mod") == "v1.2.3"
    before = _inputs(app)
    _module(proxy, "example.org/leaf", "v1.2.4", {
        "go.mod": b"module example.org/leaf\n\ngo 1.22.0\n",
        "codec/codec.go": b"package codec\n// updated fixture\n",
    })
    receipts, sums = _receipts(tmp_path, env)
    assert _inputs(app) == before and before[1] == sums[0] + sums[1]
    assert before[0].count(b"v1.2.3") == 1
    after = before[0].replace(b"v1.2.3", b"v1.2.4"), before[1] + sums[2]
    contract = " ".join([*map(_sha, before), *map(_sha, after), mode]) + "\n"
    (app / "go-contract.txt").write_bytes(contract.encode("ascii"))
    (app / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    files = {path.name: path.read_bytes() for path in app.iterdir()}
    db = write(tmp_path / "osv.json", [_hint()])
    image = os.environ["DEPREACH_SMOKE_IMAGE"]
    args = [str(app), "--offline", "--advisories", str(db), "--go-releases", str(receipts),
            "--go-proxy", str(proxy), "--verify-image", image, "--verify-timeout", "30", "--apply"]

    def forbidden(*args, **kwargs):
        pytest.fail("No network access permitted for the local comparison")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)
    output = tmp_path / "report"
    code = ci.main([*args, "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == (3 if mode == "reject" else 0), summary["errors"]
    proposal = read(output / "project-0001/proposal.json")
    assert proposal["archives_checked"] == 3 and proposal["module_checks"]["sums_added"] == 2
    assert proposal["rescan"]["status"] == "passed" and summary["findings"] == 1
    checks = read(output / "verification.json")
    assert checks["image"] == image and checks["before"]["exit_code"] == 0
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == checks["after"]["status"] == summary["verification"] == proposal["project_tests"]
    if mode == "reject":
        # Exit 43 identifies a deliberate rejection of the new pair by the checker.
        assert checks["status"] == "failed" and checks["after"]["exit_code"] == 43
        assert checks["reasons"] == ["after_failed"]
        assert proposal["status"] == "blocked" and not proposal["apply_eligible"] and not summary["applied"]
    else:
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert proposal["apply_eligible"] and summary["applied"] == ["go.mod", "go.sum"]
        assert _inputs(app) == after
        assert _selected(app, env, "readonly") == "v1.2.4"
        assert _inputs(app) == after
        clean = tmp_path / "repeat"
        assert ci.main([*args, "-o", str(clean)]) == 0
        repeat = read(clean / "summary.json")
        assert repeat["projects"][0]["update"] == "no_findings"
        assert not repeat["applied"] and not read(clean / "findings.json") and not (clean / "verification.json").exists()
        files.update({"go.mod": after[0], "go.sum": after[1]})
    assert {path.name: path.read_bytes() for path in app.iterdir()} == files
