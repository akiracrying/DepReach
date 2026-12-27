"""Use the trusted base R parser on authored fixtures without loading their code."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import ci, r_syntax
from tests.test_ci import read, write
from tests.test_ci_r_calls import _digest, _prepare


_RSCRIPT = Path(os.environ.get("DEPREACH_RSCRIPT_BINARY", ""))
_TOOL = Path(__file__).resolve().parents[1] / "tools/r_capture/capture.py"
pytestmark = pytest.mark.skipif(not _RSCRIPT.is_absolute(), reason="requires explicitly provisioned Rscript")


def _produce(root, *, output="native.json", profile=None, success=True):
    units = read(root / "calls.json")["units"]
    manifest = write(root / "selected.json", {
        "schema": 1, "units": [{k: unit[k] for k in ("file", "purl", "exports")} for unit in units]})
    env = os.environ.copy()
    if profile:
        env.update(R_PROFILE_USER=str(profile), R_PROFILE=str(profile), R_DEFAULT_PACKAGES="AbsentFixture")
    target = root / output
    result = subprocess.run([sys.executable, "-I", _TOOL, "--rscript", _RSCRIPT, "--sources", root / "src",
                             "--manifest", manifest, "--output", target], cwd=root, env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
    if success:
        assert result.returncode == 0 and not result.stdout and not result.stderr
        assert target.is_file()
    else:
        assert result.returncode != 0 and not result.stdout and not target.exists()
        assert b"R capture failed" in result.stderr and b"secretMarker" not in result.stderr
    return target


def test_native_parser_never_evaluates_input_or_startup_profiles(tmp_path):
    _prepare(tmp_path)
    marker = tmp_path / "never-created"
    text = 'writeLines("secretMarker", ' + json.dumps(marker.as_posix()) + ')\n'
    script = tmp_path / "src/privateFile.R"
    script.write_bytes(text.encode())
    profile = tmp_path / ".Rprofile"
    profile.write_bytes(text.encode())
    export = _produce(tmp_path, profile=profile)
    assert not marker.exists() and b"secretMarker" not in export.read_bytes()
    # Parsing alone succeeds. The reviewed subset must refuse top-level statements.
    with pytest.raises(ValueError):
        r_syntax.parse(script.read_bytes(), read(export)["units"][0]["tokens"])


def test_native_columns_digests_and_repeatability(tmp_path):
    _prepare(tmp_path)
    script = tmp_path / "src/privateFile.R"
    script.write_bytes('run <- function(x) {\r\n\t"\u00e9\u20ac"; Gateway::forward(x) # secretMarker\r\n}\r\n'.encode())
    export = _produce(tmp_path)
    assert export.read_bytes() == _produce(tmp_path, output="second.json").read_bytes()
    assert b"secretMarker" not in export.read_bytes() and str(tmp_path).encode() not in export.read_bytes()
    unit = read(export)["units"][0]
    assert unit["sha256"] == _digest(script)
    assert [2, 9, 2, 12, "STR_CONST"] in unit["tokens"]
    assert [2, 15, 2, 21, "SYMBOL_PACKAGE"] in unit["tokens"]
    assert [2, 35, 2, 48, "COMMENT"] in unit["tokens"]
    entry = r_syntax.parse(script.read_bytes(), unit["tokens"])["run"]
    assert not entry.gaps and entry.calls == (r_syntax.Call("Gateway", "forward", 1, 2),)


@pytest.mark.parametrize("data", [b'run <- function(x) "secretMarker', b"1;" * 50_001],
                         ids=["syntax-error", "token-limit"])
def test_native_invalid_input_does_not_publish(tmp_path, data):
    _prepare(tmp_path)
    (tmp_path / "src/privateFile.R").write_bytes(data)
    _produce(tmp_path, success=False)


@pytest.mark.parametrize("mode,status,gap", [
    ("transitive", "reachable", None),
    ("local", "reachable", None),
    ("unused", "no_path_found", None),
    ("lazy", "unknown", "lazy_argument"),
    ("dispatch", "unknown", "dynamic_dispatch"),
    ("unreviewed", "unsupported", "no_reviewed_r_target"),
])
def test_native_export_to_offline_review(tmp_path, monkeypatch, mode, status, gap):
    argv = _prepare(tmp_path, mode=mode)
    export = _produce(tmp_path)
    parsed = read(export)
    assert parsed["units"] == read(tmp_path / "calls.json")["units"]
    assert parsed["r_version"].startswith("4.5.")
    argv[argv.index("--r-calls") + 1] = str(export)
    lock, build, review = tmp_path / "inventory/renv.lock", tmp_path / "build.json", tmp_path / "review.json"
    data = read(lock)
    data["R"]["Version"] = parsed["r_version"]
    write(lock, data)
    write(build, dict(read(build), lock_sha256=_digest(lock)))
    write(review, dict(read(review), renv_build_sha256=_digest(build), calls_sha256=_digest(export)))

    def forbidden(*args, **kwargs):
        pytest.fail("The scanner must consume a saved parse without starting a process or contacting a provider")

    for path in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, forbidden)
    assert ci.main(argv) == 1
    report = tmp_path / "out"
    row, = read(report / "findings.json")
    proof = row["r_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    if gap:
        assert gap in proof["reasons"]
    if status == "reachable":
        witness, = proof["witnesses"]
        expected = ["run", "forward", "helper", "encode"] if mode == "local" else ["run", "forward", "encode"]
        assert [node["symbol"] for node in witness["steps"]] == expected
        assert witness["steps"][-1]["sha256"] == parsed["units"][2]["sha256"]
    else:
        assert not proof["witnesses"]
    assert all(b"secretMarker" not in f.read_bytes() for f in report.rglob("*") if f.is_file())
