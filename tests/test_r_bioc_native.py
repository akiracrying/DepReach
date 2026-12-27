"""Use a trusted R parser on authored data. Do not load either registry's packages."""
from pathlib import Path

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_r_calls import _CODEC, _GATEWAY, _digest
from tests.test_r_bioc_calls import _CHANNELS, _prepare, _purl
from tests.test_r_calls_native import _produce, _RSCRIPT


pytestmark = pytest.mark.skipif(not _RSCRIPT.is_absolute(), reason="requires explicitly provisioned Rscript")


@pytest.mark.parametrize("channel,mode,status", [
    *((channel, "transitive", "reachable") for channel in _CHANNELS),
    ("software", "unused", "no_path_found"), ("annotation", "lazy", "unknown"),
    ("experiment", "unreviewed", "unsupported"), ("workflows", "local", "reachable"),
    ("books", "dispatch", "unknown"),
])
def test_native_parser_and_offline_review_agree(tmp_path, monkeypatch, channel, mode, status):
    argv = _prepare(tmp_path, mode=mode, channel=channel)
    export = _produce(tmp_path)
    parsed = read(export)
    assert parsed["units"] == read(tmp_path / "calls.json")["units"]
    assert [unit["purl"] for unit in parsed["units"]] == [None, _GATEWAY, _purl(channel)]
    # Match the configured 4.5 patch level without replacing the approved release.
    lock, build, review = tmp_path / "inventory/renv.lock", tmp_path / "build.json", tmp_path / "review.json"
    inventory, receipt = read(lock), read(build)
    inventory["R"]["Version"] = receipt["bioconductor"]["r_version"] = parsed["r_version"]
    write(lock, inventory)
    write(build, dict(receipt, lock_sha256=_digest(lock)))
    write(review, dict(read(review), renv_build_sha256=_digest(build), calls_sha256=_digest(export)))
    argv[argv.index("--r-calls") + 1] = str(export)

    def forbidden(*args, **kwargs):
        pytest.fail("No network or interpreter needed for a saved parse")

    for path in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, forbidden)
    assert ci.main(argv) == 1
    row, = read(Path(argv[-1]) / "findings.json")
    assert row["purl"] == _purl(channel) and row["cve"] == "TEST-Bioconductor"
    route, = row["dependency_paths"]
    assert [step["purl"] for step in route["steps"]] == [_GATEWAY, _purl(channel)]
    proof = row["r_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == route["component_ref"]
        assert witness["steps"][-1]["sha256"] == parsed["units"][-1]["sha256"]
    else:
        assert not proof["witnesses"]


@pytest.mark.parametrize("conflict", [_CODEC, _purl("annotation")], ids=["registry", "channel"])
def test_conflicting_native_owners_never_publish_an_export(tmp_path, conflict):
    _prepare(tmp_path)
    calls = tmp_path / "calls.json"
    capture = read(calls)
    capture["units"].append({"file": "second.R", "purl": conflict, "exports": ["other"]})
    (tmp_path / "src/second.R").write_bytes(b"other <- function(x) x\n")
    write(calls, capture)
    _produce(tmp_path, success=False)
