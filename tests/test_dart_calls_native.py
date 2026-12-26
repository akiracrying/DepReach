"""Pin Dart analyzer resolutions to the same units, source positions and hosted packages as the scanner."""
import hashlib
import shutil

import pytest

from scripts import ci
from tests.dart_example import (CODEC, DART, GATEWAY, PRIVATE, SOURCES, approve, arguments, capture,
                                compile_tool, digest, offset, prepare)
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.skipif(not DART.is_absolute(), reason="requires explicitly provisioned Dart SDK and analyzer")
_MAIN = "bin/main.dart"


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    root = tmp_path_factory.mktemp("dart-offline")
    compile_tool(root)
    return prepare(root)


@pytest.fixture(scope="module")
def evidence(project):
    for case in ("main", "unused", "dynamic", "partial"):
        directory = project / case
        entry = _MAIN if case == "partial" else f"bin/{case}.dart"
        packages = (CODEC,) if case == "partial" else (GATEWAY, CODEC)
        capture(project, directory, entry, *packages)
        approve(project, directory, entry)
    return project


def test_native_offsets_match_raw_sources(evidence):
    directory = evidence / "main"
    data = read(directory / "calls.json")
    assert data["entry"] == {"uri": _MAIN, "offset": offset(_MAIN, "main()")}
    assert data["pub_build_sha256"] == digest(evidence / "build.json")
    assert data["sdk"] == "3.14.5" and data["analyzer"] == "14.8.0"
    units = {unit["uri"]: unit for unit in data["units"]}
    assert len(data["units"]) == 3 and units.keys() == {_MAIN, GATEWAY, CODEC}
    for uri, unit in units.items():
        raw = SOURCES[uri].encode()
        assert hashlib.sha256(raw).hexdigest() == unit["sha256"]
        assert (directory / "sources" / f'{unit["sha256"]}.dart').read_bytes() == raw
    for uri, target, symbol in ((_MAIN, GATEWAY, "forward()"), (GATEWAY, CODEC, "encode()")):
        call, = units[uri]["functions"][0]["calls"]
        assert call == {"offset": offset(uri, symbol), "target": {"uri": target, "offset": offset(target, symbol)}}
    assert units[_MAIN]["purl"] is None
    assert units[GATEWAY]["purl"] == "pkg:pub/gateway@1.2.3" and units[CODEC]["purl"] == "pkg:pub/codec@1.2.3"


@pytest.mark.parametrize("case,status,reason", [
    ("main", "reachable", None),
    ("unused", "no_path_found", None),  # Same name, different code unit and installation.
    ("dynamic", "unknown", "dart_dynamic_dispatch"),  # The later direct call depends on this call returning.
    ("partial", "unknown", "dart_unselected_source"),
])
def test_native_pub_call_results(evidence, tmp_path, offline, case, status, reason):
    inputs, report = evidence / case, tmp_path / "report"
    assert ci.main(arguments(evidence, inputs, report)) == 1
    project, = read(report / "summary.json")["projects"]
    summary = project["dart_calls"]
    assert summary["scope"] == "dart_main_static_v1" and summary["counts"] == {status: 1, "unsupported": 1}
    assert summary["pub_build_sha256"] == project["pub_build"]["build_sha256"] == digest(evidence / "build.json")
    assert summary["calls_sha256"] == digest(inputs / "calls.json")
    assert summary["review_sha256"] == digest(inputs / "review.json")
    rows = read(report / "findings.json")
    for row, item in zip(rows, read(report / "results.sarif")["runs"][0]["results"], strict=True):
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert item["properties"]["dart_call_evidence"] == row["dart_call_evidence"]
        assert item["properties"]["pub_build_evidence"] == row["pub_build_evidence"]
    codec, dev = sorted(rows, key=lambda row: row["package"])
    assert dev["package"] == "dev_helper" and dev["pub_build_evidence"]["paths"][0]["scope"] == "dev"
    skipped = dev["dart_call_evidence"]
    assert skipped["status"] == "unsupported" and skipped["is_reachable"] is None
    assert not skipped["calls_evaluated"] and not skipped["witnesses"]
    proof = codec["pub_build_evidence"]
    path, = proof["paths"]
    assert path["scope"] == "main" and [s["purl"] for s in path["steps"]] == [
        "pkg:pub/gateway@1.2.3", "pkg:pub/codec@1.2.3",
    ]
    actual = codec["dart_call_evidence"]
    assert actual["status"] == status and actual["runtime_proven"] is False
    assert actual["is_reachable"] is {"reachable": True, "unknown": None, "no_path_found": False}[status]
    assert actual["reasons"] == ([reason] if reason else [])
    if status == "reachable":
        witness, = actual["witnesses"]
        assert [witness["component_ref"]] == codec["component_refs"] == [proof["component_ref"]]
        steps = witness["steps"]
        assert [(s["package"], s["symbol"], s["line"], s["call_line"]) for s in steps] == [
            ("application", "main", 3, 4), ("gateway", "forward", 3, 3), ("codec", "encode", 2, None),
        ]
        for step, uri, site in zip(steps, (_MAIN, GATEWAY, CODEC), ("forward()", "encode()", None), strict=True):
            assert step["sha256"] == hashlib.sha256(SOURCES[uri].encode()).hexdigest()
            assert step["offset"] == offset(uri, f'{step["symbol"]}()')
            assert step["call_offset"] == (offset(uri, site) if site else None)
    else:
        assert actual["witnesses"] == []
    for path in report.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (PRIVATE.encode(), b"private_marker",
                                                                     str(evidence).encode(), b"bridge.forward()"))


def test_review_rejects_altered_snapshot(evidence, tmp_path, offline):
    inputs, output = tmp_path / "copy", tmp_path / "report"
    shutil.copytree(evidence / "main", inputs)
    source = inputs / "sources" / (read(inputs / "review.json")["targets"][0]["sha256"] + ".dart")
    source.write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))
    assert ci.main(arguments(evidence, inputs, output)) == 4
    summary = read(output / "summary.json")
    assert summary["errors"] and not summary["findings"]
    assert all(not read(file) for file in output.rglob("findings.json"))


@pytest.fixture(scope="module", params=[
    "missing_symbol", "duplicate_unit", "dev_only", "stale_lock", "languageVersion", "packageUri",
])
def invalid_capture(project, tmp_path_factory, request):
    case = request.param
    work = tmp_path_factory.mktemp("dart-invalid")
    approval = project / "build.json"
    app = project / "app"
    if case in {"languageVersion", "packageUri"}:
        app = shutil.copytree(app, work / "app")
        path = app / ".dart_tool/package_config.json"
        config = read(path)
        row, = [pkg for pkg in config["packages"] if pkg["name"] == "codec"]
        row[case] = "3.4" if case == "languageVersion" else "other/"
        write(path, config)
    if case == "stale_lock":
        approval = write(work / "build.json", dict(read(approval), lock_sha256="0" * 64))
    units = [GATEWAY, CODEC]
    if case == "duplicate_unit":
        units.append(CODEC)
    if case == "dev_only":
        units.append("package:dev_helper/dev_helper.dart")
    entry = "bin/invalid.dart" if case == "missing_symbol" else _MAIN
    destination = work / "capture"
    result = capture(project, destination, entry, *units, check=False, approval=approval, app=app)
    return result, destination


def test_invalid_capture_publishes_no_calls(invalid_capture):
    result, destination = invalid_capture
    # The Windows SDK launcher can map the VM's exit code to a nonzero Windows status.
    assert result.returncode != 0 and result.stderr.startswith(b"Dart capture failed.")
    assert not destination.exists()
