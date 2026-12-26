"""Verify calls in raw SIL from synthetic modules, with independent SwiftPM fixture pins."""
import os
from pathlib import Path
import re
import subprocess

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_mobile import SWIFT
from tests.test_ci_swift_build import _hash, _prepare
from tests.test_fleet import offline


_SWIFT = Path(os.environ.get("DEPREACH_SWIFT_BINARY", ""))
pytestmark = pytest.mark.skipif(not _SWIFT.is_absolute(), reason="requires explicitly provisioned Swift SDK")
_GATEWAY = "pkg:swift/github.com/Team/Gateway@2.0.0"
_START = "$s3App5startyyF"
_RELAY = "$s3App5relayyyF"
_FORWARD = "$s7Gateway7forwardyyF"
_TARGET = "$s8CodecKit6encodeyyF"
_OVERLOAD = "$s8CodecKit6encodeyySiF"
_MODULES = {"CodecKit": (SWIFT, "a" * 40), "Gateway": (_GATEWAY, "b" * 40), "App": (None, None)}
_SOURCES = {
    "CodecKit": "public func encode() {}\npublic func encode(_ value: Int) {}\n",
    "Gateway": "import Codec\npublic func forward() { Codec.encode() }\n",
    "App": """import Gateway
public func start() { Gateway.forward() }
public func relay() {
  let callback: () -> Void = Gateway.forward
  callback()
}
""",
}


def _diagnostic(text):
    # Keep compiler failures reproducible without printing working directories or toolchain paths.
    return re.sub(r"/(?!/)[^\s:]+", "<path>", text)[:3000]


@pytest.fixture(scope="module")
def exports(tmp_path_factory):
    root = tmp_path_factory.mktemp("swift-sil")
    compiler = _SWIFT.with_name("swiftc")
    assert compiler.is_file()
    env = {
        "HOME": str(root), "TMPDIR": str(root), "LANG": "C.UTF-8",
        "PATH": os.pathsep.join((str(compiler.parent), "/usr/bin", "/bin")),
        "https_proxy": "http://127.0.0.1:1", "http_proxy": "http://127.0.0.1:1",
    }

    def emit(module, *flags):
        # No package manager, manifest, executable or target invocation.
        result = subprocess.run(
            [compiler, "-parse-as-library", "-Onone", "-module-name", module, "-module-cache-path", "cache",
             "-I", ".", "-module-alias", "Codec=CodecKit", *flags, f"{module}.swift"],
            cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=120,
        )
        assert result.returncode == 0, (module, flags, _diagnostic(result.stderr.decode(errors="replace")))

    files = {}
    for module, source in _SOURCES.items():
        (root / f"{module}.swift").write_text(source, encoding="utf-8")
        if module != "App":
            emit(module, "-emit-module", "-emit-module-path", f"{module}.swiftmodule")
        emit(module, "-emit-silgen", "-o", f"{module}.sil")
        raw = (root / f"{module}.sil").read_bytes()
        assert raw.startswith(b"sil_stage raw"), _diagnostic(raw.decode())
        files[module] = raw
    return files


def _sample(exports):
    return "\n".join(f"{name}\n{_diagnostic(raw.decode())}" for name, raw in exports.items())


def _stage(root, exports, *, entry=_START, target=_TARGET):
    # Compiler modules are real. Checkout revisions and GitHub coordinates are authored metadata.
    argv = _prepare(root)
    sil = root / "sil"
    sil.mkdir()
    modules = []
    for module, (purl, revision) in _MODULES.items():
        file = sil / f"{module}.sil"
        file.write_bytes(exports[module])
        modules.append({"module": module, "file": file.name, "sha256": _hash(file),
                        "purl": purl, "revision": revision})
    approval = Path(argv[argv.index("--swift-build") + 1])
    review = write(root / "review.json", {
        "format": "depreach.swift.review", "schema_version": 1, "swift_build_sha256": _hash(approval),
        "entry": {"module": "App", "symbol": entry}, "modules": modules,
        "targets": [{"purl": SWIFT, "advisory": "TEST-SwiftURL", "module": "CodecKit", "symbol": target}],
    })
    return [*argv[:-2], "--swift-sil", str(sil), "--swift-reviewed-targets", str(review),
            "--fail-on", "any", *argv[-2:]]


def test_compiler_alias_binds_only_the_real_module(exports):
    gateway = exports["Gateway"].decode()
    assert "import Codec\n" in _SOURCES["Gateway"]
    assert f"function_ref @{_TARGET} " in gateway, _sample(exports)
    assert "function_ref @$s5Codec6encode" not in gateway
    codec = exports["CodecKit"].decode()
    assert all(f"@{symbol} " in codec for symbol in (_TARGET, _OVERLOAD)), _sample(exports)
    assert "thin_to_thick_function" in exports["App"].decode(), _sample(exports)


@pytest.mark.parametrize("entry,target,status", [
    (_START, _TARGET, "reachable"), (_START, _OVERLOAD, "no_path_found"), (_RELAY, _TARGET, "unknown"),
])
def test_review_compiler_calls(tmp_path, exports, entry, target, status):
    argv = _stage(tmp_path, exports, entry=entry, target=target)
    assert ci.main(argv) == 1, _sample(exports)
    report = Path(argv[-1])
    project, = read(report / "summary.json")["projects"]
    summary = project["swift_calls"]
    assert summary["scope"] == "swift_sil_static_v1" and summary["modules"] == 3
    assert summary["swift_build_sha256"] == project["swift_build"]["build_sha256"]
    assert summary["review_sha256"] == _hash(tmp_path / "review.json")
    row, = read(report / "findings.json")
    result = row["swift_call_evidence"]
    assert result["status"] == status, (result, _sample(exports))
    assert result["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert result["runtime_proven"] is False
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(report / "results.sarif")["runs"][0]["results"]
    assert item["properties"]["swift_call_evidence"] == result
    assert all(b"/private/" not in f.read_bytes() and str(tmp_path).encode() not in f.read_bytes()
               for f in report.rglob("*") if f.is_file())
    if status != "reachable":
        assert not result["witnesses"]
        assert bool(result["reasons"]) == (status == "unknown")
        return
    witness, = result["witnesses"]
    assert witness["revision"] == "a" * 40
    assert witness["component_ref"] == row["swift_build_evidence"]["component_ref"]
    steps = witness["steps"]
    assert [step["symbol"] for step in steps] == [_START, _FORWARD, _TARGET]
    assert [step["module"] for step in steps] == ["App", "Gateway", "CodecKit"]
    assert [step["purl"] for step in steps] == [None, _GATEWAY, SWIFT]
    html = (report / "index.html").read_text(encoding="utf-8")
    for index, step in enumerate(steps):
        module = step["module"]
        lines = exports[module].decode().splitlines()
        assert step["sha256"] == _hash(tmp_path / "sil" / f"{module}.sil")
        assert step["symbol"] in html and step["sha256"] in html
        assert f'@{step["symbol"]} ' in lines[step["line"] - 1]
        if module == "CodecKit":
            assert step["call_line"] is None
        else:
            call = re.search(r"\bapply (%\d+)\(\)", lines[step["call_line"] - 1])
            assert call, _sample(exports)
            binding = f'{call[1]} = function_ref @{steps[index + 1]["symbol"]} '
            assert any(line.strip().startswith(binding)
                       for line in lines[step["line"]:step["call_line"] - 1]), _sample(exports)


def test_unselected_module_keeps_exact_package_match_inconclusive(tmp_path, exports):
    argv = _stage(tmp_path, exports)
    path = tmp_path / "review.json"
    review = read(path)
    review["modules"] = [m for m in review["modules"] if m["module"] != "Gateway"]
    # Leave Gateway.sil on disk. A matching filename does not authorize an extra module.
    write(path, review)
    assert ci.main(argv) == 1, _sample(exports)
    row, = read(Path(argv[-1]) / "findings.json")
    evidence = row["swift_call_evidence"]
    assert evidence["status"] == "unknown" and evidence["is_reachable"] is None
    assert not evidence["witnesses"] and "swift_unselected_function" in evidence["reasons"]


@pytest.mark.parametrize("damage", ["revision", "digest", "alias", "other_parent"])
def test_swapped_sil_or_selection_fails_review(tmp_path, exports, damage):
    argv = _stage(tmp_path, exports)
    path = tmp_path / "review.json"
    review = read(path)
    codec, gateway, _ = review["modules"]
    if damage == "revision":
        codec["revision"] = "d" * 40
    elif damage == "digest":
        (tmp_path / "sil/Gateway.sil").write_bytes(exports["Gateway"] + b"\n")
    elif damage == "alias":
        codec["module"] = review["targets"][0]["module"] = "Codec"
        review["targets"][0]["symbol"] = "$s5Codec6encodeyyF"
    else:
        gateway["purl"] = "pkg:swift/github.com/Team/Adapter@2.0.0"
        # This is a second valid package in the graph, with a different revision.
        assert gateway["revision"] == "b" * 40
    write(path, review)
    assert ci.main(argv) == 4
    report = Path(argv[-1])
    assert read(report / "summary.json")["errors"]
    assert all(not read(f) for f in report.rglob("findings.json"))
