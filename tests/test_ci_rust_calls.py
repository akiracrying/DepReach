"""Rust call paths require approved features and cannot change lock findings."""
from pathlib import Path

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_cargo_build import _hash, _prepare
from tests.test_fleet import offline
from tests.test_rust_inputs import _LIB, _NEW, _OLD, _source


pytest.importorskip("tree_sitter_rust")
pytestmark = pytest.mark.usefixtures("offline")

_APP = b"""// confidential project
#[cfg(feature = "default")]
fn main() { wrapper::call(); }
#[cfg(not(feature = "default"))]
fn main() { codec::decode(); }
"""


def _args(tmp_path, *, enabled=True, body=b"pub fn call() { legacy_codec::decode(); }"):
    argv = _prepare(tmp_path)
    sources = tmp_path / "sources"
    sources.mkdir()
    leaf = _source(sources, b"pub fn decode() {}\n")
    review = write(tmp_path / "review.json", {
        "schema": 1, "build_sha256": _hash(Path(argv[7])),
        "crates": [
            {"purl": "root", "sha256": _source(sources, _APP), "features": ["default"] if enabled else []},
            {"purl": _LIB, "sha256": _source(sources, body), "features": []},
            {"purl": _OLD, "sha256": leaf, "features": []},
            {"purl": _NEW, "sha256": leaf, "features": []},
        ],
        "targets": [{"purl": name, "advisory": "TEST-codec", "function": "decode"} for name in (_OLD, _NEW)]
    })
    return [*argv, "--rust-reviewed-targets", str(review), "--rust-sources", str(sources)]


@pytest.mark.parametrize("enabled", [True, False])
def test_approved_feature_selects_the_right_version_even_with_identical_sources(tmp_path, enabled):
    argv = _args(tmp_path, enabled=enabled)
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    project, = read(out / "summary.json")["projects"]
    summary = project["rust_calls"]
    assert summary["counts"] == {"reachable": 1, "no_path_found": 1, "unsupported": 1}
    assert summary["unmatched_reviews"] == 0 and summary["runtime_proven"] is False
    assert summary["build_sha256"] == project["cargo_build"]["build_sha256"]
    assert summary["review_sha256"] == _hash(Path(argv[-3]))
    assert summary["sources"]["root"]["features"] == (["default"] if enabled else [])
    rows = read(out / "findings.json")
    assert len(rows) == 3
    for row, item in zip(rows, read(out / "results.sarif")["runs"][0]["results"], strict=True):
        proof = row["rust_call_evidence"]
        assert item["properties"]["rust_call_evidence"] == proof and "codeFlows" not in item
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert proof["runtime_proven"] is False
        if row["purl"] == (_OLD if enabled else _NEW):
            assert proof["status"] == "reachable" and proof["is_reachable"] is True
            path, = proof["witnesses"]
            assert [path["component_ref"]] == row["component_refs"]
            assert [s["crate"] for s in path["steps"]] == (["root", _LIB, _OLD] if enabled else ["root", _NEW])
            assert path["steps"][0]["call_line"] == (3 if enabled else 5)
            assert path["steps"][-1]["call_line"] is None
        elif row["purl"] in {_OLD, _NEW}:
            assert proof["status"] == "no_path_found" and proof["is_reachable"] is False
        else:
            assert proof["status"] == "unsupported" and proof["is_reachable"] is None
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Rust static call review" in page and "Reviewed compiler features" in page
    assert (_OLD if enabled else _NEW) + "::decode" in page
    assert "Rust static call review" in (out / "summary.md").read_text(encoding="utf-8")
    assert all(b"confidential project" not in p.read_bytes() for p in out.rglob("*") if p.is_file())


def test_unresolved_macro_makes_a_negative_inconclusive(tmp_path):
    argv = _args(tmp_path, body=b"macro_rules! run { () => { legacy_codec::decode() }; }\npub fn call() { run!(); }")
    assert ci.main([*argv, "--require-complete"]) == 3
    rows = read(tmp_path / "out/findings.json")
    for row in rows:
        if row["purl"] in {_OLD, _NEW}:
            evidence = row["rust_call_evidence"]
            assert evidence["status"] == "unknown" and evidence["is_reachable"] is None
            assert evidence["reasons"] and not evidence["witnesses"]


@pytest.mark.parametrize("change", ["target", "source", "approval", "version", "features"])
def test_review_drift_rejects_the_scan_before_exporting_any_call_evidence(tmp_path, change):
    argv = _args(tmp_path)
    path = Path(argv[-3])
    doc = read(path)
    if change == "target":
        doc["targets"][0]["function"] = "missing"
    elif change == "version":
        doc["targets"][0]["purl"] = "pkg:cargo/codec@1.2.3"
    elif change == "source":
        (Path(argv[-1]) / (doc["crates"][0]["sha256"] + ".rs")).write_bytes(b"fn main() {}")
    elif change == "approval":
        doc["build_sha256"] = "0" * 64
    else:
        doc["crates"][0]["features"] = ["undeclared"]
    write(path, doc)
    assert ci.main(argv) == 4
    assert read(tmp_path / "out/findings.json") == []
    assert read(tmp_path / "out/summary.json")["errors"][0]["stage"] == "scan"


@pytest.mark.parametrize("omit", [4, 6, 10, 12])
def test_require_all_four_options(tmp_path, omit):
    argv = _args(tmp_path)
    with pytest.raises(SystemExit) as exc:
        ci.main(argv[:omit] + argv[omit + 2:])
    assert exc.value.code == 2
