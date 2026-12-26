"""An external selection supplements the lock and can never suppress a finding."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci
from tests.test_cargo_graph import _fixture
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_TARGET = "x86_64-unknown-linux-gnu"


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path):
    root = tmp_path / "lock"
    root.mkdir()
    data, _, _ = _fixture(root)
    metadata = write(tmp_path / "metadata.json", data)
    receipt = write(tmp_path / "build.json", {
        "schema": 1, "lock_sha256": _hash(root / "Cargo.lock"),
        "metadata_sha256": _hash(metadata), "target": _TARGET,
    })
    db = write(tmp_path / "osv.json", [
        {"id": f"TEST-{name}", "affected": [{"package": {"ecosystem": "crates.io", "name": name},
                                            "versions": versions}]}
        for name, versions in [("codec", ["1.0.0", "2.0.0"]), ("optional", ["0.3.0"])]
    ])
    return [str(root), "--offline", "--advisories", str(db), "--cargo-metadata", str(metadata),
            "--cargo-build", str(receipt), "-o", str(tmp_path / "out")]


def test_policy_still_checks_all_versions_and_exports_bind_only_selected_occurrences(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    project, = read(out / "summary.json")["projects"]
    build = project["cargo_build"]
    assert build["target"] == _TARGET and build["build_sha256"] == _hash(Path(argv[7]))
    assert len(build["packages"]) == 4 and len(build["edges"]) == 6
    rows = read(out / "findings.json")
    assert len(rows) == 3
    for row, item in zip(rows, read(out / "results.sarif")["runs"][0]["results"], strict=True):
        proof = row["cargo_build_evidence"]
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert item["properties"]["cargo_build_evidence"] == proof and "codeFlows" not in item
        if row["purl"] == "pkg:cargo/optional@0.3.0":
            assert proof == {"target": _TARGET, "status": "not_in_selection", "packages": []}
        else:
            assert proof["status"] == "selected"
            selected, = proof["packages"]
            assert selected["purl"] == row["purl"] and [selected["ref"]] == row["component_refs"]
    page = (out / "index.html").read_text(encoding="utf-8")
    assert _TARGET in page and "not in selection" in page and "decode-v1" in page and "α" in page
    assert "legacy_codec" in page and "target_os = &quot;linux&quot;" in page
    assert build["feature_scope"] == "metadata_union" and build["evaluated_predicates"] is False
    assert "Cargo selection" in (out / "summary.md").read_text(encoding="utf-8")
    assert all(b"/private/" not in f.read_bytes() for f in out.rglob("*") if f.is_file())
    assert ci.main([*argv[:4], "-o", str(tmp_path / "plain"), "--fail-on", "any"]) == 1
    plain = read(tmp_path / "plain/findings.json")
    assert [{k: v for k, v in row.items() if k != "cargo_build_evidence"} for row in rows] == plain


def test_filtered_export_does_not_remove_an_inactive_finding_or_inventory_gap(tmp_path):
    argv = _prepare(tmp_path)
    db = Path(argv[3])
    write(db, read(db)[1:])
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    row, = read(tmp_path / "out/findings.json")
    assert row["cargo_build_evidence"]["status"] == "not_in_selection"
    assert ci.main([*argv[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3


@pytest.mark.parametrize("value", ["1e309", "NaN", "Infinity"])
def test_reject_nonfinite_values_in_export(tmp_path, value):
    argv = _prepare(tmp_path)
    path = Path(argv[5])
    path.write_bytes(b'{"weight":' + value.encode() + b',' + path.read_bytes()[1:])
    write(Path(argv[7]), dict(read(Path(argv[7])), metadata_sha256=_hash(path)))
    assert ci.main(argv) == 4
    assert read(tmp_path / "out/summary.json")["errors"][0]["stage"] == "cargo_build"


@pytest.mark.parametrize("case", ["lock", "metadata", "extra", "type", "target", "duplicate", "internal", "other"])
def test_stale_ambiguous_or_untrusted_inputs_fail_closed(tmp_path, case):
    argv = _prepare(tmp_path)
    receipt = Path(argv[7])
    if case in {"lock", "metadata"}:
        path = Path(argv[0]) / "Cargo.lock" if case == "lock" else Path(argv[5])
        path.write_bytes(path.read_bytes() + b"\n")
    elif case == "duplicate":
        receipt.write_bytes(b'{"schema":1,' + receipt.read_bytes()[1:])
    elif case == "internal":
        argv[7] = str(write(Path(argv[0]) / "approval.json", read(receipt)))
    elif case == "other":
        (Path(argv[0]) / "go.mod").write_text("module local.invalid/demo\n", encoding="utf-8")
    else:
        write(receipt, {**read(receipt), **{"extra": {"other": 1}, "type": {"schema": True},
                                            "target": {"target": "foo-<script>"}}[case]})
    assert ci.main(argv) == 4
    report = read(tmp_path / "out/summary.json")
    assert report["errors"][0]["stage"] == "cargo_build" and not report["projects"]


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--cargo-build", "repeat"], ["--apply"], ["--base-root", "."]])
def test_dedicated_single_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
