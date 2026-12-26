"""Use authored, offline reports to exercise the local candidate boundary."""
import hashlib
import re

import pytest

from scripts import fleet_sources
from scripts.npm_paths import instance_ref
from scripts.shadow_candidates import collect
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, _scan, bundle, project
from tests.test_ci_explain_reach import _saved
from tests.test_fleet import offline
from tests.test_node_reviewed import OTHER


def _report(bundle, monkeypatch):
    _, row, _, _ = _scan(bundle, monkeypatch, "review", "--reviewed-evidence", str(bundle.config))
    return bundle.root.parent / "review", row, bundle.config.with_name("reviewed.json")


def _rewrite(run, rows):
    """Keep the saved checksums consistent to exercise deeper validation."""
    write(run / "project-0001/findings.json", rows)
    top = write(run / "findings.json", rows)
    summary = read(run / "summary.json")
    summary["findings_sha256"] = hashlib.sha256(top.read_bytes()).hexdigest()
    write(run / "summary.json", summary)


def test_witness_indices_and_local_test_identity(bundle, monkeypatch, offline):
    run, row, catalog = _report(bundle, monkeypatch)
    code, candidates, omitted = collect(run, 32, catalog=catalog)
    paths = row["reviewed_static_evidence"]["witnesses"]
    assert code == 1 and not omitted and len(candidates) == len(paths)
    assert len({c["binding_sha256"] for c in candidates}) == len(candidates)
    for candidate in candidates:
        assert candidate["project_index"] == candidate["finding_index"] == candidate["entry_index"] == 1
        assert candidate["target_index"] == 1 and re.fullmatch("[a-f0-9]{64}", candidate["binding_sha256"])
        ref = row["component_refs"][candidate["instance_index"] - 1]
        witness = paths[candidate["witness_index"] - 1]
        assert witness["component_ref"] == ref
        features = candidate["features"]
        assert features["depth"] == len(witness["steps"]) and features["path_status"] == "witnessed"
        assert features["duplicates"] is (bundle.ecosystem == "npm")
        expected = "not_observed" if ref == instance_ref(OTHER) else "observed"
        assert features["test_status"] == expected
    assert collect(run, 32, catalog=catalog) == (code, candidates, omitted)
    assert collect(run, 32)[1] == [{**c, "target_index": None} for c in candidates]
    catalog.write_bytes(catalog.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        collect(run, 1, catalog=catalog)


@pytest.mark.parametrize("mode,status", [("static", "absent"), ("zero", "not_observed")])
def test_saved_witnesses_need_no_checkout_or_catalog(bundle, monkeypatch, offline, mode, status):
    run, _ = _saved(bundle, monkeypatch, mode)
    code, candidates, omitted = collect(run, 32)
    assert code == 1 and not omitted and candidates
    assert all(c["target_index"] is None and c["features"]["test_status"] == status for c in candidates)


def test_missing_path_never_borrows_a_test_as_a_witness(bundle, monkeypatch, offline):
    python = bundle.ecosystem == "pypi"
    if python:
        (bundle.root / "app.py").write_bytes(b"def main():\n    pass\n")
    else:
        (bundle.root / "main.cjs").write_bytes(b"const lib = require('inner');\n")
    run, row, catalog = _report(bundle, monkeypatch)
    assert collect(run, 32) == (1, [], {"unconfirmed_target": 1})
    _, candidates, omitted = collect(run, 32, catalog=catalog)
    assert not omitted and len(candidates) == len(row["component_refs"])
    for candidate in candidates:
        assert candidate["witness_index"] is None and candidate["target_index"] == 1
        assert candidate["features"] == {
            "language": "python" if python else "javascript", "path_status": "unconfirmed",
            "test_status": "observed" if python else "unknown", "depth": 0, "duplicates": not python, "gaps": True,
        }
    if python:
        row["test_evidence"]["wheel_sha256"] = "0" * 64
        _rewrite(run, [row])
        with pytest.raises(ValueError):
            collect(run, 32, catalog=catalog)


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_catalog_product_excludes_other_releases_and_counts_only_unseen_combinations(bundle, monkeypatch, offline):
    catalog = bundle.config.with_name("reviewed.json")
    data = read(catalog)
    target, = data["targets"]
    data["targets"] = [
        {**target, "purl": "pkg:npm/inner@2.0.0"}, {**target, "advisory": "OTHER-22"},
        target, {**target, "relative_file": "also.js"},
    ]
    write(catalog, data)
    config = read(bundle.config)
    config["entrypoints"].append("second.cjs")
    (bundle.root / "second.cjs").write_bytes(b"const inner = require('inner');\n")
    write(bundle.config, config)
    run, _, _ = _report(bundle, monkeypatch)
    code, candidates, omitted = collect(run, 32, catalog=catalog)
    assert code == 1 and not omitted and len(candidates) == 8
    assert len({c["binding_sha256"] for c in candidates}) == 8
    keys = {(c["entry_index"], c["instance_index"], c["target_index"]) for c in candidates}
    assert keys == {(e, r, t) for e in (1, 2) for r in (1, 2) for t in (3, 4)}
    for item in candidates:
        if item["witness_index"] is not None:
            assert (item["entry_index"], item["target_index"]) == (1, 3)
        else:
            assert item["features"]["test_status"] == "unknown"
    assert collect(run, 3, catalog=catalog) == (1, candidates[:3], {"limit": 5})


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_duplicate_witness_after_limit_is_invalid(bundle, monkeypatch, offline):
    run, row, catalog = _report(bundle, monkeypatch)
    paths = row["reviewed_static_evidence"]["witnesses"]
    paths.append(paths[0])
    _rewrite(run, [row])
    with pytest.raises(ValueError):
        collect(run, 1, catalog=catalog)


def test_late_catalog_mismatch_rejected_even_beyond_limit(bundle, monkeypatch, offline):
    records = read(bundle.db)
    records.append({**records[0], "id": "CVE-2099-2222", "aliases": []})
    write(bundle.db, records)
    catalog = bundle.config.with_name("reviewed.json")
    data = read(catalog)
    data["targets"].append({**data["targets"][0], "advisory": records[1]["id"]})
    write(catalog, data)
    run = bundle.root.parent / "two"
    assert _cli(monkeypatch, bundle.root, bundle.db, run, "--fail-on", "any", *bundle.review) == 1
    rows = read(run / "findings.json")
    assert collect(run, 1, catalog=catalog)[2]["limit"] >= 1
    paths = rows[-1]["reviewed_static_evidence"]["witnesses"]
    if bundle.ecosystem == "pypi":
        paths[0]["definition_line"] += 1
    else:
        for path in paths:
            end = path["steps"][-1]["target"]
            end["start_byte"] += 1
            end["symbol"] = f"{end['qualified_name']}@{end['start_byte']}"
    _rewrite(run, rows)
    assert collect(run, 1)[2]["limit"] >= 1
    with pytest.raises(ValueError):
        collect(run, 1, catalog=catalog)


def test_unreviewed_report_and_reader_confirmation(bundle, monkeypatch, offline):
    _scan(bundle, monkeypatch, "plain")
    run = bundle.root.parent / "plain"
    assert collect(run, 32) == (1, [], {"unreviewed_finding": 1})
    with pytest.raises(ValueError):
        collect(run, 32, catalog=bundle.config.with_name("reviewed.json"))
    for limit in (0, 33, True):
        with pytest.raises(ValueError):
            collect(run, limit)
    run, _, _ = _report(bundle, monkeypatch)
    confirm = fleet_sources._Reader.confirm

    def raced(reader):
        path = run / "project-0001/findings.json"
        path.write_bytes(path.read_bytes() + b"\n")
        confirm(reader)

    monkeypatch.setattr(fleet_sources._Reader, "confirm", raced)
    with pytest.raises(ValueError):
        collect(run, 1)
