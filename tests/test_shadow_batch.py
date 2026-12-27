"""Batch comparisons bind all input records, even reports without a review candidate."""
import hashlib
import json
from pathlib import Path
import re
import shutil

import pytest

from scripts import fleet_sources
from scripts.shadow_candidates import collect, collect_batch
from tests.test_ci import read
from tests.test_ci_evidence_bundle import bundle, project
from tests.test_fleet import offline
from tests.test_shadow_candidates import _report, _rewrite
from tests.test_shadow_julia import _scan


pytestmark = pytest.mark.usefixtures("offline")
_INPUTS = ("summary.json", "findings.json", "project-0001/sbom.json", "project-0001/findings.json",
           "project-0001/open-risks.json")


@pytest.fixture
def reports(tmp_path):
    return [_scan(tmp_path / "present"), _scan(tmp_path / "unknown", "typed")]


def _fingerprint(runs):
    hashes = [{name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in _INPUTS}
              for root in runs]
    return hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_ordered_pools_reuse_single_run_validation(bundle, monkeypatch, reports):
    run, _, _ = _report(bundle, monkeypatch)
    roots = [run, *reports]
    for limit in (1, 32):
        pools, digest = collect_batch(roots, limit)
        assert pools == [collect(root, limit) for root in roots]
        assert pools[0][2] == ({"limit": 1} if bundle.ecosystem == "npm" and limit == 1 else {})
        assert pools[-1] == (1, [], {"unconfirmed_target": 1})
        assert re.fullmatch("[0-9a-f]{64}", digest) and digest == _fingerprint(roots)
        reversed_pools, reversed_digest = collect_batch(roots[::-1], limit)
        assert reversed_pools == pools[::-1] and reversed_digest != digest


def test_empty_pool_still_binds_every_artifact_by_exact_bytes(reports, tmp_path):
    before, fingerprint = collect_batch(reports, 1)
    assert before[0][1] and not before[1][1]
    # Moving the same evidence keeps the identity. Formatting changes are observable.
    moved = shutil.copytree(reports[1], tmp_path / "elsewhere")
    assert collect_batch([reports[0], moved], 1) == (before, fingerprint)
    for name in ("summary.json", "project-0001/findings.json"):
        path = reports[1] / name
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        after, changed = collect_batch(reports, 1)
        assert after == before and fingerprint != changed == _fingerprint(reports)
        path.write_bytes(raw)
    assert collect_batch(reports, 1) == (before, fingerprint)


def test_duplicate_report_is_invalid_even_after_json_reformatting(reports, tmp_path):
    copy = shutil.copytree(reports[1], tmp_path / "copy")
    for duplicate in (reports[1], copy):
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            collect_batch([*reports, duplicate], 32)
    path = copy / "summary.json"
    path.write_text(json.dumps(read(path), sort_keys=True, indent=4), encoding="utf-8")
    assert path.read_bytes() != (reports[1] / "summary.json").read_bytes()
    assert collect(copy, 1) == (1, [], {"unconfirmed_target": 1})
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect_batch([*reports, copy], 1)


@pytest.mark.parametrize("name", ["_MAX_BYTES", "_MAX_PROJECTS", "_MAX_OCCURRENCES"])
def test_limits_are_shared_by_candidate_and_empty_runs(monkeypatch, reports, name):
    bound = 1
    if name == "_MAX_BYTES":
        bound = max(sum((root / path).stat().st_size for path in _INPUTS) +
                    (root / "project-0001/findings.json").stat().st_size for root in reports)
    monkeypatch.setattr(fleet_sources, name, bound)
    assert [collect(root, 1)[0] for root in reports] == [1, 1]
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect_batch(reports, 1)


@pytest.mark.parametrize("name", _INPUTS)
def test_first_run_reconfirmed_after_reading_later_run(monkeypatch, reports, name):
    original = fleet_sources._Reader.confirm
    path = reports[0] / name
    raw = path.read_bytes()

    def raced(reader):
        original(reader)
        if reader.folder == reports[1]:
            path.write_bytes(raw + b" ")

    monkeypatch.setattr(fleet_sources._Reader, "confirm", raced)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect_batch(reports, 1)
    assert path.read_bytes() == raw + b" "


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_second_witness_in_last_report_must_validate_beyond_limit(bundle, monkeypatch, reports):
    run, row, _ = _report(bundle, monkeypatch)
    assert collect_batch([*reports, run], 1)[0][-1][2] == {"limit": 1}
    paths = row["reviewed_static_evidence"]["witnesses"]
    paths[1] = paths[0]
    _rewrite(run, [row])
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect_batch([*reports, run], 1)


def test_invalid_batch_shape_and_paths_fail_closed(reports):
    for limit in (0, 33, True, 1.0, None):
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            collect_batch(reports, limit)
    for roots in ([], reports[:1], reports * 9, reports + [None], [*reports, reports[0] / ".." / reports[0].name],
                  [*reports, Path("//example.invalid/share/run")], [*reports, reports[1] / "missing"]):
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            collect_batch(roots, 1)
