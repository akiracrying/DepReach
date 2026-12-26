"""Application call evidence stays scoped to a verified, read-only build."""
from pathlib import Path

import pytest

from scripts import ci, shadow_candidates, watch
from tests.test_ci import read
from tests.test_fleet import offline


def _prepare(path):
    from tests.test_ci_dart_calls import _prepare
    return _prepare(path)


def test_refresh_does_not_transfer_an_application_call_path_to_new_advisories(tmp_path, offline):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    original = Path(argv[-1])
    html = (original / "index.html").read_text(encoding="utf-8")
    row, = read(original / "findings.json")
    witness, = row["dart_call_evidence"]["witnesses"]
    assert "Function calls were not evaluated" not in html
    for step in witness["steps"]:
        assert step["sha256"] in html and (step["purl"] or "Application") in html
    before = {path: path.read_bytes() for path in original.rglob("*") if path.is_file()}
    refresh = tmp_path / "refresh"
    db = argv[argv.index("--advisories") + 1]
    assert watch.main([str(original), "--offline", "--advisories", db, "-o", str(refresh)]) == 0
    row, = read(refresh / "findings.json")
    assert "dart_call_evidence" not in row and "pub_build_evidence" not in row
    assert row["reachability"]["is_reachable"] is None
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_candidates.collect(original, 10)
    assert before == {path: path.read_bytes() for path in original.rglob("*") if path.is_file()}


@pytest.mark.parametrize("flag", [
    "--pub-build", "--pub-deps", "--dart-calls", "--dart-sources", "--dart-reviewed-targets",
])
@pytest.mark.parametrize("damage", ["duplicate", "absent"])
def test_each_dart_flag_is_required_once(tmp_path, flag, damage):
    argv = _prepare(tmp_path)
    i = argv.index(flag)
    if damage == "duplicate":
        argv += argv[i:i + 2]
    else:
        del argv[i:i + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2


@pytest.mark.parametrize("name", ["--pub-build", "--dart-calls", "--dart-reviewed-targets", "--dart-sources"])
def test_drift_after_analysis_prevents_project_findings(tmp_path, offline, monkeypatch, name):
    argv = _prepare(tmp_path)
    target = Path(argv[argv.index(name) + 1])
    if name == "--dart-sources":
        target = next(target.glob("*.dart"))
    original = ci.write_json

    def write(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", write)
    assert ci.main(argv) == 4
    report = Path(argv[-1])
    assert read(report / "summary.json")["errors"]
    assert all(not read(file) for file in report.rglob("findings.json"))
