"""Application call evidence stays scoped to a verified, read-only build."""
from pathlib import Path

import pytest

from scripts import ci, shadow_candidates, watch
from tests.test_ci import read
from tests.test_fleet import offline


_FLAGS = {
    "dart": ("--pub-deps", "--pub-build", "--dart-calls", "--dart-sources", "--dart-reviewed-targets"),
    "swift": ("--swift-deps", "--swift-build", "--swift-sil", "--swift-reviewed-targets"),
}
_OPTIONS = [(language, flag) for language, flags in _FLAGS.items() for flag in flags]


def _prepare(path, language):
    if language == "dart":
        from tests.test_ci_dart_calls import _prepare as prepare
    else:
        from tests.test_ci_swift_calls import _prepare as prepare
    return prepare(path)


@pytest.mark.parametrize("language", _FLAGS)
def test_refresh_does_not_transfer_an_application_call_path_to_new_advisories(tmp_path, offline, language):
    argv = _prepare(tmp_path, language)
    evidence = language + "_call_evidence"
    assert ci.main(argv) == 1
    original = Path(argv[-1])
    html = (original / "index.html").read_text(encoding="utf-8")
    row, = read(original / "findings.json")
    witness, = row[evidence]["witnesses"]
    assert "Function calls were not evaluated" not in html
    if language == "swift":
        assert "Call at SIL line" in html and "SIL SHA-256" in html and witness["revision"] in html
    for step in witness["steps"]:
        assert step["sha256"] in html and (step["purl"] or "Application") in html
    before = {path: path.read_bytes() for path in original.rglob("*") if path.is_file()}
    refresh = tmp_path / "refresh"
    db = argv[argv.index("--advisories") + 1]
    assert watch.main([str(original), "--offline", "--advisories", db, "-o", str(refresh)]) == 0
    row, = read(refresh / "findings.json")
    assert evidence not in row and "pub_build_evidence" not in row and "swift_build_evidence" not in row
    assert row["reachability"]["is_reachable"] is None
    _, candidates, omitted = shadow_candidates.collect(original, 10)
    candidate, = candidates
    assert candidate["features"]["language"] == language
    assert candidate["features"]["path_status"] == "witnessed" and not omitted
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_candidates.collect(refresh, 10)
    assert before == {path: path.read_bytes() for path in original.rglob("*") if path.is_file()}


@pytest.mark.parametrize("language,flag", _OPTIONS)
@pytest.mark.parametrize("damage", ["duplicate", "absent"])
def test_each_call_flag_is_required_once(tmp_path, language, flag, damage):
    argv = _prepare(tmp_path, language)
    i = argv.index(flag)
    if damage == "duplicate":
        argv += argv[i:i + 2]
    else:
        del argv[i:i + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2


@pytest.mark.parametrize("language,name", _OPTIONS)
def test_drift_after_analysis_prevents_project_findings(tmp_path, offline, monkeypatch, language, name):
    argv = _prepare(tmp_path, language)
    target = Path(argv[argv.index(name) + 1])
    if name == "--dart-sources":
        target = next(target.glob("*.dart"))
    if name == "--swift-sil":
        target = next(target.glob("*.sil"))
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
