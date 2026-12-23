"""Fresh, offline CI comparisons of an npm update under two independent parents."""
import html
import json
import re
import shutil

import pytest

from scripts import ci, demo


_LEAF = "pkg:npm/demo-leaf@2.0.0"
_LEFT = "node_modules/demo-charts/node_modules/demo-leaf"
_RIGHT = "node_modules/demo-export/node_modules/demo-leaf"
_LOCK = "package-lock.json"


def _read(path):
    return json.loads(path.read_bytes())


def _tree(tmp_path, *, existing_gap=False):
    project, data = demo._fixture(tmp_path)
    base = project / "web"
    if existing_gap:
        lock = _read(base / _LOCK)
        lock["packages"]["node_modules/demo-charts"]["dependencies"]["other"] = "1.0.0"
        (base / _LOCK).write_bytes(json.dumps(lock).encode())
    return base, shutil.copytree(base, tmp_path / "head"), data / "advisories.json"


def _update(head, *, leave_old=None, lose_copy=False, restore_gap=False):
    lock = _read(head / _LOCK)
    release = demo._npm_release("2.1.0")
    for path in (_LEFT, _RIGHT):
        if path != leave_old:
            lock["packages"][path].update(version=release["version"], resolved=release["dist"]["tarball"],
                                           integrity=release["dist"]["integrity"])
    if lose_copy:
        # The second parent's edge remains mandatory. There is no hoisted alternative.
        del lock["packages"][_RIGHT]
        assert lock["packages"]["node_modules/demo-export"]["dependencies"]["demo-leaf"] == "^2.0.0"
    if restore_gap:
        lock["packages"]["node_modules/other"] = {"version": "1.0.0"}
    (head / _LOCK).write_bytes(json.dumps(lock).encode())


def _compare(tmp_path, base, head, advisory, *, expected):
    out = tmp_path / "comparison"
    code = ci.main([str(head), "--base-root", str(base), "--offline", "--advisories", str(advisory),
                    "--new-only", "--fail-on", "any", "-o", str(out)])
    initial, = _read(out / "base/findings.json")
    assert initial["purl"] == _LEAF and initial["cve"] == "EXAMPLE-JS"
    assert set(initial["component_refs"]) == {"npm-instance:" + path for path in (_LEFT, _RIGHT)}
    diff = _read(out / "diff.json")
    summary = _read(out / "summary.json")
    assert diff["same_source"] and not diff["new"]
    assert summary["comparison"]["resolved"] == len(diff["resolved"])
    assert f"{len(diff['resolved'])} resolved" in (out / "summary.md").read_text(encoding="utf-8")
    assert summary["exit_code"] == code == expected
    if not diff["uncertain"]:
        assert 'id="comparison-gaps"' not in (out / "index.html").read_text(encoding="utf-8")
    return diff, out


@pytest.mark.parametrize("gap", ["none", "still_missing", "restored"])
def test_fresh_comparison_closes_one_advisory_for_two_fixed_copies(tmp_path, gap):
    base, head, advisory = _tree(tmp_path, existing_gap=gap != "none")
    _update(head, restore_gap=gap == "restored")
    diff, out = _compare(tmp_path, base, head, advisory, expected=0)
    assert diff["comparable"] and not diff["uncertain"] and not diff["coverage_regressions"]
    closed, = diff["resolved"]
    assert closed["purl"] == _LEAF and closed["cve"] == "EXAMPLE-JS"
    assert len(closed["component_refs"]) == 2
    assert _read(out / "findings.json") == []
    assert _read(out / "results.sarif")["runs"][0]["results"] == []
    for run, incomplete in [(out / "base", gap != "none"), (out, gap == "still_missing")]:
        project, = _read(run / "summary.json")["projects"]
        assert ("dependency_instance_unresolved" in project["inventory_reasons"]) is incomplete


@pytest.mark.parametrize("old,fixed", [(_LEFT, _RIGHT), (_RIGHT, _LEFT)])
def test_new_only_gate_passes_without_closing_a_still_affected_copy(tmp_path, old, fixed):
    base, head, advisory = _tree(tmp_path)
    _update(head, leave_old=old)
    diff, out = _compare(tmp_path, base, head, advisory, expected=0)
    assert diff["comparable"] and not diff["resolved"] and not diff["uncertain"]
    removed, = diff["removed_instances"]
    assert removed["component_ref"] == "npm-instance:" + fixed
    current, = _read(out / "findings.json")
    assert current["component_refs"] == ["npm-instance:" + old]
    assert current["purl"] == _LEAF
    assert [r["fingerprint"] for r in diff["unchanged"]] == [current["fingerprint"]]
    result, = _read(out / "results.sarif")["runs"][0]["results"]
    assert result["ruleId"] == current["cve"] == "EXAMPLE-JS"
    assert result["partialFingerprints"]["depreachFinding/v1"] == current["fingerprint"]


@pytest.mark.parametrize("missing,code", [
    ("copy", 3), ("second_gap", 3), ("swap_gap", 3), (_LOCK, 3), ("package.json", 4),
])
def test_lost_coverage_is_not_a_verified_removal(tmp_path, missing, code):
    existing_gap = missing in {"second_gap", "swap_gap"}
    base, head, advisory = _tree(tmp_path, existing_gap=existing_gap)
    _update(head, lose_copy=missing == "copy" or existing_gap, restore_gap=missing == "swap_gap")
    if missing in {_LOCK, "package.json"}:
        (head / missing).unlink()
    diff, out = _compare(tmp_path, base, head, advisory, expected=code)
    assert not diff["resolved"] and not diff["removed_instances"]
    assert not diff["comparable"] and diff["coverage_regressions"]
    issue, = diff["uncertain"]
    assert issue["diff_side"] == "base" and issue["diff_reason"] == "coverage_incomplete"
    assert issue["purl"] == _LEAF and issue["cve"] == "EXAMPLE-JS"
    assert _read(out / "findings.json") == []
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "No matches for the versions checked" not in page
    section = re.search(r'<section\b[^>]*\bid="comparison-gaps"[^>]*>(.*?)</section>', page, re.S)
    assert section
    text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", section[1])).split())
    for label in ("EXAMPLE-JS", _LEAF, "Baseline", _LOCK):
        assert label in text
    assert "coverage incomplete" in text.lower()
    if existing_gap:
        # Identical reason sets do not prove that the *same* edges are missing.
        gaps = []
        for run in (out / "base", out):
            project, = _read(run / "summary.json")["projects"]
            assert "dependency_instance_unresolved" in project["inventory_reasons"]
            ids = project["npm_gap_ids"]
            assert ids and all(re.fullmatch(r"[a-f0-9]{64}", item) for item in ids)
            gaps.append(set(ids))
        before, after = gaps
        assert len(before) == 1 and len(after - before) == 1
        assert len(before & after) == (1 if missing == "second_gap" else 0)
