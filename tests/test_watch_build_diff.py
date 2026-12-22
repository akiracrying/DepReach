"""Rebuild both sides of watch comparisons from the saved build graph."""
import hashlib

import pytest

from scripts import watch
from tests.test_build_plan_ci import _hint, _scan
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_resolved_exports import _assets, _tree
from tests.test_fleet import offline


def _replace_finding(run, row):
    # Even a consistent report digest cannot establish which route the graph supports.
    path = write(run / "findings.json", [row])
    summary = read(run / "summary.json")
    summary["findings_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    write(run / "summary.json", summary)


def _repeat(previous, expected, *, gap=False):
    manifest = expected["manifest"]
    for generation in (1, 2):
        output = previous.parent / f"watch-{generation}"
        baseline = snapshot(previous)
        assert watch.main([str(previous), "--offline", "--advisories", str(previous.parent / "advisories.json"),
                           "--fail-on-event", "any", "-o", str(output)]) == 0
        assert snapshot(previous) == baseline
        summary = read(output / "summary.json")
        assert summary["inventory_reused"] and not summary["unconfirmed"] and not summary["applied"]
        assert not read(output / "watch.json")["events"]
        diff = read(output / "diff.json")
        assert diff["same_source"] and diff["comparable"] is (not gap)
        assert diff["coverage_regressions"] == [
            {"manifest": manifest, "reason": f"{side}_build_context_unverified"}
            for side in (("base", "head") if gap else ())
        ]
        assert not any(diff[k] for k in ("added_instances", "removed_instances", "new", "new_advisories",
                                        "resolved", "uncertain"))
        row, = read(output / "findings.json")
        unchanged, = diff["unchanged"]
        for observed in (row, unchanged):
            assert observed["fingerprint"] == expected["fingerprint"]
            assert observed["component_refs"] == expected["component_refs"]
            assert observed["dependency_paths"] == expected["dependency_paths"]
        assert all(b"private-injected" not in data for data in snapshot(output).values())
        previous = output


@pytest.mark.parametrize(("ecosystem", "generate"), [("Maven", _tree), ("NuGet", _assets)])
@pytest.mark.parametrize("saved", ["original", "missing", "changed"])
def test_build_comparison_replays_verified_routes_when_saved_finding_paths_are_absent_or_stale(
        tmp_path, ecosystem, generate, saved):
    checkout = tmp_path / "private-source"
    generate(checkout, "1.2.4")
    run = _scan(checkout, [_hint(ecosystem)])
    checkout.rename(tmp_path / "retired")
    expected, = read(run / "findings.json")
    paths = expected["dependency_paths"]
    assert all(path["status"] == "resolved" for path in paths)
    if ecosystem == "NuGet":
        assert {path["target"] for path in paths} == {"net8.0", "net9.0", "net9.0/linux-x64"}
    else:
        assert [path["scope"] for path in paths] == ["runtime"]
    if saved != "original":
        altered, = read(run / "findings.json")
        if saved == "missing":
            del altered["dependency_paths"]
        else:
            path = altered["dependency_paths"][0]
            path["steps"][0]["purl"] = "pkg:maven/example/private-injected@1"
            path["target" if ecosystem == "NuGet" else "scope"] = "private-injected"
        _replace_finding(run, altered)
    _repeat(run, expected)


def test_stale_resolved_route_with_the_same_refs_cannot_hide_a_missing_nuget_edge(tmp_path):
    # An earlier restore had the same components in the same target, but a different edge.
    original = tmp_path / "old/private-source"
    _assets(original)
    records = [_hint("NuGet", "1.2.4")]
    previous, = read(_scan(original, records) / "findings.json")
    assert [path["status"] for path in previous["dependency_paths"]] == ["resolved"]

    checkout = tmp_path / "private-source"
    restore = _assets(checkout)
    data = read(restore)
    data["targets"]["net8.0"]["Sample.Gateway/2.0.0"].pop("dependencies")
    write(restore, data)
    run = _scan(checkout, records)
    expected, = read(run / "findings.json")
    assert previous["component_refs"] == expected["component_refs"]
    assert [path["status"] for path in expected["dependency_paths"]] == ["unknown"]
    _replace_finding(run, {**expected, "dependency_paths": previous["dependency_paths"]})
    _repeat(run, expected, gap=True)
