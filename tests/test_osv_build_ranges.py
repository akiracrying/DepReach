"""Use the public OSV lookup and replay synthetic resolution exports without a build."""
from urllib.parse import quote

import pytest

from scripts import ci, watch
from scripts.osv import OsvIndex
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _CLR_LEAF, _CLR_PARENT, _JAVA_LEAF, _JAVA_PARENT, _assets, _tree
from tests.test_fleet import offline
from tests.test_osv import interval, record


_PACKAGES = {"Maven": "org.example:codec", "NuGet": "SAMPLE.codec"}
_PURLS = {"Maven": _JAVA_LEAF, "NuGet": _CLR_LEAF}


def _advisory(ecosystem, *ranges, versions=()):
    return record("TEST-LEAF", ecosystem=ecosystem, name=_PACKAGES[ecosystem], ranges=ranges, versions=versions)


def _lookup(ecosystem, version, *ranges, versions=()):
    purl = _PURLS[ecosystem].split("@")[0] + "@" + quote(version, safe="")
    return OsvIndex([_advisory(ecosystem, *ranges, versions=versions)]).lookup(purl)


@pytest.mark.parametrize("ecosystem", _PACKAGES)
@pytest.mark.parametrize(("version", "fix"), [
    ("0.0.0", "1.0.0"), ("0.9.9", "1.0.0"), ("1.0.0", None), ("1.1.9", None),
    ("1.2.0", ""), ("1.2.1", ""), ("1.2.2", None), ("1.9.9", None),
    ("2.0.0", "2.0.2"), ("2.0.1", "2.0.2"), ("2.0.2", None),
])
def test_disjoint_intervals_keep_only_the_fix_of_the_matching_branch(ecosystem, version, fix):
    branches = interval(("introduced", "2.0.0"), ("fixed", "2.0.2"), ("introduced", "0"),
                        ("fixed", "1.0.0"), ("introduced", "1.2.0"), ("last_affected", "1.2.1"))
    findings, issues = _lookup(ecosystem, version, branches)
    assert not issues
    if fix is None:
        assert not findings
    else:
        row, = findings
        assert row["osv_fix_versions"] == ([fix] if fix else [])


@pytest.mark.parametrize(("ecosystem", "ceiling", "equivalent"), [
    ("Maven", "1.2.0.Final", "1.2"), ("NuGet", "1.2.0.0+build", "1.2.0"),
])
@pytest.mark.parametrize("op", ["limit", "last_affected", "fixed"])
def test_inclusive_and_exclusive_bounds_use_the_ecosystem_order(ecosystem, ceiling, equivalent, op):
    bounds = interval(("introduced", "0"), (op, ceiling))
    earlier, issues = _lookup(ecosystem, "1.1.99", bounds)
    assert not issues and earlier[0]["osv_fix_versions"] == ([ceiling] if op == "fixed" else [])
    findings, issues = _lookup(ecosystem, equivalent, bounds)
    assert not issues and bool(findings) == (op == "last_affected")
    assert _lookup(ecosystem, "1.2.1", bounds) == ([], [])


@pytest.mark.parametrize(("ecosystem", "introduced", "before", "inside", "fixed", "outside"), [
    ("Maven", "1.0-RC1", "1.0-beta2", "1.0-RC10", "1.0.Final", "1.0"),
    ("Maven", "1.0.Final", "1.0-RC3", "1.0.SP1", "1.0.1", "1.0.2"),
    ("NuGet", "1.0.0-rc.2", "1.0.0-RC.1", "1.0.0-RC.10+work", "1.0.0", "1.0+work"),
    ("NuGet", "1.2.3.8", "1.2.3.7", "1.2.3.9", "1.2.3.10+src", "1.2.3.10"),
])
def test_prereleases_and_fourth_component(ecosystem, introduced, before, inside, fixed, outside):
    bounds = interval(("introduced", introduced), ("fixed", fixed))
    for version in (before, outside):
        assert _lookup(ecosystem, version, bounds) == ([], [])
    for version in (introduced, inside):
        rows, issues = _lookup(ecosystem, version, bounds)
        assert not issues and rows[0]["installed_version"] == version
        assert rows[0]["osv_fix_versions"] == [fixed]


@pytest.mark.parametrize(("ecosystem", "version", "listed", "match"), [
    ("Maven", "1.0", "1.0.0", False), ("Maven", "1.0.0", "1.0.Final", False),
    ("Maven", "1.2.0-vendor", "1.2.0-vendor", True),
    ("NuGet", "1.0.0.0", "1", True), ("NuGet", "1.0", "1.0.0.1", False),
    ("NuGet", "1.0.0-RC.1+red", "1-rc.1+green", True), ("NuGet", "1.0.0-rc.1", "1.0.0", False),
])
def test_explicit_version_membership_is_independent_of_ordering(ecosystem, version, listed, match):
    rows, issues = _lookup(ecosystem, version, versions=[listed])
    assert not issues and bool(rows) == match
    if rows:
        assert rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize(("ecosystem", "invalid"), [
    ("Maven", "2.0-vendor"), ("Maven", "2.0+custom"), ("Maven", "2.0-1"),
    ("NuGet", "2.0.*"), ("NuGet", "2.0.0-rc.00"), ("NuGet", "2.0.0.2147483648"),
])
def test_an_unknown_order_does_not_clear_or_override_explicit_evidence(ecosystem, invalid):
    bounds = interval(("introduced", "0"), ("fixed", invalid))
    assert _lookup(ecosystem, "1.2.3", bounds) == ([], ["osv_range_unresolved"])
    rows, issues = _lookup(ecosystem, "1.2.3", bounds, versions=["1.2.3"])
    assert issues == ["osv_range_unresolved"] and rows[0]["osv_fix_versions"] == []
    assert _lookup(ecosystem, invalid, interval(("introduced", "0"), ("fixed", "3.0.0"))) == (
        [], ["osv_range_unresolved"])


@pytest.mark.parametrize("ecosystem", _PACKAGES)
@pytest.mark.parametrize("events", [
    (("fixed", "1.3.0"),),
    (("fixed", "1.0"), ("limit", "1.1")),
    (("introduced", "0"), ("introduced", "1.0"), ("limit", "1.1")),
    (("introduced", "1.0.0"), ("fixed", "1.0.0")),
    (("introduced", "1.0.0"), ("introduced", "1.2.0")),
    (("introduced", "1.0.0"), ("limit", "not-a-version")),
    (("introduced", "1.0.0"), ("unexpected", "1.3.0")),
])
def test_invalid_boundaries_are_not_a_clean_lookup(ecosystem, events):
    assert _lookup(ecosystem, "1.2.3", interval(*events)) == ([], ["osv_range_unresolved"])


@pytest.mark.parametrize("ecosystem", _PACKAGES)
def test_explicit_semver_and_git_ranges_keep_their_own_rules(ecosystem):
    other = "1.0.Final" if ecosystem == "Maven" else "1.0.0.4"
    strict = interval(("introduced", "0"), ("fixed", "1.2.4"), kind="SEMVER")
    assert _lookup(ecosystem, other, strict) == ([], ["osv_range_unresolved"])
    rows, issues = _lookup(ecosystem, "1.2.3", strict)
    assert not issues and rows[0]["osv_fix_versions"] == ["1.2.4"]
    git = interval(("introduced", "0"), ("fixed", "deadbeef"), kind="GIT")
    assert _lookup(ecosystem, "1.2.3", git) == ([], ["osv_range_unresolved"])
    rows, issues = _lookup(ecosystem, "1.2.3", git, versions=["1.2.3"])
    assert not issues and rows[0]["osv_fix_versions"] == []


@pytest.mark.parametrize("ecosystem", _PACKAGES)
def test_positive_server_match_does_not_disappear_when_local_ordering_disagrees(ecosystem):
    advisory = _advisory(ecosystem, interval(("introduced", "0"), ("fixed", "1.2.3")))
    index = OsvIndex([advisory])
    assert index.lookup(_PURLS[ecosystem]) == ([], [])
    rows, issues = index.lookup(_PURLS[ecosystem], server_matched=True)
    assert issues == ["osv_server_disagreement"]
    assert rows[0]["cve"] == "TEST-LEAF" and not rows[0]["osv_fix_versions"]


@pytest.mark.parametrize(("ecosystem", "make", "parent", "name"), [
    ("Maven", _tree, _JAVA_PARENT, "org.example:gateway"),
    ("NuGet", _assets, _CLR_PARENT, "sample.GATEWAY"),
])
def test_ci_and_watch_report_hints_without_authorizing_writes(tmp_path, ecosystem, make, parent, name):
    root = tmp_path / "source"
    path = make(root)
    before = path.read_bytes()
    leaf = _PURLS[ecosystem]
    parent_record = record("TEST-PARENT", ecosystem=ecosystem, name=name,
                           ranges=[interval(("introduced", "2.0"), ("fixed", "2.0.1"))])
    first = _advisory(ecosystem, interval(("introduced", "0"), ("fixed", "1.2.4")))
    db = write(tmp_path / "initial.json", [first, parent_record])
    # Enabling a different registry cannot authorize an edit to a resolution export.
    releases = write(tmp_path / "pypi.json", [])
    out = tmp_path / "scan"
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--releases", str(releases),
                    "--apply", "-o", str(out)]) == 0
    assert path.read_bytes() == before and [p for p in root.rglob("*") if p.is_file()] == [path]
    run = read(out / "summary.json")
    project, = run["projects"]
    assert not run["applied"] and not project["lookup_issues"] and project["update"] == "not_requested"
    rows = {r["purl"]: r for r in read(out / "findings.json")}
    assert set(rows) == {leaf, parent}
    for purl, route, fix in ((parent, [parent], "2.0.1"), (leaf, [parent, leaf], "1.2.4")):
        finding = rows[purl]
        assert finding["osv_fix_versions"] == [fix]
        assert finding["reachability"]["status"] == "unsupported" and finding["reachability"]["is_reachable"] is None
        assert finding["dependency_paths"]
        for chain in finding["dependency_paths"]:
            assert chain["status"] == "resolved" and [s["purl"] for s in chain["steps"]] == route
    folder = out / project["artifacts"]
    risks = read(folder / "open-risks.json")
    assert {r["purl"] for r in risks} == {leaf, parent}
    assert {(r["purl"], r["status"], r["candidate_version"]) for r in risks} == {
        (leaf, "open", "1.2.4"), (parent, "open", "2.0.1")}
    assert {(a["purl"], a["status"], a["verification"], a["candidate_version"])
            for a in read(folder / "plan.json")["actions"]} == {
        (leaf, "review_candidate", "not_run", "1.2.4"), (parent, "review_candidate", "not_run", "2.0.1")
    } and not (folder / "proposal.json").exists()

    root.rename(tmp_path / "removed")
    revised = _advisory(ecosystem, interval(("introduced", "0"), ("fixed", "1.2.4-RC1")))
    db = write(tmp_path / "updated.json", [revised, parent_record])
    again = tmp_path / "watched"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "--fail-on-event", "fix_hints_changed",
                       "-o", str(again)]) == 1
    state = read(again / "watch.json")
    event, = state["events"]
    assert event["kind"] == "fix_hints_changed" and event["purl"] == leaf
    assert event["previous_fix_hints"] == ["1.2.4"] and event["fix_hints"] == ["1.2.4-RC1"]
    observed, = [r for r in read(again / "findings.json") if r["purl"] == leaf]
    assert observed["osv_fix_versions"] == event["fix_hints"]
    assert observed["dependency_paths"] == rows[leaf]["dependency_paths"]
    assert not state["release_checks"] and not read(again / "summary.json")["applied"]

    # An unorderable replacement boundary is a coverage gap, not a resolution.
    invalid = _advisory(ecosystem, interval(("introduced", "0"), ("fixed", "unsupported")))
    db = write(tmp_path / "ambiguous.json", [invalid, parent_record])
    pending = tmp_path / "pending"
    assert watch.main([str(again), "--offline", "--advisories", str(db), "-o", str(pending)]) == 3
    partial = read(pending / "summary.json")
    assert partial["coverage"] == "partial" and partial["projects"][0]["lookup_issues"] == ["osv_range_unresolved"]
    assert [row["purl"] for row in partial["unconfirmed"]] == [leaf]
    risks = read(pending / project["artifacts"] / "open-risks.json")
    assert {r["purl"] for r in risks if r["status"] == "open"} == {parent, leaf}
