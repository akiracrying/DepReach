"""Exercise new-only policy on synthetic Maven and NuGet resolution exports."""
from copy import deepcopy
import re

import pytest

from scripts import ci
from tests.test_build_plan_ci import _hint
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_resolved_exports import (
    _CLR_NEW, _JAVA_LEAF, _MAVEN, _NUGET, _assets, _jar, _private_data_absent, _tree,
)
from tests.test_fleet import offline


_FILES = {"Maven": "services/api/" + _MAVEN, "NuGet": "services/web/" + _NUGET}
_PURLS = {"Maven": _JAVA_LEAF, "NuGet": _CLR_NEW}


def _project(root, ecosystem):
    if ecosystem == "Maven":
        return _tree(root / "services/api")
    return _assets(root / "services/web", "1.2.4")


def _add_path(file, ecosystem, *, version="3.0.0", target="net9.0/win-x64"):
    data = read(file)
    if ecosystem == "Maven":
        data["children"].insert(0, _jar("proxy", version, _jar("codec", "1.2.3", scope="runtime")))
    else:
        tfm = target.partition("/")[0]
        if tfm not in data["project"]["frameworks"]:
            frameworks = data["project"]["frameworks"]
            frameworks[tfm] = {**frameworks["net9.0"], "targetAlias": tfm}
            groups = data["projectFileDependencyGroups"]
            groups[tfm] = groups["net9.0"]
        data["targets"][target] = data["targets"]["net9.0"]
    write(file, data)


def _damage(file, issue):
    data = read(file)
    if issue == "missing_edge":
        data["targets"]["net9.0/linux-x64"]["Sample.Gateway/2.0.0"].pop("dependencies")
    elif issue == "unknown_parent":
        data["children"][0]["version"] = "2.0.0-SNAPSHOT"
    else:
        children = data["children"][0]["children"]
        children.append(deepcopy(children[0]))
    write(file, data)


def _compare(base, head, *, code, name="result", threshold="any", severity="HIGH", new_only=True,
             omit_dev=False, triggered=None):
    before = snapshot(base), snapshot(head)
    records = [{**_hint(eco, "1.2.5"), "database_specific": {"severity": severity}} for eco in _FILES]
    db = write(base.parent / f"{name}-advisories.json", records)
    out = base.parent / name
    flags = (["--new-only"] if new_only else []) + (["--omit-dev"] if omit_dev else [])
    result = ci.main([str(head), "--base-root", str(base), "--offline", "--advisories", str(db),
                      "--fail-on", threshold, *flags, "-o", str(out)])
    summary = read(out / "summary.json")
    assert result == summary["exit_code"] == code, summary
    assert not summary["errors"] and not summary["applied"] and not summary["skipped"]
    assert summary["policy"]["new_only"] is new_only
    assert summary["policy"]["triggered"] is (code == 1 if triggered is None else triggered)
    assert (snapshot(base), snapshot(head)) == before
    assert not list(out.rglob("proposal.json")) and not (out / "verification.json").exists()
    for root in (base, head):
        _private_data_absent(out, root)
    diff = read(out / "diff.json")
    for key in ("new", "resolved", "added_instances", "removed_instances", "unchanged", "coverage_regressions"):
        assert summary["comparison"][key] == len(diff[key])
    assert summary["comparison"]["comparable"] is diff["comparable"]
    assert summary["findings"] == len(read(out / "findings.json"))
    assert all(r["reachability"]["is_reachable"] is None for r in read(out / "findings.json"))
    return diff


def _added(diff, ecosystem, *, severity="HIGH"):
    assert diff["comparable"] and not diff["coverage_regressions"]
    assert not diff["new"] and not diff["new_advisories"] and not diff["resolved"] and not diff["uncertain"]
    unchanged, = diff["unchanged"]
    extra, = diff["added_instances"]
    assert extra["manifest"] == _FILES[ecosystem] and extra["purl"] == _PURLS[ecosystem]
    assert extra["cve"] == "TEST-LEAF" and extra["severity"] == severity
    assert extra["fingerprint"] == unchanged["fingerprint"] != extra["instance_fingerprint"]
    assert re.fullmatch("[0-9a-f]{64}", extra["instance_fingerprint"])
    assert "installation_path" not in extra and extra["component_ref"] in unchanged["component_refs"]
    route = extra["dependency_path"]
    assert route["component_ref"] == extra["component_ref"] == route["steps"][-1]["to"]
    assert route["status"] == "resolved" and route in unchanged["dependency_paths"]
    assert route["steps"][-1]["purl"] == extra["purl"]
    return extra


@pytest.mark.parametrize(("ecosystem", "target"), [
    ("Maven", None), ("NuGet", "net9.0/win-x64"), ("NuGet", "net10.0"),
])
def test_new_context_blocks_one_unchanged_advisory_and_reverses_as_a_removal(tmp_path, ecosystem, target):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    _project(base, ecosystem)
    added = _project(head, ecosystem)
    _add_path(added, ecosystem, target=target)
    diff = _compare(base, head, code=1)
    extra = _added(diff, ecosystem)
    assert not diff["removed_instances"]
    route = extra["dependency_path"]
    if ecosystem == "Maven":
        assert route["scope"] == "runtime" and route["steps"][0]["purl"] == "pkg:maven/org.example/proxy@3.0.0"
    else:
        assert route["target"] == target
    reverse = _compare(head, base, code=0, name="reverse")
    assert reverse["removed_instances"] == [extra]
    assert not reverse["added_instances"] and not reverse["resolved"] and not reverse["new"]
    assert len(reverse["unchanged"]) == 1
    full = _compare(head, base, code=1, name="without-new-only", new_only=False)
    assert full["removed_instances"] == [extra] and not full["added_instances"]


@pytest.mark.parametrize(("field", "old", "new"), [
    ("scope", "test", "runtime"), ("optional", "false", "true"),
])
def test_maven_scope_or_optional_change_replaces_the_path_without_claiming_a_fix(tmp_path, field, old, new):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    for root, value in ((base, old), (head, new)):
        file = _project(root, "Maven")
        data = read(file)
        data["children"][0]["children"][0][field] = value
        write(file, data)
    diff = _compare(base, head, code=1)
    added = _added(diff, "Maven")
    removed, = diff["removed_instances"]
    assert removed["dependency_path"]["steps"][-1][field] == old
    assert added["dependency_path"]["steps"][-1][field] == new
    assert added["instance_fingerprint"] != removed["instance_fingerprint"]
    if field == "scope":
        # With the baseline test scope omitted the leaf is genuinely new.
        production = _compare(base, head, code=1, name="production", omit_dev=True)
        assert not production["added_instances"] and not production["unchanged"]
        row, = production["new"]
        assert row["purl"] == _JAVA_LEAF


def test_parent_version_and_sibling_order_do_not_participate_in_the_maven_instance_identity(tmp_path):
    base, first, second = (tmp_path / ("private-" + name) for name in ("base", "first", "second"))
    _project(base, "Maven")
    left = _project(first, "Maven")
    right = _project(second, "Maven")
    _add_path(left, "Maven")
    _add_path(right, "Maven", version="3.1.0")
    data = read(right)
    data["children"].reverse()
    write(right, data)
    a = _added(_compare(base, first, code=1, name="older-parent"), "Maven")
    b = _added(_compare(base, second, code=1, name="newer-parent"), "Maven")
    assert a["component_ref"] != b["component_ref"]
    assert a["instance_fingerprint"] == b["instance_fingerprint"]
    unchanged = _compare(first, second, code=0)
    assert unchanged["comparable"] and not unchanged["new"]
    assert not unchanged["added_instances"] and not unchanged["removed_instances"]
    assert len(unchanged["unchanged"]) == 1


def test_shorter_route_to_the_same_nuget_target_is_not_an_extra_installation(tmp_path):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    _project(base, "NuGet")
    file = _project(head, "NuGet")
    data = read(file)
    dependencies = data["project"]["frameworks"]["net9.0"]["dependencies"]
    dependencies["Sample.Codec"] = {"target": "Package", "version": "[1.2.4, )"}
    data["projectFileDependencyGroups"]["net9.0"].append("Sample.Codec >= 1.2.4")
    write(file, data)
    diff = _compare(base, head, code=0)
    assert diff["comparable"] and not diff["new"]
    assert not diff["added_instances"] and not diff["removed_instances"]
    current, = diff["unchanged"]
    assert {route["target"]: len(route["steps"]) for route in current["dependency_paths"]} == {
        "net8.0": 2, "net9.0": 1, "net9.0/linux-x64": 1}


@pytest.mark.parametrize(("severity", "threshold", "code"), [
    ("MEDIUM", "high", 0), ("HIGH", "high", 1), ("HIGH", "critical", 0), ("CRITICAL", "critical", 1),
])
def test_severity_gate_uses_the_added_instance_even_when_there_are_no_new_packages(tmp_path, severity, threshold, code):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    _project(base, "NuGet")
    _add_path(_project(head, "NuGet"), "NuGet")
    diff = _compare(base, head, code=code, threshold=threshold, severity=severity)
    _added(diff, "NuGet", severity=severity)


@pytest.mark.parametrize(("ecosystem", "issue"), [
    ("NuGet", "missing_edge"), ("Maven", "unknown_parent"), ("Maven", "duplicate"),
])
@pytest.mark.parametrize("side", ["base", "head"])
def test_unknown_context_on_either_side_is_a_gap_not_an_addition_or_removal(tmp_path, ecosystem, issue, side):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    paths = {"base": _project(base, ecosystem), "head": _project(head, ecosystem)}
    _damage(paths[side], issue)
    diff = _compare(base, head, code=3)
    assert not diff["comparable"] and not diff["added_instances"] and not diff["removed_instances"]
    assert not diff["new"] and not diff["resolved"]
    assert {"manifest": _FILES[ecosystem], "reason": side + "_build_context_unverified"} in diff["coverage_regressions"]


def test_incomplete_comparison_takes_priority_without_losing_an_independent_addition(tmp_path):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    for ecosystem in _FILES:
        _project(base, ecosystem)
    _add_path(_project(head, "Maven"), "Maven")
    _damage(_project(head, "NuGet"), "missing_edge")
    diff = _compare(base, head, code=3, triggered=True)
    assert not diff["comparable"] and not diff["new"] and not diff["removed_instances"]
    addition, = diff["added_instances"]
    assert addition["manifest"] == _FILES["Maven"] and addition["purl"] == _JAVA_LEAF
    assert {"manifest": _FILES["NuGet"], "reason": "head_build_context_unverified"} in diff["coverage_regressions"]
