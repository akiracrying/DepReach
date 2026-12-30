"""Replay offline proposal inventories before assigning repair review priorities."""
from copy import deepcopy
import json

import pytest

from scripts import isolated_tests, repair_changes
from tests import test_ci as py, test_ci_cargo as cargo, test_ci_composer_fix as composer
from tests import test_ci_npm as npm, test_ci_npm_stable as stable, test_ci_pin_update as pins
from tests import test_npm_parent as parent
from tests.test_ci import read, write, repo as python_repo
from tests.test_ci_cargo import repo as cargo_repo
from tests.test_ci_composer_fix import checker
from tests.test_ci_npm import repo as npm_repo
from tests.test_ci_pin_update import repo as pins_repo
from tests.test_fleet import offline
from tests.test_hashed_pin_smoke import _case, _run, _SUITE
from tests.test_npm_fix import release as npm_release


pytestmark = pytest.mark.usefixtures("offline")


def _records(out):
    project, = read(out / "summary.json")["projects"]
    folder = out / project["artifacts"]
    return (project, *(read(folder / (k + ".json")) for k in (
        "findings", "proposal", "plan", "sbom", "proposed-sbom")))


def _assert(records, *, high=1, transitive=True, changes=1, instances=1, removed=1, remaining=0):
    original = deepcopy(records)
    assert repair_changes.validate(*records) == dict(changes=changes, removed=removed, remaining=remaining,
                                                   high=high, transitive=transitive, instances=instances)
    assert records == original


def _reject(records):
    with pytest.raises(ValueError, match="Inconsistent repair evidence"):
        repair_changes.validate(*records)


def _parent(root):
    source = root / "source"
    source.mkdir()
    parent.project(source)
    write(root / "db.json", [py.advisory("npm", "leaf", "1.1.0")])
    releases = write(root / "npm.json", [
        parent.parent(), parent.parent("2.1.0", parent.NEW), npm_release("leaf", "1.1.0")])
    return _records(py.run(source, "--npm-releases", str(releases))[1])


def test_pinned_requirements_do_not_invent_transitive_paths(python_repo):
    records = _records(py.run(python_repo, "--releases", str(python_repo.parent / "releases.json"))[1])
    _assert(records, transitive=False)
    assert not records[4]["dependencies"] and not records[5]["dependencies"]


def test_vdb_severity_uses_the_same_case_handling_as_ci(python_repo):
    records = _records(py.run(python_repo, "--releases", str(python_repo.parent / "releases.json"))[1])
    _, findings, _, plan, _, _ = records
    row, = findings
    row.update(source="vdb", severity="high", vdb_fix_versions=row.pop("osv_fix_versions"))
    del row["source_records"]
    plan["candidate_source"] = "unverified_vdb_fix_version"
    advisory, = plan["actions"][0]["advisories"]
    advisory["vdb_fix_versions"] = advisory.pop("osv_fix_versions")
    _assert(records, transitive=False)
    row["severity"] = None
    _assert(records, transitive=False, high=0)


@pytest.mark.parametrize("paired", [True, False])
def test_hashed_python_pins_require_confirmed_archive_updates(tmp_path, monkeypatch, paired):
    case = _case(tmp_path, continued=True, paired=paired)

    def invoke(args, cwd, timeout, *, stdout):
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _SUITE}).encode() + b"\n")
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    report, _ = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                     "--verify-image", isolated_tests.PYTHON_IMAGE)
    records = _records(report)
    _assert(records, transitive=False, high=0)
    records[2]["actions"][0]["changes_sha256"] = False
    _reject(records)


@pytest.mark.parametrize("damage", ["pin", "wheel", "blocked", "release", "line", "floor", "versions",
                                     "minimum", "original", "unknown", "example", "wrong_branch"])
def test_python_alternative_keeps_every_original_boundary(python_repo, damage):
    source = python_repo.parent
    write(source / "db.json", [py.advisory(), dict(py.advisory(fix="1.4.0"), id="HIGH-2", aliases=[])])
    releases = write(source / "other.json", [py.release(), py.release("1.4.0")])
    records = _records(py.run(python_repo, "--releases", str(releases))[1])
    _assert(records, removed=2, high=2, transitive=False)
    project, findings, proposal, plan, before, after = records
    item, = proposal["actions"]
    if damage == "pin":
        after["components"][0]["bom-ref"] = before["components"][0]["bom-ref"]
    elif damage == "wheel":
        item["wheel_filename"] = "other-1.4.0-py3-none-any.whl"
    elif damage == "blocked":
        item["status"] = "blocked"
    elif damage == "line":
        item["line"] = True
    elif damage == "release":
        item["target_findings"] = False
    elif damage == "floor":
        item["advisory_floors"].pop()
    elif damage == "versions":
        plan["actions"][0]["advisories"][1]["osv_fix_versions"] = ["1.3.0"]
    elif damage == "minimum":
        item["minimum_version"] = "1.3.0"
    elif damage == "original":
        item["original_candidate_version"] = "1.3.0"
    elif damage == "unknown":
        proposal["selection"] = "nearest"
    elif damage == "example":
        findings[1]["cve"] = findings[0]["cve"]
    else:
        item.update(candidate_version="2.0.0", target_purl="pkg:pypi/demo@2.0.0",
                    wheel_filename="demo-2.0.0-py3-none-any.whl")
        after["components"][0].update(version=item["candidate_version"], purl=item["target_purl"],
                                      **{"bom-ref": "python:demo@2.0.0"})
    _reject(records)


@pytest.mark.parametrize("damage", ["roots", "edge", "count", "duplicate", "dangling", "missing", "pin_ref", "parent"])
def test_changed_python_pin_can_introduce_a_child_but_cannot_replace_roots(pins_repo, damage):
    pins._source(pins_repo)
    _, _, folder, _ = pins._scan(pins_repo)
    records = _records(folder.parent)
    _assert(records)
    project, _, proposal, _, before, after = records
    graph = proposal["rescan"]["pin_graph"]
    assert project["pin_graph"]["edges"] + 1 == graph["edges"]
    roots = after["dependencies"][0]["dependsOn"]
    if damage == "roots":
        roots[0] = "python:leaf@1.3.0"
    elif damage == "edge":
        after["dependencies"][-2]["dependsOn"] = []
    elif damage == "count":
        graph["reachable"] -= 1
    elif damage == "duplicate":
        roots.append(roots[0])
    elif damage == "dangling":
        after["dependencies"][1]["dependsOn"] = ["python:leaf@1.2.0"]
    elif damage == "missing":
        del proposal["rescan"]["pin_graph"]
    elif damage == "parent":
        after["dependencies"][1]["dependsOn"] = ["python:helper@1.0.0"]
    else:
        before["components"][0]["bom-ref"] = "python:other@1.2.0"
    _reject(records)


def test_atomic_multi_pin_update_retains_unfixed_findings(python_repo):
    changes = [("demo", "1.2.0"), ("second", "1.0.0"), ("waiting", "1.1.0")]
    (python_repo / "requirements.txt").write_text("".join(f"{n}=={v}\n" for n, v in changes), encoding="utf-8")
    records = [dict(py.advisory(name=n), id=f"TEST-{i}", aliases=[]) for i, (n, _) in enumerate(changes)]
    records[-1]["affected"][0].pop("ranges")
    records[-1]["affected"][0]["versions"] = ["1.1.0"]
    records[0]["database_specific"]["severity"] = "CRITICAL"
    records[1]["database_specific"]["severity"] = "MEDIUM"
    write(python_repo.parent / "db.json", records)
    releases = write(python_repo.parent / "py.json", [
        pins._release("demo", "1.3.0"), pins._release("second", "1.3.0"), pins._release("waiting", "1.1.0")])
    data = _records(py.run(python_repo, "--releases", str(releases))[1])
    _assert(data, changes=2, instances=2, removed=2, remaining=1, transitive=False)
    assert data[2]["actions"][-1]["status"] == "blocked"
    data[2]["actions"].pop()
    _reject(data)


@pytest.mark.parametrize("damage", ["copies", "duplicate", "unknown", "ref", "missing", "graph", "names",
                                     "reused", "removed", "remaining", "versions", "target", "conflict",
                                     "relabel", "order", "bool", "digest", "metadata", "actions", "edge",
                                     "claimed_direct", "rescan", "gap"])
def test_scoped_npm_dependency_changes_every_copy_and_only_those_copies(npm_repo, damage):
    records = _records(npm.scan(npm_repo)[0])
    _assert(records, high=0, instances=2)
    project, findings, proposal, plan, before, after = records
    item, = proposal["actions"]
    result = proposal["rescan"]
    if damage == "copies":
        item["locations"].pop()
    elif damage == "duplicate":
        item["locations"] *= 2
    elif damage == "unknown":
        item["locations"][0] = "node_modules/private"
    elif damage == "ref":
        after["components"][0]["bom-ref"] = after["components"][1]["bom-ref"]
    elif damage == "missing":
        after["components"][-1] = before["components"][-1]
    elif damage == "graph":
        after["dependencies"][-1]["dependsOn"].pop()
    elif damage == "names":
        after["components"][1]["name"] = "other"
    elif damage == "reused":
        proposal["after_sha256"] = proposal["before_sha256"]
    elif damage == "removed":
        result["removed"] *= 2
    elif damage == "remaining":
        result["remaining"].append({"purl": item["target_purl"], "advisory": findings[0]["cve"]})
    elif damage == "versions":
        result["versions_checked"] = 3
    elif damage == "target":
        item["target_purl"] = "pkg:npm/%40other/lib@1.1.0"
    elif damage == "conflict":
        plan["actions"][0]["instances"][1]["relationship"] = "direct"
    elif damage == "relabel":
        findings[0]["component_refs"].pop()
    elif damage == "order":
        after["components"].reverse()
    elif damage == "bool":
        project["findings"] = True
    elif damage == "digest":
        result["input_sha256"] = project["input_sha256"]
    elif damage == "metadata":
        after["metadata"] = {}
    elif damage == "actions":
        proposal["actions"] *= 2
    elif damage == "claimed_direct":
        for bom in (before, after):
            root = bom["dependencies"][-1]
            root["dependsOn"].append("npm-instance:" + item["locations"][-1])
    elif damage == "rescan":
        result["reason"] = "proposed_graph_incomplete"
    elif damage == "gap":
        project["inventory_reasons"] = ["missing_parent"]
    else:
        for bom in (before, after):
            bom["dependencies"][-1]["dependsOn"] = []
    _reject(records)


@pytest.mark.parametrize("damage", ["omitted", "swapped", "shadowed"])
def test_npm_direct_and_nested_copies_require_their_own_parents(npm_repo, damage):
    from scripts import npm_inventory, npm_paths, remediation

    # Both parents even have the same canonical name and version. The alias
    # and its nested installation are distinguished by lock locations.
    lock = read(npm_repo / "package-lock.json")
    packages = lock["packages"]
    packages[""]["dependencies"].update(sibling="npm:parent@^2", consumer="^2")
    # This parent legitimately shares the hoisted copy with the root.
    packages["node_modules/consumer"] = packages["node_modules/parent"]
    packages["node_modules/sibling"] = dict(packages["node_modules/parent"], name="parent")
    packages["node_modules/sibling/node_modules/@example/lib"] = npm.installed("1.0.0")
    write(npm_repo / "package.json", packages[""])
    write(npm_repo / "package-lock.json", lock)
    records = _records(npm.scan(npm_repo)[0])
    _, [row], proposal, plan, before, after = records
    assert [i["relationship"] for i in plan["actions"][0]["instances"]] == ["direct", "transitive", "transitive"]
    assert {c["version"] for c in after["components"] if c["bom-ref"] in row["component_refs"]} == {"1.1.0"}
    _assert(records, high=0, instances=3)

    inventory = npm_inventory.read_npm_inventory(npm_repo)
    assert row["installation_paths"][0]["alternate_parents"] == ["node_modules/consumer"]
    left, right = [e for e in inventory["edges"] if e["to"].endswith("/node_modules/@example/lib")]
    if damage == "omitted":
        # Drop the same copy from the finding, the plan and the proposal.
        row["component_refs"].remove(npm_paths.instance_ref(right["to"]))
        proposal["actions"][0]["locations"].remove(right["to"])
    elif damage == "swapped":
        left["to"], right["to"] = right["to"], left["to"]
    else:
        # The direct copy cannot also serve a parent with a nearer copy.
        inventory["edges"].append(dict(left, to="node_modules/@example/lib"))
    for bom in (before, after):
        bom["dependencies"] = npm_inventory.npm_sbom(inventory)["dependencies"]
    row["installation_paths"] = npm_paths.InstallationPaths(inventory).for_finding(row)
    plan.update(remediation.build_plan([row]))
    _reject(records)


@pytest.mark.parametrize("existing", [True, False])
def test_npm_multiple_affected_copies_do_not_include_an_existing_target(tmp_path, existing):
    records = _records(npm.scan(stable._repo(tmp_path, existing=existing))[0])
    _assert(records, instances=2, high=0)
    project, _, proposal, *_ = records
    assert project["versions_checked"] - proposal["rescan"]["versions_checked"] == int(existing)
    proposal["actions"][0]["dependency_count"] += 1
    _reject(records)


@pytest.mark.parametrize("damage", ["role", "stray", "major", "dropped", "repeat", "child", "parent"])
def test_npm_parent_upgrade_needs_an_affected_child_and_real_blocking_parent(tmp_path, damage):
    records = _parent(tmp_path)
    _assert(records, changes=2, instances=2)
    _, _, proposal, _, before, after = records
    leaf, upgrade = proposal["actions"]
    if damage == "role":
        upgrade["role"] = "leaf"
    elif damage == "stray":
        upgrade["purl"] = "pkg:npm/unchanged@4.0.0"
    elif damage == "major":
        upgrade.update(target_purl="pkg:npm/parent@3.0.0", candidate_version="3.0.0")
        after["components"][1].update(version="3.0.0", purl=upgrade["target_purl"])
    elif damage == "dropped":
        proposal["actions"].pop()
    elif damage == "repeat":
        proposal["actions"].append(upgrade)
    elif damage == "child":
        leaf["candidate_version"] = "1.9.9"
    else:
        for bom in (before, after):
            bom["dependencies"][1]["dependsOn"].remove("npm-instance:node_modules/leaf")
            bom["dependencies"][-1]["dependsOn"].append("npm-instance:node_modules/leaf")
    _reject(records)


@pytest.mark.parametrize("damage", ["parents", "identity", "manifest", "version", "hash", "source", "scope", "graph"])
def test_cargo_bind_each_lock_ref_and_parent(cargo_repo, damage):
    records = _records(cargo._scan(cargo_repo)[0])
    _assert(records)
    project, findings, proposal, plan, before, after = records
    if damage == "parents":
        proposal["actions"][0]["incoming_constraints"] = True
    elif damage == "identity":
        plan["actions"][0]["candidate_version"] = "1.2.2"
    elif damage == "manifest":
        proposal["manifest_sha256"] = "f" * 64
    elif damage == "version":
        findings[0]["installed_version"] = "1.3.0"
    elif damage == "hash":
        proposal["rescan"]["input_sha256"] = "f" * 64
    elif damage == "source":
        after["components"][0]["properties"][0]["value"] = "private"
    elif damage == "graph":
        for bom in (before, after):
            bom["dependencies"][-1]["dependsOn"] = [bom["components"][0]["bom-ref"]]
            del bom["dependencies"][0]
    else:
        proposal["actions"][0]["target_purl"] += "?feature=private"
    _reject(records)


@pytest.mark.parametrize("layout", ["direct", "transitive", "diamond", "both", "dev"])
def test_composer_reconciles_every_parent_and_scope(tmp_path, checker, layout):
    data = composer.build(tmp_path, checker.php, checker.phar, mode=layout, child=True, prefix="v", kind="ECOSYSTEM")
    records = _records(composer._scan(data)[0])
    _assert(records, transitive=layout != "direct")
    records[2]["incoming_requirements"] += 1
    _reject(records)


@pytest.mark.parametrize("damage", ["remaining", "removed", "target", "role", "digest", "extra", "type", "copies"])
def test_composer_unfixed_parent_stays_in_rescan(tmp_path, checker, damage):
    example = composer.build(tmp_path, checker.php, checker.phar, mode="both", child=True)
    write(example.db, [composer.advisory(), composer.advisory("example/bridge", fixed=None, ident="TEST-BRIDGE")])
    records = _records(composer._scan(example)[0])
    _assert(records, remaining=1)
    project, _, proposal, _, _, after = records
    if damage == "remaining":
        proposal["rescan"]["remaining"] = []
    elif damage == "removed":
        proposal["rescan"]["removed"] = proposal["rescan"]["remaining"]
    elif damage == "target":
        proposal["actions"][0]["target_purl"] += ".0"
    elif damage == "role":
        after["components"][1]["properties"][0]["value"] = "dev"
    elif damage == "digest":
        proposal["project_sha256"] = project["input_sha256"]
    elif damage == "extra":
        after["components"].append(after["components"][0])
    elif damage == "type":
        proposal["archive_verified"] = 1
    else:
        proposal["packages_checked"] += 1
    _reject(records)
