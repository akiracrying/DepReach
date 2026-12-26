"""Use the real lock projection and CI finding shape with an offline advisory double."""
import hashlib
from copy import deepcopy

import pytest

from scripts import ci
from scripts.discovery import DependencyPaths
from scripts.npm_paths import instance_ref
from scripts.remediation import build_plan
from tests.test_pnpm_lock import WORKSPACE, inventory


_LOCK = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@org/client': {specifier: ^1, version: 1.0.0}
packages:
  '@org/client@1.0.0':
    resolution: {integrity: sha512-test}
  leaf@2.0.0:
    resolution: {integrity: sha512-test}
snapshots:
  '@org/client@1.0.0':
    dependencies:
      leaf: 2.0.0
  leaf@2.0.0: {}
"""
_ROOT = "pkg:npm/%40org/client@1.0.0"
_LEAF = "pkg:npm/leaf@2.0.0"


def _ref(key):
    return "depreach:pnpm:" + hashlib.sha256(key.encode()).hexdigest()


class _Advisories:
    @staticmethod
    def lookup(purl):
        return [{"purl": purl, "source": "osv", "cve": "TEST-1", "osv_fix_versions": ["2.0.1"]}], []


def _rows(tmp_path, text=_LOCK):
    bom = inventory(tmp_path, text)
    rows, _, gaps = ci._matches(bom, DependencyPaths(bom), _Advisories(), "apps/web/pnpm-lock.yaml")
    assert not gaps
    return {row["purl"]: row for row in rows}


def _instances(*rows):
    action, = build_plan(list(rows))["actions"]
    return action["instances"]


def test_direct_and_transitive_instances_follow_the_exact_scoped_snapshot(tmp_path):
    rows = _rows(tmp_path)
    before = deepcopy(rows)
    actions = {a["purl"]: a for a in build_plan(list(rows.values()))["actions"]}
    assert rows == before
    context = {"root_dependency": "@org/client", "partial": True, "declaration_group": "importers",
               "review_other_parents": False}
    assert actions[_ROOT]["instances"] == [
        {**context, "component_ref": _ref("@org/client@1.0.0"), "relationship": "direct"}]
    assert actions[_LEAF]["instances"] == [
        {**context, "component_ref": _ref("leaf@2.0.0"), "relationship": "transitive"}]
    assert actions[_LEAF]["candidate_version"] == "2.0.1"
    assert "root dependency" in actions[_LEAF]["next_action"]


def test_peer_context_cannot_be_rebuilt_from_a_bare_purl(tmp_path):
    rows = _rows(tmp_path, WORKSPACE)
    direct = rows["pkg:npm/%40org/plugin@1.0.0"]
    assert len(direct["component_refs"]) == 2
    for row in (direct, rows["pkg:npm/host@19.0.0"]):
        assert all(p["status"] == "resolved" for p in row["dependency_paths"])
        assert _instances(row) == [{"component_ref": ref, "relationship": "unknown"} for ref in row["component_refs"]]
    helper, = _instances(rows["pkg:npm/helper@3.2.0"])
    assert helper["relationship"] == "direct" and helper["declaration_group"] == "importers"


@pytest.mark.parametrize("case", [
    "no_path", "ref", "status", "reason", "truncated", "empty", "limit", "origin", "gap", "cycle",
    "other_ecosystem", "parent_version", "parent_ref", "target_version", "target_ref", "wrong_position",
    "conflict", "foreign_manifest", "absolute_manifest", "mixed_evidence", "shorter_path",
])
def test_insufficient_or_mismatched_paths_do_not_suggest_a_root(tmp_path, case):
    row = _rows(tmp_path)[_LEAF]
    path, = row["dependency_paths"]
    first, last = path["steps"]
    if case == "no_path":
        del row["dependency_paths"]
    elif case == "ref":
        path["component_ref"] = first["to"]
    elif case == "status":
        path["status"] = "unknown"
    elif case == "reason":
        path["reasons"] = ["no_dependency_path_from_root"]
    elif case == "truncated":
        path["truncated"] = True
    elif case == "empty":
        path["steps"] = []
    elif case == "limit":
        path["steps"] *= 33
    elif case == "origin":
        first["from"] = ""
    elif case == "gap":
        last["from"] = _ref("elsewhere@1.0.0")
    elif case == "cycle":
        path["steps"].insert(1, {**first, "from": first["to"]})
    elif case == "other_ecosystem":
        first["purl"] = "pkg:cargo/client@1.0.0"
    elif case == "parent_version":
        first["purl"] = "pkg:npm/%40org/client@1.0.1"
    elif case == "parent_ref":
        first["to"] = last["from"] = _ref("@org/client@1.0.1")
    elif case == "target_version":
        last["purl"] = "pkg:npm/leaf@2.0.1"
        last["to"] = path["component_ref"] = _ref("leaf@2.0.1")
        row["component_refs"] = [last["to"]]
    elif case == "target_ref":
        last["to"] = _ref("leaf@2.0.1")
    elif case == "wrong_position":
        path["steps"].reverse()
    elif case == "conflict":
        row["dependency_paths"].append({**path, "steps": [{**last, "from": "depreach:root"}]})
    elif case == "foreign_manifest":
        row["manifest"] = "apps/web/yarn.lock"
    elif case == "absolute_manifest":
        row["manifest"] = "/outside/pnpm-lock.yaml"
    elif case == "shorter_path":
        last["alternate_parents"] = ["depreach:root"]
    else:
        row["installation_paths"] = [path]
    assert _instances(row) == [{"component_ref": row["component_refs"][0], "relationship": "unknown"}]


def test_bind_paths_by_ref_across_advisories_without_borrowing_missing_evidence(tmp_path):
    row = _rows(tmp_path)[_LEAF]
    step = row["dependency_paths"][0]["steps"][1]
    step["omitted_parent_count"] = 1
    sibling = {**row, "cve": "TEST-2"}
    item, = _instances(row, sibling)
    assert item["review_other_parents"] and item["partial"]
    for change in ({"dependency_paths": []}, {"manifest": "different/pnpm-lock.yaml"}, {"manifest": "yarn.lock"}):
        assert _instances(row, {**sibling, **change}) == [
            {"component_ref": _ref("leaf@2.0.0"), "relationship": "unknown"}]


def test_npm_and_pnpm_instances_of_the_same_version_stay_separate(tmp_path):
    row = _rows(tmp_path)[_LEAF]
    location = "node_modules/leaf"
    ref = instance_ref(location)
    step = {"from": "", "to": location, "purl": _LEAF, "declared_name": "leaf", "kind": "dependencies"}
    npm = {"purl": _LEAF, "manifest": "package-lock.json", "component_refs": [ref],
           "installation_paths": [{"component_ref": ref, "steps": [step], "status": "resolved", "tree_complete": True}]}
    instances = {item["component_ref"]: item for item in _instances(row, npm)}
    assert instances[ref]["relationship"] == "direct" and instances[ref]["root_dependency"] == "leaf"
    assert instances[ref]["declaration_group"] == "dependencies" and not instances[ref]["partial"]
    assert instances[_ref("leaf@2.0.0")]["relationship"] == "transitive"
