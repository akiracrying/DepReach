"""Registry selection on synthetic npm v3 inventories. Both transports are local doubles."""
import copy
import json
from urllib.parse import quote

import pytest

from scripts.npm_candidates import parent_records
from tests.test_npm_fix import leaf, plan, release, snapshot
from tests.test_npm_parent import NEW, OLD, PARENT, parent, project, propose


class Registry:
    def __init__(self, names=("parent",), versions=("2.0.0", "2.1.0")):
        # Index values deliberately disagree with the exact release endpoint.
        self.indexes = {"https://registry.npmjs.org/" + quote(name, safe="@"): {
            "name": name, "dist-tags": {"latest": "3.0.0"},
            "versions": {v: {"dist": {"tarball": "https://private-token.invalid/archive"}} for v in versions}
        } for name in names}
        self.calls = []

    def fetch(self, url):
        self.calls.append(url)
        return self.indexes[url]

    def lookup(self, name, version):
        self.calls.append((name, version))
        if name == "leaf":
            return release(name, version)
        return parent(version, OLD if version == "2.0.0" else NEW, name=name)

    def collect(self, inventory, selected=None):
        selected = plan() if selected is None else selected
        original = copy.deepcopy((inventory, selected, self.indexes))
        rows, stats = parent_records(inventory, selected, fetch=self.fetch, lookup_release=self.lookup)
        assert original == (inventory, selected, self.indexes)
        assert stats["requests"] == len(self.calls) <= 32
        assert stats["requests"] == stats["index_requests"] + stats["release_requests"]
        assert "https://" not in json.dumps(stats) and "private-token" not in json.dumps([rows, stats])
        assert bool(rows) == (stats["reason"] is None)
        return rows, stats


def test_only_blocking_parent_and_numeric_stable_order_reach_proposal(tmp_path):
    inv, raw = project(tmp_path, more={"accepts": "1"}, entries={
        "node_modules/accepts": {**leaf("accepts"), "dependencies": {"leaf": "^1"}}})
    registry = Registry(versions=["2.10.0", "2.1.0", "2.0.0", "2.2.0", "1.9.9", "2.0.1-beta.1", "3.0.0", "2.0.1+x"])
    rows, stats = registry.collect(inv)
    assert registry.calls == ["https://registry.npmjs.org/parent", ("leaf", "1.1.0"), ("parent", "2.0.0"),
                              ("parent", "2.1.0"), ("parent", "2.2.0"), ("parent", "2.10.0")]
    assert stats["parents"] == 1 and stats["candidates"] == 3 and not stats["truncated"]
    assert stats["scope"] == "stable_same_major_or_same_minor_for_zero"
    after, evidence = propose(tmp_path, inv, raw, records=rows,
                              lookup=lambda purl: [{}] if purl.endswith("2.1.0") else [])
    assert evidence["status"] == "proposed" and evidence["rejected"] == {"parent_has_findings": 1}
    assert json.loads(after)["packages"][PARENT]["version"] == "2.2.0"


def test_scoped_name_and_zero_major_stay_in_the_same_minor(tmp_path):
    name, child = "@app/provider", "@app/child"
    inv, raw = snapshot(tmp_path, {
        f"node_modules/{name}": {**leaf(name, "0.1.2"), "dependencies": {child: OLD}},
        f"node_modules/{child}": leaf(child)}, root={"dependencies": {name: "*"}})
    registry = Registry([name], ["0.1.0", "0.1.2", "0.1.3", "0.2.0", "1.0.0"])

    def lookup(package, version):
        registry.calls.append((package, version))
        row = release(package, version)
        if package == name:
            row["dependencies"] = {child: OLD if version == "0.1.2" else NEW}
        return row

    registry.lookup = lookup
    selected = plan("%40app/child")
    rows, stats = registry.collect(inv, selected)
    assert registry.calls == ["https://registry.npmjs.org/@app%2Fprovider", (child, "1.1.0"),
                              (name, "0.1.2"), (name, "0.1.3")]
    assert stats["candidates"] == 1 and not stats["truncated"]
    assert propose(tmp_path, inv, raw, records=rows, selected=selected)[1]["status"] == "proposed"


@pytest.mark.parametrize("installed,outside", [("2.0.0", "3.0.0"), ("0.1.0", "0.2.0"), ("0.1.0", "0.10.0")])
def test_outside_release_line_stops_at_index_even_with_wildcard_root(tmp_path, installed, outside):
    inv, _ = project(tmp_path, root_range="*", entries={
        PARENT: {**leaf("parent", installed), "dependencies": parent()["dependencies"]},
    })
    registry = Registry(versions=[installed, outside])
    rows, stats = registry.collect(inv)
    assert not rows and stats["reason"] == "no_compatible_parent_versions"
    assert registry.calls == ["https://registry.npmjs.org/parent"]


@pytest.mark.parametrize("kind", ["dependencies", "peerDependencies", "optionalDependencies"])
def test_incoming_constraints_are_applied_before_release_requests(tmp_path, kind):
    inv, _ = project(tmp_path, more={"other": "1"}, entries={
        "node_modules/other": {**leaf("other"), kind: {"parent": "~2.0.0"}}})
    registry = Registry(versions=["2.0.0", "2.0.8", "2.1.0", "2.2.0"])
    rows, stats = registry.collect(inv)
    assert stats["candidates"] == 1 and rows[-1]["version"] == "2.0.8"
    assert ("parent", "2.1.0") not in registry.calls


def test_alias_and_nested_copy_share_the_tightest_incoming_range(tmp_path):
    nested = "node_modules/other/node_modules/alias"
    inv, raw = project(tmp_path, more={"other": "1"}, entries={
        "node_modules/other": {**leaf("other"), "dependencies": {"alias": "npm:parent@~2.0"}},
        nested: {**leaf("parent", "2.0.0"), "name": "parent", "dependencies": parent()["dependencies"]}})
    registry = Registry(versions=["2.0.0", "2.0.3", "2.1.0"])
    rows, stats = registry.collect(inv)
    assert stats["parents"] == stats["candidates"] == 1 and stats["requests"] == 4
    after, evidence = propose(tmp_path, inv, raw, records=rows)
    assert evidence["status"] == "proposed"
    assert {json.loads(after)["packages"][p]["version"] for p in (PARENT, nested)} == {"2.0.3"}


@pytest.mark.parametrize("mode", ["no_conflict", "root", "peerDependencies", "optionalDependencies",
                                  "ambiguous", "v2", "multiple_leaves", "overrides", "no_leaf"])
def test_nonordinary_or_incomplete_constraints_never_contact_a_registry(tmp_path, mode):
    options = {}
    if mode == "no_conflict":
        options["leaf_range"] = "^1"
    elif mode == "root":
        options["more"] = {"leaf": OLD}
    elif mode.endswith("Dependencies"):
        options.update(more={"other": "1"}, entries={"node_modules/other": {**leaf("other"), mode: {"leaf": OLD}}})
    elif mode == "ambiguous":
        options.update(more={"other": "1"}, entries={
            "node_modules/other": {**leaf("other"), "dependencies": {"parent": "1"}},
            "node_modules/other/node_modules/parent": {**leaf("parent"), "dependencies": {"leaf": OLD}}})
    elif mode == "v2":
        options["lock_version"] = 2
    inv, _ = project(tmp_path, **options)
    if mode == "overrides":
        inv["root_overrides"] = True
    selected = plan()
    if mode == "multiple_leaves":
        selected["actions"] *= 2
    if mode == "no_leaf":
        selected = plan("missing")
    rows, stats = Registry().collect(inv, selected)
    assert not rows and stats["reason"] and stats["requests"] == 0


@pytest.mark.parametrize("field,value", [
    ("name", "private-token/name"), ("version", "2.0.0/private-token"),
    ("purl", "pkg:npm/%2E%2E/private-token@2.0.0"), ("source_kind", "workspace"),
    ("resolved", "https://private-token@registry.npmjs.org/parent/-/parent-2.0.0.tgz"),
    ("integrity", "unverifiable"), ("source_location", "../private-token"), ("has_install_script", True),
])
def test_mismatched_or_non_public_parent_identity_is_never_sent(tmp_path, field, value):
    inv, _ = project(tmp_path)
    item = next(i for i in inv["instances"] if i["location"] == PARENT)
    item[field] = value
    rows, stats = Registry().collect(inv)
    assert not rows and stats["reason"] and stats["requests"] == 0


@pytest.mark.parametrize("mode", ["index_error", "missing", "source_missing", "wrong_name", "bad_version",
                                  "no_options", "too_many", "wrong_type", "error_document"])
def test_bad_registry_index_or_no_compatible_version_stops_before_exact_lookups(tmp_path, mode):
    inv, _ = project(tmp_path)
    registry = Registry()
    key, = registry.indexes
    doc = registry.indexes[key]
    if mode == "index_error":
        def fail(url):
            registry.calls.append(url)
            raise OSError("private-token")
        registry.fetch = fail
    elif mode == "missing":
        registry.indexes[key] = None
    elif mode == "source_missing":
        del doc["versions"]["2.0.0"]
    elif mode == "wrong_name":
        doc["name"] = "private-token"
    elif mode == "bad_version":
        doc["versions"]["../../private-token"] = {}
    elif mode == "no_options":
        del doc["versions"]["2.1.0"]
    elif mode == "too_many":
        doc["versions"] = {f"2.0.{i}": {} for i in range(10_001)}
    elif mode == "wrong_type":
        doc["versions"] = list(doc["versions"])
    else:
        doc["error"] = "private-token"
    rows, stats = registry.collect(inv)
    assert not rows and stats["reason"] and stats["requests"] == 1
    assert stats["truncated"] == (mode == "too_many")


@pytest.mark.parametrize("mode", ["leaf", "source", "network", "missing", "wrong_version", "wrong_tarball", "no_dist"])
def test_no_partial_snapshot_or_raw_error_survives_lookup_failure(tmp_path, mode):
    inv, _ = project(tmp_path)
    registry = Registry(versions=["2.0.0", "2.1.0", "2.2.0"])
    original = registry.lookup

    def broken(name, version):
        row = original(name, version)
        if mode == "leaf" and name == "leaf":
            row["name"] = "private-token"
        if mode == "source" and version == "2.0.0":
            return None
        if version == "2.2.0":
            if mode == "network":
                raise ConnectionError("private-token")
            if mode == "missing":
                return None
            if mode == "wrong_version":
                row["version"] = "2.8.0"
            if mode == "wrong_tarball":
                row["dist"]["tarball"] = "https://private-token.invalid/download"
            if mode == "no_dist":
                del row["dist"]
        return row

    registry.lookup = broken
    rows, stats = registry.collect(inv)
    assert not rows and stats["reason"]


@pytest.mark.parametrize("count,options", [(1, 8), (1, 9), (4, 8), (5, 1)])
def test_version_and_total_request_caps_are_explicit_and_cover_each_parent(tmp_path, count, options):
    names = [f"parent{i}" for i in range(count)]
    versions = [f"2.0.{i}" for i in reversed(range(options + 1))]
    entries = {f"node_modules/{name}": {**leaf(name, "2.0.0"), "dependencies": parent()["dependencies"]}
               for name in names}
    inv, raw = snapshot(tmp_path, {**entries, "node_modules/leaf": leaf(),
                                   "node_modules/unchanged": leaf("unchanged", "4.0.0")},
                        root={"dependencies": dict.fromkeys(names, "2")})
    rows, stats = Registry(names, versions).collect(inv)
    assert stats["truncated"] == (options > 8 or count >= 4)
    assert stats["parents"] == count
    if count > 4:
        assert not rows and stats["requests"] == 0 and stats["reason"] == "parent_count_limit"
        return
    assert stats["requests"] == (32 if count == 4 else 11)
    assert stats["candidates"] == (23 if count == 4 else 8)
    for name in names:
        picked = [r["version"] for r in rows if r["name"] == name]
        assert 2 <= len(picked) <= 9
        assert picked == [f"2.0.{i}" for i in range(len(picked))]
    after, evidence = propose(tmp_path, inv, raw, records=rows)
    assert after != raw and evidence["status"] == "proposed" and len(evidence["actions"]) == count + 1
