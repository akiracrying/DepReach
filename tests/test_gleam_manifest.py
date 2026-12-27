"""Verify Gleam's main and development closures on authored, offline lock data."""
from copy import deepcopy
import hashlib
import json

import pytest

from scripts import gleam_manifest as gleam, polyglot


def _package(name, *children, source="hex", version="1.2.3"):
    row = dict(name=name, version=version, source=source, build_tools=["gleam"], requirements=list(children))
    if source == "hex":
        row["outer_checksum"] = hashlib.sha256(name.encode()).hexdigest().upper()
    elif source == "git":
        row.update(repo="https://private.invalid/hidden", commit="a" * 40, path="sub")
    else:
        row["path"] = "../private"
    return row


def _approvals(rows):
    return [dict(name=r["name"], version=r["version"], outer_sha256=r["outer_checksum"].lower())
            for r in rows if r["source"] == "hex"]


def _inputs():
    rows = [_package("right", "leaf"), _package("left", "leaf"), _package("leaf", "helper"), _package("helper")]
    rows[0].update(build_tools=["rebar3", "make"], otp_app="test_app")
    rows[1]["outer_checksum"] = rows[1]["outer_checksum"].lower()
    roots = {"left": {"version": ">= 1.0.0 and < 2.0.0"}, "right": {"version": "~> 1.2"}}
    project = dict(name="app", dependencies={"left": roots["left"]["version"]}, dev_dependencies={"right": "~> 1.2"})
    return dict(packages=rows, requirements=roots), project, _approvals(rows)


def _read(doc, project=None, packages=None, *, include_dev=True):
    inv = polyglot._Inventory("gleam", include_dev)
    counts = gleam.read_gleam(inv, doc, project=project, packages=packages)
    return inv, counts


def _groups(inv):
    return {row["name"]: row["properties"][1]["value"] for row in inv.components}


@pytest.mark.parametrize("spelling", ["dev_dependencies", "dev-dependencies"])
@pytest.mark.parametrize("reverse", [True, False])
def test_diamond_keeps_both_root_groups_and_both_incoming_edges(spelling, reverse):
    doc, project, packages = _inputs()
    project[spelling] = project.pop("dev_dependencies")
    if reverse:
        packages.reverse()
        doc["packages"].reverse()
    original = deepcopy((doc, project, packages))
    inv, counts = _read(doc, project, packages)
    assert original == (doc, project, packages)
    assert counts == dict(entries=4, approved=4, other=0, edges=3, missing_edges=0, main_roots=1, dev_roots=1,
                          missing_roots=0, unrooted=0)
    assert inv.reasons == {"gleam_installation_unverified", "gleam_requirements_unverified"}
    assert _groups(inv) == {"left": "main", "right": "dev", "leaf": "both", "helper": "both"}
    helper, leaf, left, right = (f"depreach:gleam:{i}" for i in range(1, 5))
    assert inv.gleam_roots == {"main": [left], "dev": [right]}
    assert dict(inv.edges) == {polyglot._ROOT: {left, right}, left: {leaf}, right: {leaf}, leaf: {helper}}
    for name, row in zip(["helper", "leaf", "left", "right"], inv.components, strict=True):
        digest = hashlib.sha256(name.encode()).hexdigest()
        assert row["purl"] == f"pkg:hex/{name}@1.2.3"
        assert row["properties"][0] == {"name": "depreach:outer_sha256", "value": digest}
        assert row["properties"][1]["name"] == "depreach:scope"
    assert inv.export(b"")["depreach"]["completeness"] == "partial"


@pytest.mark.parametrize("root_group", ["dependencies", "dev_dependencies"])
def test_direct_root_can_also_be_transitive(root_group):
    doc, project, packages = _inputs()
    project[root_group]["leaf"] = {"version": "1.2.3"}
    doc["requirements"]["leaf"] = {"version": "1.2.3"}
    inv, counts = _read(doc, project, packages)
    assert counts["dev_roots"] + counts["main_roots"] == 3 and counts["edges"] == 3
    assert "depreach:gleam:2" in inv.edges[polyglot._ROOT]
    assert _groups(inv)["leaf"] == _groups(inv)["helper"] == "both"


@pytest.mark.parametrize("include_dev", [True, False])
@pytest.mark.parametrize("empty", [False, True])
def test_raw_lock_exposes_only_anonymous_counts(empty, include_dev):
    doc, _, _ = _inputs()
    if empty:
        doc = {"packages": [], "requirements": {}}
    inv, counts = _read(doc, include_dev=include_dev)
    assert counts["entries"] == counts["other"] == len(doc["packages"])
    assert not any(n for key, n in counts.items() if key not in ("entries", "other"))
    assert not inv.components and not inv.edges and not hasattr(inv, "gleam_roots")
    bom = inv.export(b"fixture")
    assert not any(name in json.dumps(bom) for name in ("left", "right", "helper", "leaf", "test_app"))
    assert bom["depreach"]["completeness"] == "unknown"
    assert ("dev_scope_not_distinguishable" in inv.reasons) is (not include_dev)
    assert {"gleam_registry_unapproved", "no_versioned_components"} <= inv.reasons


@pytest.mark.parametrize("source", ["git", "local", "hex"])
def test_unapproved_parent_and_child_do_not_bridge_unknown_links(source):
    doc, project, packages = _inputs()
    private = _package("secret", "unknown", source=source)
    doc["packages"].extend([private, _package("unknown")])
    packages.extend(_approvals(doc["packages"][-1:]))
    doc["packages"][1]["requirements"].extend(["secret", "absent"])
    spec = {"git": private.get("repo"), "ref": "branch", "path": "sub"} if source == "git" else (
        {"path": "../private"} if source == "local" else {"version": "~> 1.2"})
    doc["requirements"]["secret"] = project["dev_dependencies"]["secret"] = spec
    inv, counts = _read(doc, project, packages)
    assert counts == dict(entries=6, approved=5, other=1, edges=3, missing_edges=2, main_roots=1, dev_roots=1,
                          missing_roots=1, unrooted=1)
    assert {"gleam_unapproved_packages", "gleam_missing_edges", "gleam_missing_roots", "gleam_unrooted"} <= inv.reasons
    assert _groups(inv)["unknown"] == "unknown"
    result = json.dumps(inv.export(b""))
    assert not any(n in result for n in ("secret", "private", "branch", "absent"))
    assert "depreach:gleam:5" not in set().union(*inv.edges.values())


def test_missing_roots_and_edges_in_a_partial_manifest_preserve_other_evidence():
    doc, project, packages = _inputs()
    del doc["packages"][0], packages[0]
    doc["packages"][0]["requirements"].append("right")
    inv, counts = _read(doc, project, packages)
    assert counts["missing_roots"] == counts["missing_edges"] == 1
    assert counts["main_roots"] == 1 and not counts["dev_roots"]
    assert _groups(inv) == {"left": "main", "leaf": "main", "helper": "main"}


def test_no_root_can_be_inferred_from_approved_versions_alone():
    doc, project, packages = _inputs()
    for key in ("dependencies", "dev_dependencies"):
        del project[key]
    doc["requirements"].clear()
    inv, counts = _read(doc, project, packages)
    assert counts["unrooted"] == 4 and counts["edges"] == 3
    assert inv.gleam_roots == {"main": [], "dev": []} and polyglot._ROOT not in inv.edges
    assert set(_groups(inv).values()) == {"unknown"}


@pytest.mark.parametrize("requirement", [">= 1.0.0 and < 2.0.0", "~> 1.18", "2.0.0", "> 99.0.0"])
def test_compiler_syntax_does_not_assert_an_installed_version(requirement):
    doc, project, packages = _inputs()
    project["gleam"] = requirement
    inv, counts = _read(doc, project, packages)
    assert counts["approved"] == 4
    assert "gleam_requirements_unverified" in inv.reasons
    assert inv.export(b"")["depreach"]["completeness"] == "partial"


@pytest.mark.parametrize("requirement", ["wrong", ">= 1.0.0 and wrong", "> 1.0", "", 1, True, None, [], {}])
def test_invalid_compiler_requirement_blocks_projection(requirement):
    doc, project, packages = _inputs()
    project["gleam"] = requirement
    with pytest.raises(ValueError):
        _read(doc, project, packages)


@pytest.mark.parametrize("spec,ok", [
    ("1.2.3", True), ("==1.2.3", True), ("== 1.2.4", False), ("< 1.2.3", False),
    ("<= 1.2.3", True), (">= 1.2.3", True), ("> 1.2.3", False), (">0.9.9", True),
    ("~> 1.1", True), ("~> 1.1.0", False), ("~> 1.2.2", True), ("~>1.3", False),
    (">= 1.2.3 and < 1.2.4", True), (">= 1.0.0 and < 1.2.3", False),
    (">= 1.2.4 and < 2.0.0", False), (">=1.2.3 and <=1.2.3", True),
])
def test_project_range_compares_the_actual_selected_version(spec, ok):
    doc, project, packages = _inputs()
    doc["requirements"]["right"]["version"] = project["dev_dependencies"]["right"] = spec
    if ok:
        assert _read(doc, project, packages)[1]["dev_roots"] == 1
    else:
        with pytest.raises(ValueError):
            _read(doc, project, packages)


@pytest.mark.parametrize("spec", ["", "*", "v1.2.3", "= 1.2.3", "1.2", "~> 1", ">= 1.2", "1.02.3",
                                 "1.2.3-rc.1", "1.2.3+build", "> 0.0.0 or == 1.2.3", "1.2.3\n", "a" * 257,
                                 "== ١.٢.٣", "1.2.3 and ", ">= 000.0.0", True, None, [], {}, 1.2])
def test_unmodeled_approved_requirement_is_refused(spec):
    doc, project, packages = _inputs()
    doc["requirements"]["right"]["version"] = project["dev_dependencies"]["right"] = spec
    with pytest.raises(ValueError):
        _read(doc, project, packages)


@pytest.mark.parametrize("field,value", [
    ("name", "Not_public"), ("name", "a-b"), ("name", ""), ("name", "a" * 101), ("name", None),
    ("name", "../private"), ("name", ["hidden"]), ("name", "x\n"), ("name", "app"),
    ("version", "1.02.3"), ("version", "1.2.3-alpha.1"), ("version", "1.2.3+build"),
    ("version", "100000000000000.0.0"), ("version", None), ("version", []), ("version", True),
    ("outer_sha256", "0" * 63), ("outer_sha256", "0" * 65), ("outer_sha256", "g" * 64),
    ("outer_sha256", True), ("outer_sha256", None), ("outer_sha256", []),
])
def test_malformed_approved_coordinate_cannot_become_a_purl(field, value):
    doc, project, packages = _inputs()
    packages[2][field] = value
    doc["packages"][2]["outer_checksum" if field == "outer_sha256" else field] = value
    with pytest.raises(ValueError):
        _read(doc, project, packages)


@pytest.mark.parametrize("damage", ["duplicate", "version", "root_collision", "source", "duplicate_digest",
                                    "hidden_cycle", "self", "cycle", "unknown", "shadow", "alias", "empty",
                                    "both_aliases", "stale", "mismatch", "approval", "missing", "extra",
                                    "git", "local", "duplicate_root", "git_pin", "length", "case", "backlink",
                                    "project_version", "project_target"])
def test_ambiguous_or_conflicting_input_rejected_without_emitting_data(damage):
    doc, project, packages = _inputs()
    rows, requirements = doc["packages"], doc["requirements"]
    if damage == "duplicate":
        rows.append(dict(rows[0], version="2.0.0"))
    elif damage == "version":
        packages[2]["version"] = "1.3.0"
    elif damage == "root_collision":
        project["name"] = "left"
    elif damage == "backlink":
        rows[0]["requirements"].append(project["name"])
    elif damage == "project_version":
        project["version"] = ["1.0.0"]
    elif damage == "project_target":
        project["target"] = "other"
    elif damage == "source":
        requirements["left"] = {"path": "../left"}
    elif damage == "duplicate_digest":
        packages[0]["outer_sha256"] = packages[1]["outer_sha256"]
        rows[0]["outer_checksum"] = rows[1]["outer_checksum"]
    elif damage == "hidden_cycle":
        rows[2]["requirements"].append("unapproved")
        rows.append(_package("unapproved", "left", source="local"))
    elif damage == "self":
        rows[1]["requirements"].append("left")
    elif damage == "cycle":
        rows[2]["requirements"].append("left")
    elif damage == "unknown":
        rows[0]["source"] = "private"
    elif damage == "shadow":
        project.update(overrides={"leaf": {"path": "private"}})
    elif damage == "alias":
        packages[1]["name"] = packages[0]["name"]
    elif damage == "empty":
        packages.clear()
    elif damage == "both_aliases":
        project["dev-dependencies"] = {}
    elif damage == "stale":
        project["dependencies"]["left"] = ">= 1.0.1 and < 2.0.0"
    elif damage == "mismatch":
        project["dependencies"] = {"extra": "1.0.0"}
    elif damage == "approval":
        packages.append(dict(packages[0]))
    elif damage == "missing":
        del packages[1]["version"]
    elif damage == "extra":
        packages[1]["reason"] = "extra"
    elif damage in ("git", "local"):
        rows[2] = _package("leaf", source=damage)
    elif damage == "duplicate_root":
        project["dependencies"]["right"] = "~> 1.2"
    elif damage == "git_pin":
        rows.append(_package("private", source="git"))
        rows[-1]["commit"] = "a" * 7
    elif damage == "length":
        requirements["right"] = {"path": "x" * 4097}
    else:
        packages[1]["outer_sha256"] = packages[1]["outer_sha256"].upper()
    inv = polyglot._Inventory("gleam", True)
    with pytest.raises(ValueError) as error:
        gleam.read_gleam(inv, doc, project=project, packages=packages)
    assert "private" not in str(error.value)
    assert not inv.components and not inv.edges


@pytest.mark.parametrize("field,value", [
    ("name", None), ("source", []), ("outer_checksum", ""), ("path", "extra"), ("otp_app", ""),
    ("requirements", "foo"), ("requirements", None), ("requirements", ["leaf", "leaf"]),
    ("requirements", ["Leaf"]), ("requirements", [None]), ("build_tools", "gleam"), ("build_tools", [""]),
    ("build_tools", ["gleam"] * 65), ("repo", "private"), ("version", "1"), ("version", "not a version"),
])
def test_raw_manifest_checks_unsupported_layouts_even_when_hidden(field, value):
    doc, _, _ = _inputs()
    doc["packages"][0][field] = value
    with pytest.raises(ValueError):
        _read(doc)


@pytest.mark.parametrize("variant", ["no_approval", "no_project", "no_dev", "no_name", "unknown_section",
                                    "no_packages", "no_requirements", "non_list", "non_mapping"])
def test_missing_or_unexpected_inputs(variant):
    doc, project, packages = _inputs()
    if variant == "no_approval":
        packages = None
    elif variant == "no_project":
        project = None
    elif variant == "no_name":
        del project["name"]
    elif variant == "unknown_section":
        doc["other"] = []
    elif variant == "no_packages":
        del doc["packages"]
    elif variant == "no_requirements":
        del doc["requirements"]
    elif variant == "non_list":
        doc["packages"] = {}
    elif variant == "non_mapping":
        doc["requirements"] = []
    with pytest.raises(ValueError):
        _read(doc, project, packages, include_dev=variant != "no_dev")


def test_deep_graph_at_both_limits_counts_each_link_once():
    rows = [_package(f"p{i}", *(f"p{j}" for j in range(max(i - 5, 0), i))) for i in range(gleam.MAX_PACKAGES)]
    # Include the single declared root in the link budget.
    rows[-1]["requirements"].extend(f"p{i}" for i in range(14))
    roots = {rows[-1]["name"]: {"version": "1.2.3"}}
    doc = dict(packages=rows, requirements=roots)
    project = dict(name="app", dependencies=roots)
    packages = _approvals(rows)
    inv, counts = _read(doc, project, packages)
    assert counts["approved"] == gleam.MAX_PACKAGES and counts["edges"] + 1 == gleam.MAX_EDGES
    assert set(_groups(inv).values()) == {"main"}
    rows[-1]["requirements"].append("missing")
    with pytest.raises(ValueError):
        _read(doc)
    rows[-1]["requirements"].pop()
    rows.append(_package("overflow"))
    with pytest.raises(ValueError):
        _read(doc)
