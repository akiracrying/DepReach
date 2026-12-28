"""Use the same saved graph projection that the automatic CI brief reads."""
from copy import deepcopy

import pytest

from scripts import auto_links, watch
from scripts.npm_paths import instance_ref
from tests.test_ci import advisory, read, repo, run, write
from tests.test_ci_pin_graph import _PINS, _ROOTS, _advisory, _releases


def _call(name, line=3):
    return {"package": name, "symbol": name + ".run", "file": "src/main", "line": line}


def _scan(root, *opts):
    _, out, summary = run(root, *opts)
    project, = summary["projects"]
    row, = read(out / "findings.json")
    return row, watch._load(out)[1][project["manifest"]], project


@pytest.mark.parametrize("filename", ["requirements.txt", "requirements-dev.txt"])
def test_flat_selected_pin_does_not_invent_an_edge(repo, filename):
    if filename != "requirements.txt":
        (repo / "requirements.txt").rename(repo / filename)
    (repo / filename).write_text(
        'demo==1.2.0; python_version >= "3.10"\ndemo==2.0; python_version < "3.10"\n')
    row, bom, project = _scan(repo)
    ref, = row["component_refs"]
    original = deepcopy(row)
    calls = [_call("demo", i) for i in range(1, 8)]
    for index in (bom, auto_links.prepare(bom, project)):
        assert auto_links.link(row, ref, index, calls) == ("package_call", calls[:5])
        assert auto_links.link(row, ref, index, [_call("other")]) == ("unknown", [])
    assert row == original and not bom["dependencies"]
    assert row["dependency_paths"][0]["status"] == "unknown"
    assert row["reachability"]["is_reachable"] is None


@pytest.mark.parametrize("pins,name", [
    ("demo==1.2.0\ndemo==3.0", "demo"),
    ("demo==1.2.0\n-r hidden.txt", "demo"),
    ("json==1.2.0", "json"),
    ("demo_lib==1.2.0", "demo_lib"),
])
def test_unresolved_pins_namespace_collisions_and_guessed_modules(repo, pins, name):
    (repo / "requirements.txt").write_text(pins + "\n")
    write(repo.parent / "db.json", [advisory(name=name)])
    row, bom, project = _scan(repo)
    assert auto_links.link(row, row["component_refs"][0], auto_links.prepare(bom, project),
                           [_call(name)]) == ("unknown", [])


def test_resolved_pin_graph_only_attributes_the_root_call(repo):
    (repo / "requirements.in").write_bytes(_ROOTS)
    (repo / "requirements.txt").write_bytes(_PINS)
    write(repo.parent / "db.json", [_advisory("leaf", "3.0")])
    releases = write(repo.parent / "pypi.json", _releases())
    row, bom, project = _scan(repo, "--releases", str(releases))
    index = auto_links.prepare(bom, project)
    ref, = row["component_refs"]
    assert auto_links.link(row, ref, index, [_call("first")]) == ("parent_call", [_call("first")])
    assert auto_links.link(row, ref, index, [_call("leaf")]) == ("unknown", [])


def _npm(tmp_path, *, direct="1.2.0", name="leaf"):
    root = tmp_path / "source"
    manifest = {"name": "app", "dependencies": {"parent": "1.0.0", name: direct}}
    write(root / "package.json", manifest)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": manifest,
        "node_modules/parent": {"version": "1.0.0", "dependencies": {name: "1.2.0"}},
        "node_modules/" + name: {"version": direct},
        "node_modules/parent/node_modules/" + name: {"version": "1.2.0"},
    }})
    write(tmp_path / "db.json", [advisory("npm", name)])
    return _scan(root)


@pytest.mark.parametrize("name", ["leaf", "@scope/leaf"])
def test_separate_instances_and_imports(tmp_path, name):
    row, bom, project = _npm(tmp_path, name=name)
    root = instance_ref("node_modules/" + name)
    nested = instance_ref("node_modules/parent/node_modules/" + name)
    both = [_call(name), _call("parent")]
    for index in (bom, auto_links.prepare(bom, project)):
        assert auto_links.link(row, root, index, both) == ("package_call", both[:1])
        assert auto_links.link(row, nested, index, both) == ("parent_call", both[1:])
        assert auto_links.link(row, nested, index, both[:1]) == ("unknown", [])
        assert auto_links.link(row, root, index, both[1:]) == ("unknown", [])


def test_unaffected_root_does_not_supply_evidence_for_nested_version(tmp_path):
    row, bom, project = _npm(tmp_path, direct="2.0.0")
    index = auto_links.prepare(bom, project)
    nested, = row["component_refs"]
    assert auto_links.link(row, nested, index, [_call("leaf")]) == ("unknown", [])
    assert auto_links.link(row, nested, index, [_call("parent")]) == ("parent_call", [_call("parent")])


@pytest.mark.parametrize("name", ["fs", "app"])
def test_builtin_or_self_reference_is_not_a_package_call(tmp_path, name):
    row, bom, project = _npm(tmp_path, name=name)
    root = instance_ref("node_modules/" + name)
    assert auto_links.link(row, root, auto_links.prepare(bom, project), [_call(name)]) == ("unknown", [])


def test_hoisted_location_is_not_a_root_edge(tmp_path):
    root = tmp_path / "source"
    manifest = {"name": "app", "dependencies": {"parent": "1.0.0"}}
    write(root / "package.json", manifest)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": manifest,
        "node_modules/parent": {"version": "1.0.0", "dependencies": {"leaf": "1.2.0"}},
        "node_modules/leaf": {"version": "1.2.0"},
    }})
    write(tmp_path / "db.json", [advisory("npm", "leaf")])
    row, bom, project = _scan(root)
    index = auto_links.prepare(bom, project)
    ref, = row["component_refs"]
    assert auto_links.link(row, ref, index, [_call("leaf")]) == ("unknown", [])
    assert auto_links.link(row, ref, index, [_call("parent")]) == ("parent_call", [_call("parent")])


@pytest.mark.parametrize("change", ["edge", "digest", "version", "gap", "truncated", "alias", "manifest"])
def test_missing_or_contradictory_evidence_abstains(tmp_path, change):
    row, bom, project = _npm(tmp_path)
    ref = row["component_refs"][0]
    if change == "edge":
        next(edge for edge in bom["dependencies"] if edge["ref"] == instance_ref(""))["dependsOn"].remove(ref)
    elif change == "digest":
        project["input_sha256"] = "0" * 64
    elif change == "version":
        row["installed_version"] = "3.0.0"
    elif change == "gap":
        project["completeness"] = "partial"
    elif change == "truncated":
        row["installation_paths"][0]["truncated"] = True
    elif change == "alias":
        row["installation_paths"][0]["steps"][0]["declared_name"] = "other"
    elif change == "manifest":
        row["manifest"] = "web/package-lock.json"
    index = auto_links.prepare(bom, project)
    assert auto_links.link(row, ref, index, [_call("leaf"), _call("other")]) == ("unknown", [])


def test_no_cross_ecosystem_link():
    assert auto_links.link({"manifest": "Cargo.lock"}, "x", {}, [_call("demo")]) == ("unsupported", [])
