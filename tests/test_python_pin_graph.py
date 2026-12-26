"""Metadata-only edges for paired declarations and pins, with no external lookups."""
from copy import deepcopy
import json

import pytest
from packaging.markers import default_environment

from scripts import python_pin_graph
from scripts.discovery import DependencyPaths, load_inventory
from scripts.python_locks import _Inventory, _requirements
from scripts.python_pin_graph import enrich, roots_compatible


_ROOT = "depreach:root"
_ENV = {"python_full_version": "3.11.9", "python_version": "3.11", "sys_platform": "linux"}
_PINS = "first==1.0\nsecond==2.0\nleaf==3.0\n"
_CLOSURE = "transitive_closure_not_established"
_URL = "https://private-name:private-token@private.invalid/leaf.whl"


def _input(pins, env):
    source = _Inventory("pinned_requirements", env, True)
    _requirements(source, pins)
    bom = source.export()
    return bom, bom.pop("depreach")


def _run(pins=_PINS, roots="first", *, records=None, env=_ENV, lookup=None):
    bom, inventory = _input(pins, env)
    records = {"first": ["second~=2.0"], "second": ["leaf>=3"], "leaf": []} if records is None else records
    before = deepcopy((bom, inventory, records))
    seen = []

    def provider(name, version):
        assert name not in seen
        seen.append(name)
        if lookup is not None:
            return lookup(name, version)
        row = records.get(name)
        if row is None:
            return None
        info = row if isinstance(row, dict) else {"requires_dist": row}
        return {"info": {"name": name, "version": version, **info}}

    data = enrich(bom, inventory, roots.encode() if isinstance(roots, str) else roots, lookup_release=provider)
    assert before == (bom, inventory, records)
    assert data is not bom and data["components"] == bom["components"]
    assert data["metadata"]["component"] == {"type": "application", "name": "project", "bom-ref": _ROOT}
    meta = data["depreach"]
    assert _CLOSURE in meta["reasons"] and meta["completeness"] == "partial"
    assert not meta["installed_tree_verified"] and not meta["source_artifacts_verified"]
    assert "private" not in json.dumps(data)
    graph = meta["pin_graph"]
    edges = {(r["ref"], name) for r in data["dependencies"] for name in r["dependsOn"]}
    assert graph["edges"] == len(edges)
    assert graph["pins"] == len(bom["components"]) and graph["metadata_checked"] == len(seen) <= 128
    assert graph["roots"] == sum(parent == _ROOT for parent, _ in edges)
    assert graph["reachable"] == len({child for _, child in edges})
    assert graph["reasons"] == sorted(set(graph["reasons"]))
    assert set(graph["reasons"]) <= set(meta["reasons"])
    assert graph["status"] == ("incomplete" if graph["reasons"] else "resolved")
    return graph, edges, DependencyPaths(data)


def test_real_discovery_input_is_copied_and_not_reopened(tmp_path, monkeypatch):
    path = tmp_path / "requirements.txt"
    path.write_text(_PINS, encoding="utf-8")
    bom, inventory, _, _ = load_inventory(path, include_dev=True, python_version="3.11.9")
    before = deepcopy((bom, inventory))
    seen = []

    def forbidden(*args, **kwargs):
        pytest.fail("no file, process or network access")

    def lookup(name, version):
        seen.append((name, version))
        requires = {"first": ["leaf==3.*"], "second": ["Leaf>=3"], "leaf": []}
        return {"info": {"name": name.upper(), "version": version, "requires_dist": requires[name]}}

    with monkeypatch.context() as guards:
        guards.setattr("socket.socket.connect", forbidden)
        guards.setattr("subprocess.Popen", forbidden)
        guards.setattr("builtins.open", forbidden)
        raw = b"\xef\xbb\xbfFirst >= 1,<2\r\nSecond==2  # private declaration\r\n"
        result = enrich(bom, inventory, raw, lookup_release=lookup)
    assert (bom, inventory) == before
    assert sorted(seen) == [("first", "1.0"), ("leaf", "3.0"), ("second", "2.0")]
    assert result["depreach"]["pin_graph"] == {
        "status": "resolved", "roots": 2, "pins": 3, "reachable": 3, "edges": 4,
        "metadata_checked": 3, "reasons": [],
    }
    assert result["depreach"]["reasons"] == [_CLOSURE]
    path = DependencyPaths(result).path("python:leaf@3.0")
    assert path["status"] == "resolved"
    assert path["steps"][1]["alternate_parents"] == ["python:second@2.0"]
    result["components"][0]["properties"].clear()
    result["depreach"]["environment"].clear()
    assert (bom, inventory) == before


def test_multiple_parents_cycles_and_compatible_constraints_visit_pins_once():
    rows = {"first": ["Second>=1", "second!=1.1", "Leaf==3.*"],
            "second": ["first~=1.0", "leaf>=2", "leaf>=3"], "leaf": []}
    graph, edges, paths = _run(records=rows)
    assert graph["status"] == "resolved" and graph["edges"] == 5
    assert ("python:second@2.0", "python:first@1.0") in edges
    assert len(paths.path("python:leaf@3.0")["steps"]) == 2
    assert _run(records={n: list(reversed(req)) for n, req in rows.items()})[:2] == (graph, edges)


def test_root_aliases_versions_and_extras_are_canonicalized():
    pins = "First_Example==1.0\nleaf==2.0\n"
    roots = 'First.Example[Fast_API]~=1.0; python_version < "3.12"\nfirst-example<2\n'
    rows = {"first-example": {"name": "First_Example", "provides_extra": ["fast-api"],
                              "requires_dist": ['Leaf~=2.0; extra == "fast_api"']}, "leaf": []}
    graph, _, paths = _run(pins, roots, records=rows)
    assert graph["roots"] == 1 and graph["status"] == "resolved"
    assert paths.path("python:leaf@2.0")["steps"][0]["purl"] == "pkg:pypi/first-example@1.0"


def test_declared_pin_extras_can_activate_a_child_without_inventing_a_root():
    rows = {"first": ["second"], "second": ['leaf; extra == "fast"'], "leaf": []}
    graph, _, _ = _run(_PINS.replace("second==", "second[FAST]=="), records=rows)
    assert graph["roots"] == 1 and graph["status"] == "resolved"
    graph, _, _ = _run(records=rows)
    assert graph["reasons"] == ["unreachable_pin"] and graph["metadata_checked"] == 2


def test_transitive_extras_can_arrive_after_a_base_visit_and_even_through_a_cycle():
    rows = {"first": ["second", 'leaf>=3; extra == "fast"'], "second": ["first[fast]>=1"], "leaf": []}
    graph, edges, _ = _run(records=rows)
    assert graph["status"] == "resolved" and ("python:first@1.0", "python:leaf@3.0") in edges


def test_late_extra_conflict_retracts_the_dependency_and_its_activated_descendants():
    rows = {"first": ["second", "leaf[debug]", 'leaf<3; extra == "fast"'],
            "second": ["first[fast]"], "leaf": ['debugger; extra == "debug"'], "debugger": []}
    graph, edges, paths = _run(_PINS + "debugger==1\n", records=rows)
    assert set(graph["reasons"]) == {"pin_version_conflict", "unreachable_pin"}
    assert graph["reachable"] == 2
    assert all("leaf" not in child and "debugger" not in child for _, child in edges)
    assert paths.path("python:debugger@1")["status"] == "unknown"


@pytest.mark.parametrize("conflict", ["leaf>=4", "leaf @ " + _URL, 'leaf; os_name == "posix"', "LEAF >< 3"])
def test_conflicting_or_uncertain_declaration_for_same_pair_drops_only_that_pair(conflict):
    rows = {"first": ["leaf", "second", conflict], "second": ["leaf"], "leaf": []}
    graph, edges, paths = _run(records=rows)
    assert graph["status"] == "incomplete" and graph["reachable"] == 3
    assert ("python:first@1.0", "python:leaf@3.0") not in edges
    assert paths.path("python:leaf@3.0")["steps"][-1]["from"] == "python:second@2.0"
    assert _run(records={**rows, "first": rows["first"][::-1]})[:2] == (graph, edges)


@pytest.mark.parametrize("marker,active", [
    ('python_version < "3.12"', True), ('python_version >= "3.12"', False),
    ('python_full_version == "3.11.9"', True), ('sys_platform == "win32"', False),
    ('"linux" == sys_platform', True), ('python_version > "3.0" and sys_platform in "linux,win32"', True),
    ('(python_version < "2" or sys_platform == "linux") and python_full_version > "3.11.0"', True),
])
def test_active_requirements_follow_the_recorded_environment(marker, active):
    rows = {"first": [f"second; {marker}"], "second": ["leaf"], "leaf": []}
    graph, _, paths = _run(records=rows)
    assert (graph["status"] == "resolved") is active
    assert (paths.path("python:leaf@3.0")["status"] == "resolved") is active
    assert graph["metadata_checked"] == (3 if active else 1)


def test_missing_environment_fields_never_fall_back_to_the_scanner(monkeypatch):
    default_environment()

    def unexpected(*args, **kwargs):
        pytest.fail("missing environment must be checked before evaluation")

    monkeypatch.setattr("packaging.markers.Marker.evaluate", unexpected)
    graph, edges, _ = _run(roots='first; os_name == "posix"')
    assert not edges and "unresolved_environment_marker" in graph["reasons"]


@pytest.mark.parametrize("marker", ['extra == "opt"', 'python_version == sys_platform', '"x" == "x"',
                                     'os_name == "nt"', 'platform_machine in "arm,x86"'])
def test_unmodeled_root_marker_never_selects_a_pin(marker):
    graph, edges, _ = _run(roots=f"first; {marker}")
    assert not edges and "unresolved_environment_marker" in graph["reasons"]


@pytest.mark.parametrize("info", [
    {"requires_dist": []}, {"provides_extra": "fast", "requires_dist": []},
    {"provides_extra": [], "requires_dist": ['second; extra == "fast"']},
    {"provides_extra": ["slow"], "requires_dist": ['second; extra == "fast"']},
])
def test_unknown_requested_extras_do_not_activate_optional_edges(info):
    graph, edges, _ = _run(roots="first[fast]", records={"first": info})
    assert "unverified_extra" in graph["reasons"]
    assert edges == {(_ROOT, "python:first@1.0")}


@pytest.mark.parametrize("root,reason", [
    ("", "no_active_roots"), (b"\xff\xfe", "invalid_root_requirement"),
    ("# private\n", "no_active_roots"), ("First>=2", "pin_version_conflict"),
    ("first>=1\nFIRST<1", "pin_version_conflict"), ("First===", "invalid_root_requirement"),
    ("first @ " + _URL, "direct_url_dependency"), ("absent>=2", "missing_pin"),
    ("-r private-file.txt", "unsupported_root_directive"), ("-e .", "unsupported_root_directive"),
    ("--index-url " + _URL, "unsupported_root_directive"), ("-c constraints.txt", "unsupported_root_directive"),
    ("first --hash=sha256:private", "unsupported_root_directive"),
    ("first>=1\nfirst --hash=sha256:private", "unsupported_root_directive"),
    ("-r \\\n first", "unsupported_root_directive"), ("first \\\n --hash=private", "unsupported_root_directive"),
    ('first; python_version < "2"', "no_active_roots"),
])
def test_inactive_or_untrusted_roots_do_not_trigger_lookups(root, reason):
    graph, edges, _ = _run(roots=root, lookup=lambda *_: pytest.fail("unexpected lookup"))
    assert not edges and reason in graph["reasons"] and graph["metadata_checked"] == 0


@pytest.mark.parametrize("metadata,reason", [
    (None, "pin_metadata_unavailable"), ({}, "missing_requires_dist"),
    ({"requires_dist": None}, "missing_requires_dist"), ("private", "invalid_requires_dist"),
    ([{}], "invalid_requires_dist"), (["private @ " + _URL], "direct_url_dependency"),
    (["leaf>>1"], "invalid_requires_dist"), (["leaf===private"], "invalid_requires_dist"),
    (["leaf>=4"], "pin_version_conflict"), (["absent2"], "missing_pin"),
    ({"version": "2.0.0", "requires_dist": ["leaf"]}, "pin_metadata_mismatch"),
    ({"name": "private", "requires_dist": ["leaf"]}, "pin_metadata_mismatch"),
    ({"requires_python": ">=3.12", "requires_dist": ["leaf"]}, "incompatible_requires_python"),
    ({"requires_python": "private", "requires_dist": ["leaf"]}, "incompatible_requires_python"),
    ({"requires_python": [], "requires_dist": ["leaf"]}, "incompatible_requires_python"),
])
def test_missing_metadata_or_unverified_edges_leave_other_branches_intact(metadata, reason):
    rows = {"first": ["second>=2"], "second": metadata, "leaf": []}
    graph, edges, paths = _run(roots="first\nleaf", records=rows)
    assert reason in graph["reasons"]
    assert ("python:second@2.0", "python:leaf@3.0") not in edges
    assert len(paths.path("python:leaf@3.0")["steps"]) == 1
    if reason == "incompatible_requires_python":
        assert paths.path("python:second@2.0")["status"] == "unknown"


def test_ambiguous_pin_does_not_become_a_selected_version_by_range_matching():
    graph, edges, _ = _run(_PINS + "Second==3.0\n")
    assert "ambiguous_pin" in graph["reasons"] and "pin_inventory_incomplete" in graph["reasons"]
    assert edges == {(_ROOT, "python:first@1.0")}


@pytest.mark.parametrize("record", [
    None, {"info": {"name": "first", "version": "1.0"}},
    {"info": {"name": "first", "version": "1.0", "requires_dist": None}},
    {"info": {"name": "first", "version": "1.0", "requires_dist": ["unknown"]}},
    {"info": {"name": "first", "version": "1.0", "requires_dist": ["second>=9"]}},
    {"info": {"name": "first", "version": "1.0", "requires_dist": ["invalid >="]}},
])
def test_missing_dependencies_are_not_exported_as_verified_cyclonedx_leaves(record):
    bom, inventory = _input("first==1.0\nsecond==2.0\n", _ENV)
    verified = {"info": {"name": "second", "version": "2.0", "requires_dist": []}}
    data = enrich(bom, inventory, b"first\nsecond\n", lookup_release=lambda n, _: record if n == "first" else verified)
    assert data["depreach"]["pin_graph"]["status"] == "incomplete"
    assert data["dependencies"] == [
        {"ref": _ROOT, "dependsOn": ["python:first@1.0", "python:second@2.0"]},
        {"ref": "python:second@2.0", "dependsOn": []},
    ]


def test_preexisting_inventory_gaps_cannot_be_upgraded_to_success():
    graph, _, paths = _run(_PINS + "-r another.txt\n")
    assert graph["reasons"] == ["pin_inventory_incomplete"]
    assert len(paths.path("python:leaf@3.0")["steps"]) == 3


def test_transport_errors_remain_distinct_from_absent_metadata():
    def unavailable(*args):
        raise ValueError("provider unavailable")

    with pytest.raises(ValueError, match="^provider unavailable$"):
        _run(lookup=unavailable)


@pytest.mark.parametrize("size", [128, 129])
def test_package_budget_is_checked_before_lookup(size):
    pins = "".join(f"pin{i}==1\n" for i in range(size))
    roots = "".join(f"pin{i}\n" for i in range(size))
    graph, _, _ = _run(pins, roots, records={f"pin{i}": [] for i in range(size)})
    if size == 128:
        assert graph["status"] == "resolved" and graph["metadata_checked"] == size
    else:
        assert "pin_graph_limit" in graph["reasons"] and not graph["metadata_checked"]


@pytest.mark.parametrize("limit", ["_MAX_EDGES", "_MAX_CHECKS", "_MAX_DECLARATIONS"])
def test_truncated_pass_is_not_authoritative(monkeypatch, limit):
    monkeypatch.setattr(python_pin_graph, limit, 2)
    graph, edges, _ = _run()
    assert "pin_graph_limit" in graph["reasons"] and not edges


@pytest.mark.parametrize("roots", ["x" * (128 * 1024 + 1), "#\n" * 1025])
def test_root_file_size_and_line_caps(roots):
    graph, edges, _ = _run(roots=roots)
    assert "pin_graph_limit" in graph["reasons"] and not edges


def test_oversized_release_only_affects_its_own_subtree():
    graph, _, paths = _run(roots="first\nleaf", records={"first": ["second"] * 257, "leaf": []})
    assert "pin_graph_limit" in graph["reasons"] and paths.path("python:leaf@3.0")["status"] == "resolved"


@pytest.mark.parametrize("legacy", [False, True])
def test_preflight_marker_path_cannot_probe_the_host_or_query_a_release(monkeypatch, legacy):
    def forbidden(*args, **kwargs):
        pytest.fail("preflight cannot query a registry or inspect the host")

    monkeypatch.setattr(python_pin_graph.markers, "default_environment", forbidden)
    monkeypatch.setattr(python_pin_graph._Graph, "release", forbidden)
    if legacy:
        monkeypatch.delattr(python_pin_graph.markers.Marker, "evaluate_prepared", raising=False)
    pins = {"first": "1.2", "transitive": "3.0"}
    roots = b'First[unknown]>=1; sys_platform == "linux"\nmissing; python_version < "3.10"\n'
    assert roots_compatible(roots, pins, environment=_ENV)
    assert not roots_compatible(roots + b"First>=2\n", pins, environment=_ENV)
    assert not roots_compatible(roots, pins, environment={"python_version": "3.11"})
    assert not roots_compatible(roots, pins, environment={**_ENV, "sys_platform": "win32"})


def test_marker_evaluator_unavailable_abstains_instead_of_probing_the_host(monkeypatch):
    monkeypatch.delattr(python_pin_graph.markers.Marker, "evaluate_prepared", raising=False)
    monkeypatch.delattr(python_pin_graph.markers, "_evaluate_markers", raising=False)
    assert not roots_compatible(b'foo; python_version=="3.11"', {"foo": "1"}, environment=_ENV)
    assert roots_compatible(b"foo", {"foo": "1"}, environment=_ENV)


@pytest.mark.parametrize("pins", [{}, {"demo": "unknown"}, {"demo": None}, {"demo": "01"},
                                 {"Demo": "1"}, {"demo": "1", **{f"dep{i}": "1" for i in range(128)}}])
def test_preflight_refuses_noncanonical_or_unbounded_pin_inputs(pins):
    assert not roots_compatible(b"demo", pins, environment=_ENV)
