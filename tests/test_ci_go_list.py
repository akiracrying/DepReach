"""Use authored go list records only. Neither CI nor watch needs a Go toolchain."""
import hashlib
import json

import pytest
from packaging.markers import default_environment

from scripts import ci, watch
from tests.test_ci import read, write


_FILE = "go-deps.json"
_APP = "example.org/application"
_HELPER = _APP + "/internal/helper"
_API = "example.org/bridge/api"
_SECOND = "example.org/bridge/second"
_CODEC = "example.org/leaf/codec"
_PUBLIC = "example.org/leaf/public"
_BRIDGE = "pkg:golang/example.org/bridge@v1.0.0"
_LEAF = "pkg:golang/example.org/leaf@v1.2.3"
_SECRET = "private-go-metadata"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("A saved Go dependency graph must not run a toolchain or contact a service")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo",
                      "subprocess.Popen", "os.system"):
        monkeypatch.setattr(operation, forbidden)


def _advisory(*, interval=False):
    versions = {"versions": ["1.2.3"]}
    if interval:
        versions = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.3"}, {"fixed": "1.2.4"}]}]}
    return {"id": "TEST-GO-1", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "Go", "name": "example.org/leaf"}, **versions}]}


def _package(path, imports=(), *, version=None, root=False):
    module = {"Path": path.rpartition("/")[0], "Version": version} if version else {"Path": _APP, "Main": True}
    return {"ImportPath": path, "Name": "main" if root else path.rpartition("/")[2],
            "Module": {**module, "Dir": f"/src/{_SECRET}", "GoMod": f"/src/{_SECRET}/go.mod"},
            "Dir": f"/work/{_SECRET}", "GoFiles": [f"{_SECRET}.go"], "Doc": _SECRET,
            "Imports": list(imports), **({} if root else {"DepOnly": True})}


def _records(version="v1.2.3"):
    return [
        {"ImportPath": "fmt", "Name": "fmt", "Standard": True, "DepOnly": True, "Dir": f"/go/{_SECRET}"},
        _package(_CODEC, version=version),
        _package(_API, [_CODEC], version="v1.0.0"),
        _package(_HELPER, [_API]),
        # Deps is the transitive set and must never become the root's direct imports.
        {**_package(_APP, ["fmt", _HELPER], root=True), "Deps": ["fmt", _HELPER, _API, _CODEC]},
    ]


def _save(root, records, *, array=False):
    root.mkdir(exist_ok=True)
    if array:
        return write(root / _FILE, records)
    path = root / _FILE
    path.write_bytes(b"".join((json.dumps(item, indent=2) + "\n").encode() for item in records))
    return path


def _private_data_absent(out):
    for path in out.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert _SECRET.encode() not in data and _APP.encode() not in data, path.relative_to(out)


def _scan(root, *options, expected=0, advisories=None):
    db = write(root.parent / "osv.json", [_advisory()] if advisories is None else advisories)
    out = root.parent / "scan"
    original = (root / _FILE).read_bytes()
    code = ci.main([str(root), "--offline", "--advisories", str(db), *options, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == expected, summary
    assert not summary["errors"] and not summary["skipped"] and not summary["applied"]
    assert (root / _FILE).read_bytes() == original
    project, = [item for item in summary["projects"] if item["provider"] == "go-list"]
    assert project["manifest"] == _FILE
    inventory = read(out / project["artifacts"] / "inventory.json")
    assert inventory["input_sha256"] == project["input_sha256"] == hashlib.sha256(original).hexdigest()
    assert inventory["evidence"] == "go_package_imports" and inventory["go_imports"] == project["go_imports"]
    _private_data_absent(out)
    return out, summary, project


def _ref(package):
    return "go-import:" + package


def _paths(out):
    finding, = read(out / "findings.json")
    assert finding["purl"] == _LEAF and finding["manifest"] == _FILE
    assert finding["reachability"]["status"] == "unsupported" and finding["reachability"]["is_reachable"] is None
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert "codeFlows" not in result and result["properties"]["dependency_paths"] == finding["dependency_paths"]
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == _LEAF
    paths = {path["component_ref"]: path for path in finding["dependency_paths"]}
    assert sorted(paths) == finding["component_refs"] and len(paths) == len(finding["dependency_paths"])
    return paths


def _assert_route(path, *packages):
    assert path["status"] == "resolved"
    assert [step["to"] for step in path["steps"]] == [_ref(package) for package in packages]
    assert not any(step["alternate_parents"] for step in path["steps"])


@pytest.mark.parametrize("array", [False, True])
def test_go_import_path_and_module_match_are_preserved_by_watch(tmp_path, array):
    root = tmp_path / "source"
    records = _records()
    _save(root, records[::-1] if array else records, array=array)
    advisories = [_advisory(interval=array)]
    out, summary, project = _scan(root, "--require-complete", advisories=advisories)
    assert summary["coverage"] == "complete_for_inputs" and not project["inventory_reasons"]
    assert project["instances"] == project["versions_checked"] == 2 and project["packages"] == [_BRIDGE, _LEAF]
    assert project["go_imports"] == {
        "roots": 1, "local_packages": 2, "standard_packages": 1, "external_packages": 2, "modules": 2,
        "connected_packages": 2, "missing_imports": 0, "edges": 2,
    }
    bom = read(out / "project-0001/sbom.json")
    assert {row["bom-ref"]: row["purl"] for row in bom["components"]} == {_ref(_API): _BRIDGE, _ref(_CODEC): _LEAF}
    app = bom["metadata"]["component"]["bom-ref"]
    edges = {(row["ref"], child) for row in bom["dependencies"] for child in row["dependsOn"]}
    assert edges == {(app, _ref(_API)), (_ref(_API), _ref(_CODEC))}
    path = _paths(out)[_ref(_CODEC)]
    _assert_route(path, _API, _CODEC)
    assert [step["purl"] for step in path["steps"]] == [_BRIDGE, _LEAF]
    root.rename(tmp_path / "offline-source")
    again = tmp_path / "again"
    assert watch.main([str(out), "--offline", "--advisories", str(tmp_path / "osv.json"),
                       "--require-complete", "--fail-on-event", "any", "-o", str(again)]) == 0
    assert _paths(again) == _paths(out)
    assert not read(again / "watch.json")["events"]
    assert read(again / "summary.json")["inventory_reused"]
    _private_data_absent(again)


def test_watch_adds_one_module_advisory_with_distinct_direct_and_transitive_imports(tmp_path):
    root = tmp_path / "source"
    records = _records()
    records[-1]["Imports"].append(_PUBLIC)
    records[-1]["Deps"].append(_PUBLIC)
    records.insert(0, _package(_PUBLIC, version="v1.2.3"))
    _save(root, records)
    out, summary, project = _scan(root, "--require-complete", advisories=[])
    assert not summary["findings"] and project["instances"] == 3 and project["versions_checked"] == 2
    root.rename(tmp_path / "offline-source")
    db = write(tmp_path / "new-advisories.json", [_advisory()])
    again = tmp_path / "again"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "--require-complete",
                       "--fail-on-event", "new_advisory", "-o", str(again)]) == 1
    event, = read(again / "watch.json")["events"]
    assert event["kind"] == "new_advisory" and event["purl"] == _LEAF
    paths = _paths(again)
    assert paths.keys() == {_ref(_PUBLIC), _ref(_CODEC)}
    _assert_route(paths[_ref(_PUBLIC)], _PUBLIC)
    _assert_route(paths[_ref(_CODEC)], _API, _CODEC)
    delta, = read(again / "diff.json")["new_advisories"]
    assert {row["component_ref"]: row for row in delta["dependency_paths"]} == paths
    _private_data_absent(again)


def test_separate_imports_of_one_module_do_not_join_disconnected_paths(tmp_path):
    root = tmp_path / "source"
    records = [
        _package(_APP, [_API, _PUBLIC], root=True), _package(_API, version="v1.0.0"),
        _package(_PUBLIC, version="v1.2.3"),
        # A local dependency is not another entrypoint. Its own chain is disconnected.
        _package(_HELPER, [_SECOND]), _package(_SECOND, [_CODEC], version="v1.0.0"),
        _package(_CODEC, version="v1.2.3"),
    ]
    _save(root, records)
    out, summary, project = _scan(root, "--require-complete", expected=3)
    assert summary["coverage"] == "partial"
    assert {"go_list_local_unconnected", "go_list_unconnected_package"} <= set(project["inventory_reasons"])
    assert project["instances"] == 4 and project["versions_checked"] == 2
    paths = _paths(out)
    assert paths.keys() == {_ref(_PUBLIC), _ref(_CODEC)}
    _assert_route(paths[_ref(_PUBLIC)], _PUBLIC)
    missing = paths[_ref(_CODEC)]
    assert missing["status"] == "unknown" and not missing["steps"]
    assert "no_dependency_path_from_root" in missing["reasons"]


@pytest.mark.parametrize("reason", ["go_list_import_missing", "go_list_no_root", "go_list_import_cycle"])
def test_incomplete_graph_retains_the_finding_without_an_invented_path(tmp_path, reason):
    root = tmp_path / "source"
    records = _records()
    if reason == "go_list_import_missing":
        records = [r for r in records if r["ImportPath"] != _API]
    elif reason == "go_list_no_root":
        records[-1]["DepOnly"] = True
    else:
        codec, = [r for r in records if r["ImportPath"] == _CODEC]
        codec["Imports"] = [_API]
    _save(root, records)
    out, summary, project = _scan(root, "--require-complete", expected=3)
    assert summary["coverage"] == "partial" and reason in project["inventory_reasons"]
    if reason == "go_list_import_missing":
        assert project["packages"] == [_LEAF]
    path = _paths(out)[_ref(_CODEC)]
    assert path["status"] == "unknown" and not path["steps"]


@pytest.mark.parametrize("depth", [64, 65])
def test_import_depth_limit_never_shortens_a_module_to_one_step(tmp_path, depth):
    root = tmp_path / "source"
    imports = [f"example.org/bridge/part{i}" for i in range(depth - 1)] + [_CODEC]
    records = [_package(_APP, imports[:1], root=True), _package(_CODEC, version="v1.2.3")]
    records.extend(_package(name, [child], version="v1.0.0") for name, child in zip(imports, imports[1:]))
    _save(root, records)
    out, _, project = _scan(root, "--require-complete", expected=0 if depth == 64 else 3)
    assert project["instances"] == depth and project["versions_checked"] == 2
    path = _paths(out)[_ref(_CODEC)]
    if depth == 64:
        _assert_route(path, *imports)
    else:
        assert "go_list_path_limit" in project["inventory_reasons"]
        assert path["status"] == "unknown" and not path["steps"] and "path_depth_limit" in path["reasons"]


def test_comparison_retains_the_new_advisory_path_with_original_import_references(tmp_path):
    base, head = tmp_path / "base", tmp_path / "head"
    _save(base, _records("v1.2.2"))
    _save(head, _records()[::-1], array=True)
    out, summary, _ = _scan(head, "--base-root", str(base), "--new-only", "--fail-on", "any", expected=1)
    assert summary["comparison"]["comparable"] and not read(out / "base/findings.json")
    entry, = read(out / "diff.json")["new"]
    assert entry["component_refs"] == [_ref(_CODEC)]
    assert entry["dependency_paths"] == [_paths(out)[_ref(_CODEC)]]
    _assert_route(entry["dependency_paths"][0], _API, _CODEC)


def test_neighbouring_go_mod_retains_its_separate_minimum_version_evidence(tmp_path):
    root = tmp_path / "source"
    _save(root, _records())
    (root / "go.mod").write_bytes(b"module example.org/application\n\ngo 1.22\nrequire example.org/leaf v1.2.2\n")
    out, summary, graph = _scan(root)
    assert summary["coverage"] == "partial" and summary["projects_scanned"] == 2
    assert graph["completeness"] == "complete" and graph["findings"] == 1
    declared, = [item for item in summary["projects"] if item["manifest"] == "go.mod"]
    assert declared["provider"] == "gomod" and not declared["findings"]
    assert "go_requirements_are_minimum_versions" in declared["inventory_reasons"]
    assert declared["packages"] == ["pkg:golang/example.org/leaf@v1.2.2"]
    _assert_route(_paths(out)[_ref(_CODEC)], _API, _CODEC)
