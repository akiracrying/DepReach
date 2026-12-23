"""Protect the boundary between package matching and import evidence."""
import pytest

from scripts import go_scope, watch
from tests.test_ci import read
from tests.test_ci_go_list import _CODEC, _LEAF, _PUBLIC, _records, _ref, _save, _scan, offline


def _facts():
    return {"paths": [_CODEC], "complete": True, "platform_restricted": False,
            "symbols_declared": True, "reasons": []}


def _row():
    ref = _ref(_CODEC)
    return {"purl": _LEAF, "component_refs": [ref],
            "dependency_paths": [{"steps": [{"to": ref, "purl": _LEAF}], "status": "resolved",
                                  "component_ref": ref}]}


@pytest.mark.parametrize("change", [
    {"complete": 1}, {"paths": ["example.org/leaflet/public"]}, {"paths": [_CODEC, _CODEC]},
    {"symbols_declared": "yes"}, {"platform_restricted": 0}, {"paths": ["../source"]},
    {"paths": ["https://private.example/path"]}, {"paths": ["a"] * 129}, {"paths": [None]},
    {"reasons": ["private/path"]}, {"reasons": ["unknown"]}, {"reasons": [{}]},
])
def test_bad_internal_observation_does_not_create_an_import_or_an_absence_claim(change):
    result = go_scope.compare(_row(), {**_facts(), **change}, inventory_complete=True)
    assert result["status"] == "unknown" and not result["complete"]
    assert result["affected_packages"] == [] and result["imported_refs"] == []
    assert "go_osv_imports_invalid" in result["reasons"]


@pytest.mark.parametrize("change", ["module", "package", "truncated", "missing", "unknown"])
def test_witness_must_end_at_the_exact_reference_and_release(change):
    row = _row()
    path = row["dependency_paths"][0]
    if change == "module":
        path["steps"][0]["purl"] = _LEAF.replace("1.2.3", "1.2.4")
    elif change == "package":
        path["steps"][0]["to"] = _ref(_PUBLIC)
    elif change == "truncated":
        path["truncated"] = True
    elif change == "missing":
        row["dependency_paths"].clear()
    else:
        path["status"] = "unknown"
    result = go_scope.compare(row, _facts(), inventory_complete=True)
    assert result["status"] == "unknown" and not result["imported_refs"]
    assert "go_unresolved_import_path" in result["reasons"]


@pytest.mark.parametrize("shape", ["cycle", "root_child", "detached"])
def test_saved_complete_graph_must_preserve_connected_imports(tmp_path, shape):
    root = tmp_path / "source"
    _save(root, _records())
    out, _, project = _scan(root)
    bom = read(out / project["artifacts"] / "sbom.json")
    header = bom["metadata"]["component"]["bom-ref"]
    if shape == "detached":
        for edge in bom["dependencies"]:
            if edge["ref"] == header:
                edge["dependsOn"].clear()
    else:
        relation = {item["ref"]: item["dependsOn"] for item in bom["dependencies"]}
        leaf = _ref(_CODEC)
        if leaf not in relation:
            relation[leaf] = []
            bom["dependencies"].append({"ref": leaf, "dependsOn": relation[leaf]})
        relation[leaf].append(leaf if shape == "cycle" else header)
    with pytest.raises(ValueError):
        watch._project_bom(bom, project)
