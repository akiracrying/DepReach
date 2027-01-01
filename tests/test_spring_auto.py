"""Only exact reviewed advisories and runtime copies can receive Spring evidence."""
from copy import deepcopy
import zipfile

import pytest

from scripts import ci, spring_auto_review as auto
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_jvm_gradle import _digest
from tests.test_spring_annotations import _bytes
from tests.test_spring_discovery import _build

pytestmark = pytest.mark.usefixtures("offline")


def _mixed(root, *, gradle=False, ambiguous=False, extra=0, classes=None):
    args, argv = _build(root, classes, gradle=gradle)
    doc = read(args["catalog"])
    db = root / "osv.json"
    first = read(db)[0]
    second = deepcopy(first)
    second["id"] = "TEST-BRIDGE"
    second["affected"][0].update(package={"ecosystem": "Maven", "name": "org.example:gateway"},
                                 versions=["2.0.0"])
    records = [first, second, dict(first, id="TEST-UNCOVERED")]
    doc["targets"].append(dict(purl=doc["classpath"][0]["purl"], advisory=second["id"],
                               owner="client/Gateway", name="forward", descriptor="()V"))
    if ambiguous:
        jar = args["jars"] / "codec.jar"
        with zipfile.ZipFile(jar, "a") as out:
            out.writestr("sample/Other.class", _bytes(owner="sample/Other", mode="idle"))
        doc["classpath"][1]["sha256"] = _digest(jar)
        doc["targets"].append(dict(doc["targets"][0], owner="sample/Other", name="handle", descriptor="()V"))
    for i in range(extra):
        identifier = f"TEST-EXTRA-{i:03}"
        records.append(dict(first, id=identifier))
        doc["targets"].append(dict(doc["targets"][0], advisory=identifier))
    write(db, records)
    write(args["catalog"], doc)
    assert ci.main(argv) == 1
    project, = read(args["output"] / "summary.json")["projects"]
    rows = read(args["output"] / "findings.json")
    assert len(rows) == len(records)
    return dict(args, project=project, findings=rows), argv


@pytest.mark.parametrize("gradle", [False, True])
def test_exact_advisory_and_selected_copy(tmp_path, gradle):
    args, _ = _mixed(tmp_path, gradle=gradle)
    before = deepcopy(args)
    items = {item["advisory"]: item for item in auto.applicable(**args)}
    assert args == before
    for name in ("TEST-BRIDGE", "TEST-JAVA"):
        row, = (r for r in args["findings"] if r["cve"] == name)
        assert items[name]["status"] == "eligible" and items[name]["fingerprint"] == row["fingerprint"]
        if gradle:
            selected, = (r for r in row["gradle_build_evidence"]["instances"] if r["status"] == "selected")
            assert items[name]["component_ref"] == selected["component_ref"]
    assert items["TEST-UNCOVERED"]["purl"] == items["TEST-JAVA"]["purl"]
    assert items["TEST-UNCOVERED"]["reason"] == "no_reviewed_jvm_target"


def test_multiple_methods_do_not_choose_a_target(tmp_path):
    args, _ = _mixed(tmp_path, ambiguous=True)
    items = {item["advisory"]: item for item in auto.applicable(**args)}
    assert items["TEST-JAVA"]["status"] == "ambiguous" and "target" not in items["TEST-JAVA"]
    assert items["TEST-BRIDGE"]["status"] == "eligible"


@pytest.mark.parametrize("field", ["fingerprint", "package", "installed_version", "component_refs", "dependency_paths"])
def test_substituted_row_rejected(tmp_path, field):
    args, _ = _mixed(tmp_path)
    args["findings"][0][field] = "other"
    with pytest.raises(ValueError):
        auto.applicable(**args)
