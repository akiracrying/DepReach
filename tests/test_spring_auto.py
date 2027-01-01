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


@pytest.mark.parametrize("gradle", [False, True])
def test_shared_handler_preserves_independent_targets(tmp_path, gradle):
    classes = {"client/Handler": _bytes(), "client/Other": _bytes(owner="client/Other", mode="gap")}
    args, _ = _mixed(tmp_path, gradle=gradle, classes=classes)
    before = deepcopy(args)
    report = auto.review(**args)
    assert args == before
    assert report["totals"] == dict(total=3, eligible=2, ambiguous=0, unavailable=1, returned=3, omitted=0,
                                    eligible_omitted=0, handlers=2, handler_reviews=4, handler_reviews_omitted=0)
    assert not report["truncated"] and report["status"] == "incomplete"
    for item in report["findings"]:
        if item["status"] == "eligible":
            manual = auto.spring_entry_review.review(**args, finding_id=item["fingerprint"])
            assert item["handlers"] == manual["handlers"]
            assert item["handlers"][0]["witnesses"][0]["component_ref"] == item["component_ref"]
            assert item["handlers"][1]["reasons"] == ["unresolved_call"]
        else:
            assert item["advisory"] == "TEST-UNCOVERED" and "handlers" not in item


def test_ambiguous_does_not_hide_independent_result(tmp_path):
    args, _ = _mixed(tmp_path, ambiguous=True)
    report = auto.review(**args)
    assert report["totals"]["ambiguous"] == 1
    assert report["findings"][0]["handlers"][0]["status"] == "path_found"


def test_deterministic_truncation_and_denominator(tmp_path):
    args, _ = _mixed(tmp_path, extra=35)
    result = auto.review(**args)
    assert auto.review(**args) == result
    assert result["truncated"] and "finding_limit" in result["reasons"]
    totals = result["totals"]
    assert totals["total"] == 38 and totals["omitted"] == 6 and totals["eligible_omitted"] == 5
    assert totals["handler_reviews"] == 32 and totals["handler_reviews_omitted"] == 5


def test_output_limit_is_explicit(tmp_path, monkeypatch):
    args, _ = _mixed(tmp_path)
    monkeypatch.setattr(auto, "_RESULT_BYTES", 1)
    result = auto.review(**args)
    assert result["truncated"] and "result_byte_limit" in result["reasons"]
    assert result["totals"]["omitted"] == 3 and not result["findings"]


def test_count_handlers_beyond_traversal_limit(tmp_path):
    classes = {f"client/H{i}": _bytes(owner=f"client/H{i}") for i in range(19)}
    args, _ = _mixed(tmp_path, classes=classes)
    result = auto.review(**args)
    assert result["truncated"] and result["totals"]["handlers"] == 19
    assert result["totals"]["handler_reviews"] == 32
    assert result["totals"]["handler_reviews_omitted"] == 6


@pytest.mark.parametrize("gradle", [False, True])
@pytest.mark.parametrize("target,available", [("TEST-JAVA", False), ("OTHER-MATCH", True), ("CVE-2001-2345", False)])
def test_mixed_aliases_require_the_exact_applicable_source(tmp_path, gradle, target, available):
    args, argv = _mixed(tmp_path, gradle=gradle)
    db = tmp_path / "osv.json"
    first, bridge, _ = read(db)
    first["aliases"] = ["CVE-2001-2345"]
    other = dict(deepcopy(first), id="OTHER-MATCH")
    first["affected"][0]["versions"] = ["9.9.9"]
    write(db, [first, bridge, other])
    catalog = read(args["catalog"])
    catalog["targets"][0]["advisory"] = target
    write(args["catalog"], catalog)
    args["output"] = tmp_path / "mixed"
    assert ci.main([*argv[:-1], str(args["output"])]) == 1
    args["project"], = read(args["output"] / "summary.json")["projects"]
    args["findings"] = read(args["output"] / "findings.json")
    row, = (r for r in args["findings"] if r["cve"] == "CVE-2001-2345")
    assert {r["id"]: r["matched"] for r in row["source_records"]} == {"TEST-JAVA": False, "OTHER-MATCH": True}
    result = auto.review(**args)
    items = {item["advisory"]: item for item in result["findings"]}
    assert items["TEST-BRIDGE"]["handlers"][0]["status"] == "path_found"
    if available:
        manual = auto.spring_entry_review.review(**args, finding_id=row["fingerprint"])
        assert manual["handlers"] == items[target]["handlers"]
    else:
        assert items[target]["status"] == "unavailable" and "handlers" not in items[target]
        with pytest.raises(ValueError):
            auto.spring_entry_review.review(**args, finding_id=row["fingerprint"])
