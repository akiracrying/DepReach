"""Exercise call reviews using authored inputs without installing compilers."""
from pathlib import Path

import pytest

from scripts import ci, jvm_class
from tests.test_ci import read, write
from tests.test_ci_jvm_calls import _class, _ORIGIN, _TARGET, project
from tests.test_fleet import offline
from tests.test_jvm_gradle import _prepare


def test_jvm_same_name_different_descriptor(project):
    _, classes, _, _, _, run = project
    owner, name, _ = _TARGET
    descriptor = "(J)V"
    classes["lib"].methods[name, descriptor] = jvm_class.Method(9, (), ())
    classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(owner, name, descriptor, "invokestatic", 0),))

    evidence = run(0)
    assert evidence["status"] == "no_path_found" and evidence["is_reachable"] is False
    assert not evidence["witnesses"] and not evidence["reasons"]


@pytest.mark.parametrize("mode,status", [
    ("transitive", "reachable"), ("unused", "no_path_found"), ("unresolved", "unknown"), ("other", "unsupported"),
])
def test_gradle_runtime_review(tmp_path, offline, mode, status):
    args = _prepare(tmp_path, mode="transitive" if mode == "other" else mode)
    if mode == "other":
        catalog = Path(args[args.index("--jvm-reviewed-targets") + 1])
        doc = read(catalog)
        doc["targets"][0]["advisory"] = "TEST-OTHER"
        write(catalog, doc)
    assert ci.main(args) == 1
    row, = read(Path(args[-1]) / "findings.json")
    evidence = row["jvm_call_evidence"]
    assert evidence["status"] == status and evidence["runtime_proven"] is False
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    if status == "reachable":
        witness, = evidence["witnesses"]
        test, runtime = row["gradle_build_evidence"]["instances"]
        assert test["status"] == "other_configuration" and runtime["status"] == "selected"
        assert witness["component_ref"] == runtime["component_ref"]
    else:
        assert not evidence["witnesses"]


@pytest.mark.parametrize("mode,status", [
    ("transitive", "reachable"), ("unused", "no_path_found"), ("unresolved", "unknown"), ("other", "unsupported"),
])
def test_dart_application_review(tmp_path, offline, mode, status):
    from tests.test_ci_dart_calls import _prepare as prepare_dart

    args = prepare_dart(tmp_path, mode=mode)
    assert ci.main(args) == 1
    row, = read(Path(args[-1]) / "findings.json")
    evidence = row["dart_call_evidence"]
    assert evidence["status"] == status and evidence["runtime_proven"] is False
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    if status == "reachable":
        witness, = evidence["witnesses"]
        assert witness["component_ref"] == row["pub_build_evidence"]["component_ref"]
        assert len(witness["steps"]) == 3 and witness["steps"][-1]["purl"] == row["purl"]
    else:
        assert not evidence["witnesses"]


@pytest.mark.parametrize("mode,status", [
    ("transitive", "reachable"), ("unused", "no_path_found"), ("unresolved", "unknown"), ("other", "unsupported"),
])
def test_swift_compiler_review(tmp_path, offline, mode, status):
    from tests.test_ci_swift_calls import _prepare as prepare_swift

    args = prepare_swift(tmp_path, mode=mode)
    assert ci.main(args) == 1
    row, = read(Path(args[-1]) / "findings.json")
    evidence = row["swift_call_evidence"]
    assert evidence["status"] == status and evidence["runtime_proven"] is False
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    if status == "reachable":
        witness, = evidence["witnesses"]
        package = row["swift_build_evidence"]["steps"][-1]
        assert witness["revision"] == package["revision"]
        assert witness["component_ref"] == package["ref"] == row["component_refs"][0]
        assert len(witness["steps"]) == 3 and witness["steps"][-1]["purl"] == row["purl"]
    else:
        assert not evidence["witnesses"]
