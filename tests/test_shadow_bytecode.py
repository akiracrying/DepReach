"""Verify recorded JVM and IL witnesses against offline, scanner-emitted reports."""
from copy import deepcopy

import pytest

from scripts import ci, jvm_class, shadow_bytecode, shadow_candidates
from tests.test_ci import read
from tests.test_ci_dotnet_calls import _prepare
from tests.test_ci_jvm_calls import _class, _ORIGIN, _TARGET, project
from tests.test_dotnet_capture import _fixture
from tests.test_fleet import offline


def _read(directory, language):
    source, = read(directory / "summary.json")["projects"]
    stats = source[language + "_calls"]
    rows = read(directory / "findings.json")
    shadow_bytecode.validate(language, stats, rows)
    return stats, rows


@pytest.fixture
def jvm(project, tmp_path):
    _, classes, _, _, _, run = project
    helper = ("sample/Bridge", "forward$default", "(I)V")
    classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(*helper, "invokestatic", 0),))
    classes["bridge"] = _class(helper, access=0x1009, calls=(jvm_class.Call(*_TARGET, "invokestatic", 2),))
    run(0)
    return _read(tmp_path / "result", "jvm")


@pytest.fixture
def dotnet(tmp_path, offline):
    assets, il, review = _fixture()
    assets["targets"]["net8.0/linux-x64"] = deepcopy(assets["targets"]["net8.0"])
    il["target"] = review["target"] = "net8.0/linux-x64"
    assert ci.main(_prepare(tmp_path, assets, il, review)) == 0
    return _read(tmp_path / "out", "dotnet")


def test_same_assembly_two_descriptors_share_a_prefix_without_sharing_a_target(project, tmp_path):
    review, classes, _, _, _, run = project
    overload = _TARGET[0], _TARGET[1], "(J)V"
    classes["lib"].methods[overload[1:]] = jvm_class.Method(9, (), ())
    classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(*_TARGET, "invokestatic", 0),
                                              jvm_class.Call(*overload, "invokestatic", 4)))
    review["targets"].append(dict(review["targets"][0], descriptor=overload[-1]))
    run(0)
    code, records, omitted = shadow_candidates.collect(tmp_path / "result", 2)
    assert code == 0 and not omitted and len(records) == 2
    assert [r["witness_index"] for r in records] == [1, 2]
    assert records[0]["binding_sha256"] != records[1]["binding_sha256"]
    assert all(r["features"]["language"] == "jvm" for r in records)


def test_managed_candidates_preserve_selected_runtime_copy(dotnet, tmp_path):
    _, rows = dotnet
    path, = rows[0]["dotnet_call_evidence"]["witnesses"]
    code, records, omitted = shadow_candidates.collect(tmp_path / "out", 1)
    record, = records
    assert code == 0 and not omitted and record["features"]["duplicates"] is True
    assert record["features"]["language"] == "dotnet"
    assert record["instance_index"] == rows[0]["component_refs"].index(path["component_ref"]) + 1


@pytest.mark.parametrize("language", ["jvm", "dotnet"])
@pytest.mark.parametrize("change", ["extra_summary", "extra_step", "site", "leaf", "entry", "duplicate",
                                    "cycle", "missing_route", "entry_as_target", "mixed_site", "underreported",
                                    "review_limit"])
def test_corrupt_witness_is_rejected(language, change, request):
    stats, rows = request.getfixturevalue(language)
    row, = rows
    paths = row[language + "_call_evidence"]["witnesses"]
    witness, = paths
    first, middle, last = witness["steps"]
    if change == "extra_summary":
        stats["private"] = "extra"
    elif change == "extra_step":
        middle["source"] = "extra"
    elif change == "site":
        middle["offset"] = False
    elif change == "leaf":
        last["offset"] = 0
        last["opcode"] = first["opcode"]
    elif change == "entry":
        first["name"] = "Other"
    elif change == "duplicate":
        paths.append(deepcopy(witness))
    elif change == "cycle":
        witness["steps"].insert(2, dict(first))
        stats["visited"] += 1
    elif change == "missing_route":
        row["dependency_paths"] = []
    elif change == "entry_as_target":
        if language == "jvm":
            last["jar_sha256"] = first["jar_sha256"]
        else:
            last.update(sha256=first["sha256"], mvid=first["mvid"], token=first["token"] + 1)
    elif change == "mixed_site":
        # Two valid target methods in the same archive cannot be called from one offset.
        other = deepcopy(witness)
        other["steps"][-1]["name"] = "Alternate"
        if language == "dotnet":
            stats["methods"] += 1
            other["steps"][-1]["token"] += 1
        stats["visited"] += 1
        paths.append(other)
    elif change == "underreported":
        stats["visited"] = 2
    elif change == "review_limit":
        stats["unmatched_reviews"] = 256
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_bytecode.validate(language, stats, rows)


@pytest.mark.parametrize("change", ["java", "jar", "descriptor", "bad_flags", "wrong_counts", "interface",
                                    "foreign_owner", "special", "out_of_bounds", "invalid_constructor"])
def test_maven_descriptor_and_archive_invariants(jvm, change):
    stats, rows = jvm
    path, = rows[0]["jvm_call_evidence"]["witnesses"]
    first, middle, last = path["steps"]
    assert middle["method_flags"] == ["synthetic", "default_argument_helper"]
    if change == "java":
        stats["java"] = 22
    elif change == "jar":
        first["jar_sha256"] = "e" * 64
    elif change == "descriptor":
        last["descriptor"] = "void()"
    elif change == "bad_flags":
        middle["method_flags"].append("synthetic")
    elif change == "wrong_counts":
        stats["method_flag_counts"]["bridge"] = 1
    elif change == "interface":
        middle["opcode"] = "invokeinterface"
    elif change == "foreign_owner":
        last["owner"] = first["owner"]
    elif change == "special":
        middle["opcode"] = "invokespecial"
    elif change == "out_of_bounds":
        middle["offset"] = 65535
    elif change == "invalid_constructor":
        last["name"] = "<init>"
    with pytest.raises(ValueError):
        shadow_bytecode.validate("jvm", stats, rows)


@pytest.mark.parametrize("change", ["target", "rid", "other_copy", "mvid", "mvid_alias", "token", "entry",
                                    "signature", "ctor", "virtual", "extra_assembly"])
def test_managed_assembly_and_target_invariants(dotnet, change):
    stats, rows = dotnet
    row, = rows
    proof = row["dotnet_call_evidence"]
    path, = proof["witnesses"]
    first, middle, last = path["steps"]
    assert len(row["component_refs"]) == 2
    if change == "target":
        path["target"] = "net8.0"
    elif change == "rid":
        stats["target"] = proof["target"] = path["target"] = "net8.0/linux-arm64"
    elif change == "other_copy":
        path["component_ref"], = set(row["component_refs"]) - {path["component_ref"]}
    elif change == "mvid":
        last["mvid"] = "00000000-0000-0000-0000-000000000000"
    elif change == "mvid_alias":
        last["mvid"] = first["mvid"]
    elif change == "token":
        middle["token"] = 0x06000000
    elif change == "entry":
        stats["entry"]["token"] += 1
    elif change == "signature":
        last["signature"] = "static Void(invalid)"
    elif change == "ctor":
        first["opcode"] = "newobj"
    elif change == "virtual":
        middle["opcode"] = "callvirt"
    elif change == "extra_assembly":
        stats["assemblies"] = 2
    with pytest.raises(ValueError):
        shadow_bytecode.validate("dotnet", stats, rows)


@pytest.mark.parametrize("case", ["missing", "unresolved", "no_path"])
def test_absent_assembly_witness_cannot_change_existing_verdict(case, tmp_path, offline):
    assets, il, review = _fixture()
    main = il["assemblies"][0]["methods"][0]
    main["calls"].clear()
    if case == "missing":
        review["targets"][0]["advisory"] = "TEST-OTHER"
    elif case == "unresolved":
        main["gaps"].append("indirect_call")
    assert ci.main(_prepare(tmp_path, assets, il, review)) == 0
    stats, rows = _read(tmp_path / "out", "dotnet")
    proof = rows[0]["dotnet_call_evidence"]
    assert proof["status"] == {"missing": "unsupported", "unresolved": "unknown", "no_path": "no_path_found"}[case]
    assert proof["witnesses"] == [] and stats["counts"] == {proof["status"]: 1}
