"""Static call, gap and saved evidence checks without invoking a compiler."""
from copy import deepcopy
import zipfile

import pytest

from scripts import ci, jvm_class, shadow_bytecode, shadow_candidates
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _jar
from tests.test_ci_jvm_calls import _class, _ORIGIN, _TARGET, project
from tests.test_fleet import offline
from tests.test_jvm_gradle import _archive, _digest, _prepare, _MAIN, _CALL, _RETURN


_HELPER = ("client/gateway$forward", "invokeStatic", "(I)V")


def _call(target, opcode="invokestatic"):
    return jvm_class.Call(*target, opcode, 0, opcode == "invokeinterface")


def test_exact_static_call_across_a_generated_helper(project, tmp_path):
    _, classes, _, _, _, run = project
    classes["entry"] = _class(_ORIGIN, calls=(_call(_HELPER),))
    classes["bridge"] = _class(_HELPER, calls=(_call(_TARGET),))
    proof = run(0)
    assert proof["status"] == "reachable" and proof["runtime_proven"] is False
    start, helper, last = proof["witnesses"][0]["steps"]
    assert start["opcode"] == helper["opcode"] == "invokestatic"
    assert helper["method_flags"] == ["static_invoke_helper"]
    assert last["descriptor"] == "(I)V"
    out = tmp_path / "result"
    assert read(out / "results.sarif")["runs"][0]["results"][0]["properties"]["jvm_call_evidence"] == proof
    for filename in ("index.html", "summary.md"):
        assert "static invoke helper 1" in (out / filename).read_text(encoding="utf-8")
    code, records, omitted = shadow_candidates.collect(out, 1)
    assert code == 0 and not omitted and len(records) == 1
    assert records[0]["features"]["language"] == "jvm"
    stats = read(out / "summary.json")["projects"][0]["jvm_calls"]
    rows = read(out / "findings.json")
    for step, field, value in ((0, "opcode", "invokevirtual"), (1, "name", "invoke"), (1, "owner", "pkg$/F")):
        changed = deepcopy(rows)
        changed[0]["jvm_call_evidence"]["witnesses"][0]["steps"][step][field] = value
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            shadow_bytecode.validate("jvm", stats, changed)


@pytest.mark.parametrize("target,opcode,reason", [
    (("clojure/lang/IFn", "invoke", "()Ljava/lang/Object;"), "invokeinterface", "clojure_var_dispatch"),
    (("clojure/lang/IFn$LL", "invokePrim", "(J)J"), "invokeinterface", "clojure_var_dispatch"),
    (("clojure/lang/Var", "applyTo", "(Lclojure/lang/ISeq;)Ljava/lang/Object;"), "invokevirtual",
     "clojure_var_dispatch"),
    (("clojure/lang/RT", "load", "(Ljava/lang/String;)V"), "invokestatic", "clojure_namespace_loading"),
    (("clojure/lang/Util", "loadWithClass", "(Ljava/lang/String;Ljava/lang/Class;)V"), "invokestatic",
     "clojure_namespace_loading"),
    (("other/RT", "load", "(Ljava/lang/String;)V"), "invokestatic", None),
])
def test_dynamic_resolution_never_substitutes_a_matching_defn(project, tmp_path, target, opcode, reason):
    _, classes, _, _, _, run = project
    classes["entry"] = _class(_ORIGIN, calls=(_call(target, opcode),))
    classes["bridge"] = _class(_HELPER, calls=(_call(_TARGET),))
    proof = run(0)
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert not proof["witnesses"]
    assert [r for r in proof["reasons"] if r.startswith("clojure_")] == ([reason] if reason else [])
    out = tmp_path / "result"
    for filename in ("index.html", "summary.md"):
        assert ("Clojure" in (out / filename).read_text(encoding="utf-8")) == bool(reason)
    assert shadow_candidates.collect(out, 1) == (0, [], {"unconfirmed_target": 1})


@pytest.mark.parametrize("call", [True, False])
def test_maven_source_only_jar_contributes_no_bytecode(project, tmp_path, call):
    doc, classes, _, _, _, run = project
    classes["bridge"] = None
    if not call:
        classes["entry"] = _class(_ORIGIN)
    proof = run(0)
    assert proof["status"] == ("reachable" if call else "unknown")
    assert proof["reasons"] == ["clojure_source_unanalyzed"]
    out = tmp_path / "result"
    stats = read(out / "summary.json")["projects"][0]["jvm_calls"]
    assert stats["classes"] == 2 and stats["dependencies"] == 2
    source = doc["classpath"][0]["sha256"]
    assert stats["clojure_source_jars"] == [source]
    for filename in ("index.html", "summary.md"):
        assert "Clojure source-only JARs" in (out / filename).read_text(encoding="utf-8")
    rows = read(out / "findings.json")
    shadow_bytecode.validate("jvm", stats, rows)
    changes = [[], [source, source], [doc["entry"]["sha256"]], [True], source]
    if call:
        changes.append([doc["classpath"][1]["sha256"]])
    for changed in changes:
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            shadow_bytecode.validate("jvm", dict(stats, clojure_source_jars=changed), rows)
    del stats["clojure_source_jars"]
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_bytecode.validate("jvm", stats, rows)


def test_source_only_jar_cannot_host_reviewed_target(project):
    _, classes, _, _, _, run = project
    classes["lib"] = None
    run(4)


@pytest.mark.parametrize("flag", ["static_invoke_helper", "default_argument_helper"])
def test_unwitnessed_main_is_not_a_helper(project, tmp_path, flag):
    _, classes, _, _, _, run = project
    classes["entry"] = _class(_ORIGIN)
    assert run(0)["status"] == "no_path_found"
    out = tmp_path / "result"
    summary = read(out / "summary.json")
    stats = summary["projects"][0]["jvm_calls"]
    assert stats["visited"] == 1
    stats["method_flag_counts"] = {flag: 1}
    write(out / "summary.json", summary)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_candidates.collect(out, 1)


@pytest.mark.parametrize("extra", ["absent", "test", "provided", "duplicate", "test_parent"])
def test_rank_refuses_impossible_maven_source_jar_count(project, tmp_path, extra):
    _, classes, app, _, _, run = project
    classes["bridge"] = None
    if extra in ("test", "provided"):
        app["children"].append(_jar("extra", "1.0", scope=extra))
    elif extra == "duplicate":
        app["children"].extend([_jar("extra", "1.0"), _jar("extra", "1.0", scope="test")])
    elif extra == "test_parent":
        app["children"].append(_jar("tools", "1.0", _jar("extra", "1.0"), scope="test"))
    run(0)
    out = tmp_path / "result"
    assert len(shadow_candidates.collect(out, 1)[1]) == 1
    summary = read(out / "summary.json")
    stats = summary["projects"][0]["jvm_calls"]
    stats["dependencies"] += 1
    stats["clojure_source_jars"] = sorted([*stats["clojure_source_jars"], "e" * 64])
    write(out / "summary.json", summary)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_candidates.collect(out, 1)


@pytest.mark.parametrize("direct", [True, False])
def test_gradle_source_only_dependency_keeps_its_order_and_cannot_supply_a_witness(tmp_path, offline, direct):
    argv = _prepare(tmp_path)
    graph, receipt, review = [tmp_path / (name + ".json") for name in ("graph", "build", "review")]
    data, build, approval = map(read, (graph, receipt, review))
    jars = tmp_path / "jars"
    source = jars / "gateway.jar"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("client/gateway.clj", '(throw (Exception. "private-canary"))')
    data["artifacts"][0]["sha256"] = approval["classpath"][0]["sha256"] = _digest(source)
    if direct:
        approval["entry"] = _archive(jars, "direct.jar", "sample/Transit", "main", _MAIN,
                                     b"\x04" + _CALL + _RETURN)
    build["graph_sha256"] = _digest(write(graph, data))
    approval["gradle_build_sha256"] = _digest(write(receipt, build))
    write(review, approval)
    assert ci.main(argv) == 1
    out = tmp_path / "report"
    stats = read(out / "summary.json")["projects"][0]["jvm_calls"]
    assert stats["clojure_source_jars"] == [_digest(source)]
    assert "clojure_source_unanalyzed" in stats["reasons"]
    assert not any(b"private-canary" in p.read_bytes() for p in out.rglob("*") if p.is_file())
    code, records, _ = shadow_candidates.collect(out, 1)
    assert code == 1 and len(records) == int(direct)
    if direct:
        assert records[0]["features"]["gaps"] is True
