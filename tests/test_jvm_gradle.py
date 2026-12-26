"""Use authored class-file bytes to verify Gradle/JVM evidence without a JVM."""
import hashlib
import json
from pathlib import Path
import zipfile

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories, _jar, _JAVA_LEAF, _JAVA_PARENT, _MAVEN
from tests.test_fleet import offline
from tests.test_jvm_class import _CALL, _CP, _RETURN, _class, _utf


pytestmark = pytest.mark.usefixtures("offline")
_MAIN = "([Ljava/lang/String;)V"
_GATEWAY = "org.example:gateway:2.0.0"
_CODEC = "org.example:codec:1.2.3"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _archive(root, filename, owner, name, descriptor, code=_RETURN, callee=None):
    pool = list(_CP)
    pool[0], pool[4], pool[5] = (_utf(value.encode()) for value in (owner, name, descriptor))
    if callee:
        pool[7], pool[9], pool[10] = (_utf(value.encode()) for value in callee)
    path = root / filename
    with zipfile.ZipFile(path, "x") as jar:
        jar.writestr(owner + ".class", _class(code, pool=pool))
    return {"file": filename, "sha256": _digest(path), "owner": owner, "name": name, "descriptor": descriptor}


def _prepare(tmp_path, *, mode="transitive"):
    source, jars = tmp_path / "source", tmp_path / "jars"
    source.mkdir()
    jars.mkdir()
    manifest = source / "build.gradle"
    manifest.write_bytes(b"throw new Error('never execute this build')")
    lock = source / "gradle.lockfile"
    lock.write_bytes((f"{_GATEWAY}=runtimeClasspath\n{_CODEC}=testCompileClasspath\n"
                      f"{_CODEC}=runtimeClasspath\norg.example:codec:2.0.0=testRuntimeClasspath\n").encode())
    argv = [str(source), "--offline", "--advisories", str(write(tmp_path / "osv.json", _advisories()))]
    codec = _archive(jars, "codec.jar", "sample/Codec", "encode", "(I)V")
    gateway = _archive(jars, "gateway.jar", "client/Gateway", "forward", "()V", b"\x04" + _CALL + _RETURN)
    assert mode in ("transitive", "unused", "unresolved")
    owner = "client/Missing" if mode == "unresolved" else "client/Gateway"
    entry = _archive(jars, "app.jar", "sample/Transit", "main", _MAIN,
                     _RETURN if mode == "unused" else _CALL + _RETURN, (owner, "forward", "()V"))
    graph = write(tmp_path / "graph.json", {
        "format": "depreach.gradle.runtime", "schema": 1, "configuration": "runtimeClasspath", "gradle": "9.3.1",
        "components": [_GATEWAY, _CODEC], "gaps": [],
        "edges": [
            {"from": "root", "requested": _GATEWAY, "to": _GATEWAY, "constraint": False},
            {"from": _GATEWAY, "requested": "org.example:codec:1.0", "to": _CODEC, "constraint": False},
            {"from": "root", "requested": _CODEC, "to": _CODEC, "constraint": True},
        ],
        "artifacts": [{"id": _GATEWAY, "sha256": gateway["sha256"]}, {"id": _CODEC, "sha256": codec["sha256"]}],
    })
    receipt = write(tmp_path / "build.json", {
        "schema": 1, "lock_sha256": _digest(lock), "graph_sha256": _digest(graph),
        "inputs": {manifest.name: _digest(manifest)},
    })
    review = write(tmp_path / "review.json", {
        "format": "depreach.jvm.review", "schema_version": 2, "java": 17,
        "input_sha256": _digest(lock), "gradle_build_sha256": _digest(receipt), "entry": entry,
        "classpath": [{"purl": purl, "file": jar["file"], "sha256": jar["sha256"]}
                      for purl, jar in ((_JAVA_PARENT, gateway), (_JAVA_LEAF, codec))],
        "targets": [{"purl": _JAVA_LEAF, "advisory": "TEST-JAVA", "owner": "sample/Codec",
                     "name": "encode", "descriptor": "(I)V"}],
    })
    return [*argv, "--gradle-graph", str(graph), "--gradle-build", str(receipt),
            "--jvm-jars", str(jars), "--jvm-reviewed-targets", str(review),
            "--fail-on", "any", "-o", str(tmp_path / "report")]


@pytest.mark.parametrize("mode,status,value", [
    ("transitive", "reachable", True), ("unused", "no_path_found", False), ("unresolved", "unknown", None),
])
def test_only_selected_runtime_copy_can_receive_a_witness(tmp_path, mode, status, value):
    argv = _prepare(tmp_path, mode=mode)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    summary = read(out / "summary.json")
    project, = summary["projects"]
    row, = read(out / "findings.json")
    stats = project["jvm_calls"]
    assert stats["scope"] == "gradle_main_static_v1" and stats["counts"] == {status: 1}
    assert stats["gradle_build_sha256"] == _digest(tmp_path / "build.json") == project["gradle_build"]["build_sha256"]
    review = read(tmp_path / "review.json")
    binaries = [[item["purl"], item["sha256"]] for item in review["classpath"]]
    assert stats["classpath_sha256"] == hashlib.sha256(json.dumps(binaries, separators=(",", ":")).encode()).hexdigest()
    proof = row["jvm_call_evidence"]
    records = [[row["purl"], row["cve"], row["component_refs"], proof]]
    encoded = json.dumps(records, sort_keys=True, separators=(",", ":")).encode()
    assert stats["witness_sha256"] == hashlib.sha256(encoded).hexdigest()
    assert proof["status"] == status and proof["is_reachable"] is value
    assert proof["calls_evaluated"] is True and proof["runtime_proven"] is False
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    test, runtime = row["gradle_build_evidence"]["instances"]
    assert test["status"] == "other_configuration" and runtime["status"] == "selected"
    assert runtime["component_ref"] != test["component_ref"]
    if mode == "transitive":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == runtime["component_ref"]
        assert [s["owner"] for s in witness["steps"]] == ["sample/Transit", "client/Gateway", "sample/Codec"]
        assert [s["jar_sha256"] for s in witness["steps"]] == [review["entry"]["sha256"], *(b[1] for b in binaries)]
        assert witness["steps"][-1]["descriptor"] == "(I)V"
    else:
        assert not proof["witnesses"] and proof["reasons"] == (["unresolved_call"] if value is None else [])
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == proof and "codeFlows" not in result
    assert ci.main([*argv[:8], "--fail-on", "any", "-o", str(tmp_path / "plain")]) == 1
    assert [{k: v for k, v in row.items() if k != "jvm_call_evidence"}] == read(tmp_path / "plain/findings.json")


def test_test_only_version_has_no_negative_runtime_conclusion(tmp_path):
    argv = _prepare(tmp_path)
    data = _advisories()
    data[0]["affected"][0]["versions"].append("2.0.0")
    write(tmp_path / "osv.json", data)
    assert ci.main(argv) == 1
    rows = read(tmp_path / "report/findings.json")
    assert {r["installed_version"] for r in rows} == {"1.2.3", "2.0.0"}
    row, = [r for r in rows if r["installed_version"] == "2.0.0"]
    proof = row["jvm_call_evidence"]
    assert proof["status"] == "unsupported" and proof["is_reachable"] is None
    assert not proof["calls_evaluated"] and not proof["witnesses"]
    assert proof["reasons"] == ["no_reviewed_jvm_target"]


def _rejected(argv):
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["errors"] and not summary["findings"]
    assert all(not read(file) for file in out.rglob("findings.json"))


@pytest.mark.parametrize("change", ["order", "missing", "extra", "digest", "entry", "duplicate", "version",
                                    "wrong_ref", "wrong_overload", "missing_artifact", "receipt", "lock",
                                    "schema", "no_binding", "legacy", "unknown", "variant", "wrong_purl",
                                    "mixed", "tampered", "missing_entry", "entry_reuse", "target"])
def test_classpath_and_target_binding_cannot_be_substituted(tmp_path, change):
    argv = _prepare(tmp_path)
    graph, receipt, jars, catalog = (Path(argv[i]) for i in (5, 7, 9, 11))
    review = read(catalog)
    cp = review["classpath"]
    if change == "order":
        cp.reverse()
    elif change == "missing":
        cp.pop(0)
    elif change == "extra":
        unused = _archive(jars, "unused.jar", "sample/Extra", "unused", "()V")
        cp.append({"file": "unused.jar", "sha256": unused["sha256"], "purl": "pkg:maven/org.example/extra@1"})
    elif change == "duplicate":
        cp.append(cp[0])
    elif change == "wrong_ref":
        cp[0]["purl"] = "pkg:maven/org.example/gateway@1.2.3"
    elif change == "version":
        cp[1]["purl"] = review["targets"][0]["purl"] = "pkg:maven/org.example/codec@2.0.0"
    elif change == "target":
        review["targets"][0]["purl"] = "pkg:maven/org.example/codec@2.0.0"
    elif change == "wrong_purl":
        review["targets"][0]["purl"] = _JAVA_PARENT
    elif change == "wrong_overload":
        review["targets"][0]["descriptor"] = "(Ljava/lang/String;)V"
    elif change == "tampered":
        (jars / "codec.jar").write_bytes(b"changed")
    elif change == "entry":
        review["entry"]["sha256"] = cp[0]["sha256"]
    elif change == "entry_reuse":
        cp[0].update(file="copy.jar", sha256=review["entry"]["sha256"])
        (jars / "copy.jar").write_bytes((jars / "app.jar").read_bytes())
    elif change == "missing_entry":
        review["entry"]["file"] = "absent.jar"
    elif change == "lock":
        review["input_sha256"] = _digest(receipt)
    elif change == "receipt":
        review["gradle_build_sha256"] = _digest(graph)
    elif change == "schema":
        review["schema_version"] = 1
    elif change == "legacy":
        review["schema_version"] = 1
        del review["gradle_build_sha256"]
    elif change == "no_binding":
        del review["gradle_build_sha256"]
    else:
        data = read(graph)
        if change == "digest":
            data["artifacts"][0]["sha256"] = "00" * 32
        elif change == "missing_artifact":
            data["artifacts"].pop(0)
        elif change == "mixed":
            data["artifacts"].reverse()
        else:
            data["gaps"] = ["ambiguous_variant" if change == "variant" else "unsupported_selector"]
        write(graph, data)
        write(receipt, dict(read(receipt), graph_sha256=_digest(graph)))
        review["gradle_build_sha256"] = _digest(receipt)
    write(catalog, review)
    _rejected(argv)


def test_jvm_classpath_checked_even_without_findings(tmp_path):
    argv = _prepare(tmp_path)
    write(tmp_path / "osv.json", [])
    assert ci.main([*argv[:-1], str(tmp_path / "valid")]) == 0
    review = read(tmp_path / "review.json")
    review["classpath"].reverse()
    write(tmp_path / "review.json", review)
    _rejected(argv)


def test_gradle_approval_is_invalid_in_maven_mode(tmp_path):
    argv = _prepare(tmp_path)
    project = tmp_path / "maven"
    gateway = _jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))
    export = write(project / _MAVEN, _jar("app", "1.0.0", gateway, scope=""))
    catalog = Path(argv[11])
    review = read(catalog)
    review["input_sha256"] = _digest(export)
    write(catalog, review)
    maven = [str(project), *argv[1:4], *argv[8:]]
    _rejected(maven)
    review["schema_version"] = 1
    del review["gradle_build_sha256"]
    write(catalog, review)
    assert ci.main([*maven[:-1], str(tmp_path / "legacy")]) == 1
    project, = read(tmp_path / "legacy/summary.json")["projects"]
    assert project["jvm_calls"]["scope"] == "jvm_main_static_v1"
    assert not {"gradle_build_sha256", "classpath_sha256", "witness_sha256"}.intersection(project["jvm_calls"])


@pytest.mark.parametrize("filename", ["jars/codec.jar", "jars/gateway.jar", "jars/app.jar", "review.json"])
def test_late_jvm_edits_stop_gradle_publication(tmp_path, monkeypatch, filename):
    argv = _prepare(tmp_path)
    prepare = ci.prepare

    def modify(*args, **kwargs):
        result = prepare(*args, **kwargs)
        (tmp_path / filename).write_bytes(b"changed")
        return result

    monkeypatch.setattr(ci, "prepare", modify)
    _rejected(argv)
