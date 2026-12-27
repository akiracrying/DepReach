"""Compile only authored Clojure forms offline. Never launch the resulting applications."""
import os
from pathlib import Path
import zipfile

import pytest

from scripts import ci
from tests import jvm_toolchain
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories, _jar, _JAVA_LEAF, _JAVA_PARENT, _MAVEN, _route
from tests.test_fleet import offline
from tests.test_jvm_calls_native import _digest, _javac, _MAIN


pytestmark = pytest.mark.skipif(
    not all(Path(os.getenv(k, "")).is_absolute() for k in ("DEPREACH_JAVAC_BINARY", "DEPREACH_JVM_TOOLCHAIN")),
    reason="requires explicitly provisioned Clojure and Java compilers",
)
_CODEC = """
public class Codec {
    public static int encode(int n) { return n; }
    public static int encode(String n) { return 0; }
}
"""
_ENTRY = """
(ns sample.entry (:require [client.gateway :as gw]) (:gen-class))
(defn run [] (gw/forward))
(defn -main [& args] (run))
"""
_LAUNCHERS = """
package sample;
class Transit { public static void main(String[] args) { entry$run.invokeStatic(); } }
class Load { public static void main(String[] args) throws Exception { clojure.lang.RT.load("client/gateway"); } }
class Other { public static void main(String[] args) { Codec.encode("private-constant"); } }
"""


def _runtime():
    return jvm_toolchain._jars(Path(os.environ["DEPREACH_JVM_TOOLCHAIN"]), "clojure")


def _compile(root):
    codec = _javac(root, {"Codec": _CODEC})
    src = root / "sources"
    (src / "client").mkdir(parents=True)
    (src / "sample").mkdir()
    (src / "client/gateway.clj").write_text(
        "(ns client.gateway) (defn forward [] (sample.Codec/encode (int 7)))", encoding="utf-8")
    (src / "sample/entry.clj").write_text(_ENTRY, encoding="utf-8")
    launchers = root / "Launchers.java"
    launchers.write_text(_LAUNCHERS, encoding="utf-8")
    groups = {}
    for direct in (True, False):
        output = root / ("direct" if direct else "dynamic")
        jvm_toolchain.compile_clojure(src, output, ("client.gateway", "sample.entry"),
                                      (root / "classes",), direct=direct)
        # Compile Java against the exact generated classes, never a hand-written stub.
        java = root / (output.name + "-java")
        cp = jvm_toolchain._classpath((*_runtime().values(), output, root / "classes"))
        jvm_toolchain._compile(java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-proc:none",
                               "--release", "17", "-classpath", cp, "-d", java, launchers)
        app, gateway = {}, {}
        for folder in (output, java):
            for path in folder.rglob("*.class"):
                name = path.relative_to(folder).as_posix()
                target = {"sample": app, "client": gateway}[name.split("/")[0]]
                assert name not in target
                target[name] = path.read_bytes()
        groups[direct] = {"app": app, "gateway": gateway, "codec": codec}
    # Keep one selected gateway build. Linking also changes namespace setup
    # helpers, but the reviewed forward method is byte-for-byte identical.
    helper = "client/gateway$forward.class"
    assert groups[True]["gateway"][helper] == groups[False]["gateway"][helper]
    groups[False]["gateway"] = groups[True]["gateway"]
    return groups


@pytest.fixture(scope="module")
def applications(tmp_path_factory):
    return _compile(tmp_path_factory.mktemp("clojure"))


def _archive(path, members):
    with zipfile.ZipFile(path, "w") as jar:
        for name, data in sorted(members.items()):
            # Keep unchanged artifacts identical across the two linking modes.
            jar.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    return {"file": path.name, "sha256": _digest(path)}


def _prepare(root, groups, entry="Transit", descriptor="(I)I", *, runtime=False):
    jars = root / "jars"
    jars.mkdir()
    archives = {name: _archive(jars / (name + ".jar"), data) for name, data in groups.items()}
    dependencies = [_jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))]
    classpath = [{**archives["gateway"], "purl": _JAVA_PARENT}, {**archives["codec"], "purl": _JAVA_LEAF}]
    if runtime:
        for module, path in _runtime().items():
            version = path.stem.removeprefix(module + "-")
            dependencies.append(_jar(module, version, group="org.clojure", scope="runtime"))
            (jars / path.name).write_bytes(path.read_bytes())
            classpath.append({"purl": f"pkg:maven/org.clojure/{module}@{version}",
                              "file": path.name, "sha256": _digest(path)})
    inventory = root / "inventory"
    export = write(inventory / _MAVEN, _jar("app", "1.0.0", *dependencies, scope=""))
    db = write(root / "osv.json", _advisories())
    approval = {
        "format": "depreach.jvm.review", "schema_version": 1, "input_sha256": _digest(export), "java": 17,
        "entry": {**archives["app"], "owner": "sample/" + entry, "name": "main", "descriptor": _MAIN},
        "classpath": classpath,
        "targets": [{"purl": _JAVA_LEAF, "advisory": "TEST-JAVA", "owner": "sample/Codec",
                     "name": "encode", "descriptor": descriptor}],
    }
    review = write(root / "review.json", approval)
    argv = [str(inventory), "--offline", "--advisories", str(db), "--jvm-jars", str(jars),
            "--jvm-reviewed-targets", str(review), "--fail-on", "any", "-o", str(root / "out")]
    return argv, approval


def _scan(root, groups, *args, **kwargs):
    argv, review = _prepare(root, groups, *args, **kwargs)
    code = ci.main(argv)
    out = root / "out"
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    finding, = read(out / "findings.json")
    route, = _route(out, finding, _JAVA_PARENT, _JAVA_LEAF)
    proof = finding["jvm_call_evidence"]
    assert proof["runtime_proven"] is False and proof["calls_evaluated"] is True
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == proof
    assert all(b"private-constant" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    return proof, summary["projects"][0]["jvm_calls"], review, route


def test_direct_linking_preserves_generated_helpers_and_exact_overload(applications, tmp_path, offline):
    proof, summary, review, route = _scan(tmp_path, applications[True], runtime=True)
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    assert summary["clojure_source_jars"] == [_digest(_runtime()["core.specs.alpha"])]
    assert {"class_initialization", "clojure_source_unanalyzed"} <= set(proof["reasons"])
    assert "clojure_var_dispatch" not in proof["reasons"]
    assert summary["method_flag_counts"]["static_invoke_helper"] == 2
    witness, = proof["witnesses"]
    assert witness["component_ref"] == route["component_ref"]
    app = review["entry"]["sha256"]
    gateway, codec = [item["sha256"] for item in review["classpath"][:2]]
    steps = witness["steps"]
    assert [(s["owner"], s["name"], s["descriptor"], s["jar_sha256"], s["offset"]) for s in steps] == [
        ("sample/Transit", "main", _MAIN, app, 0),
        ("sample/entry$run", "invokeStatic", "()Ljava/lang/Object;", app, 0),
        ("client/gateway$forward", "invokeStatic", "()Ljava/lang/Object;", gateway, 6),
        ("sample/Codec", "encode", "(I)I", codec, None),
    ]
    assert [s["opcode"] for s in steps] == ["invokestatic"] * 3 + [None]
    assert all(s["method_flags"] == ["static_invoke_helper"] for s in steps[1:3])
    html = (tmp_path / "out/index.html").read_text(encoding="utf-8")
    assert "sample/entry$run" in html and "client/gateway$forward" in html


@pytest.mark.parametrize("direct,entry,descriptor,reason", [
    (False, "Transit", "(I)I", "clojure_var_dispatch"),
    (True, "entry", "(I)I", "clojure_var_dispatch"),
    (True, "Load", "(I)I", "clojure_namespace_loading"),
    (True, "Transit", "(Ljava/lang/String;)I", "class_initialization"),
    (True, "Other", "(I)I", None),
], ids=["unlinked", "gen-class", "load-only", "wrong-overload", "unused-namespace"])
def test_package_path_alone_cannot_connect_calls(applications, tmp_path, offline, direct, entry, descriptor, reason):
    proof, summary, _, _ = _scan(tmp_path, applications[direct], entry, descriptor, runtime=not direct)
    if not direct:
        assert summary["method_flag_counts"]["static_invoke_helper"] == 1
        assert "clojure_source_unanalyzed" in proof["reasons"]
    assert proof["witnesses"] == []
    if reason:
        assert proof["status"] == "unknown" and proof["is_reachable"] is None
        assert reason in proof["reasons"]
    else:
        assert proof["status"] == "no_path_found" and proof["is_reachable"] is False
        assert proof["reasons"] == []


def test_recompiled_jar_cannot_reuse_direct_link_approval(applications, tmp_path, offline):
    argv, review = _prepare(tmp_path, applications[True])
    replacement = _archive(tmp_path / "jars/app.jar", applications[False]["app"])
    assert replacement["sha256"] != review["entry"]["sha256"]
    assert ci.main(argv) == 4
    assert read(tmp_path / "out/summary.json")["errors"]
    for path in (tmp_path / "out").rglob("findings.json"):
        assert not any(row.get("jvm_call_evidence", {}).get("witnesses") for row in read(path))
