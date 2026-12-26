"""Compile authored JVM fixtures offline. Never launch the resulting applications."""
import os
from pathlib import Path
import zipfile

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _jar, _advisories, _MAVEN, _JAVA_LEAF, _JAVA_PARENT, _route
from tests.test_fleet import offline
from tests.test_jvm_calls_native import _digest, _javac, _MAIN


pytestmark = pytest.mark.skipif(
    not all(Path(os.getenv(k, "")).is_absolute() for k in ("DEPREACH_JAVAC_BINARY", "DEPREACH_JVM_TOOLCHAIN")),
    reason="requires explicitly provisioned Kotlin and Scala compilers",
)
_API = {
    "Codec": """
        public class Codec implements Sink {
            public static int encode(int n) { return n; }
            public static int encode(String n) { return 0; }
            public final void accept(int n) { encode(n); }
        }
    """,
    "Sink": "public interface Sink { void accept(int n); }",
    # Compile a caller against an erased API. Supply only the real implementation
    # (a String getter plus an Object bridge) on the selected runtime classpath.
    "Gateway": "public final class Gateway { public Object get() { return null; } }",
    "Bridge": "public class Bridge { public static void main(String[] args) { new client.Gateway().get(); } }",
}
_KOTLIN = {
    "Route.kt": """
        package client
        fun forward(n: Int = sample.Codec.encode(7)) { leaf.Native.receive(n) }
        interface Provider<T> { fun get(): T }
        class Gateway : Provider<String> {
            override fun get(): String { sample.Codec.encode(7); return "" }
        }
    """,
    "Native.kt": """
        package leaf
        object Native { fun receive(n: Int) {} }
    """,
    "Constructors.kt": """
        package sample
        class Secret private constructor(val x: Int, val y: Int) {
            constructor(x: Int): this(x, 2)
            companion object { fun make(): Secret = Secret(3, 5) }
        }
        class Regular(val x: Int = 7)
    """,
    "Transit.kt": "package sample\nfun main() { client.forward() }",
    "Other.kt": 'package sample\nfun main() { Codec.encode("private-constant") }',
    "Dynamic.kt": """
        package sample
        fun dispatch(sink: Sink) { sink.accept(7) }
        fun main() { dispatch(Codec()) }
    """,
}
_SCALA = {
    "Route.scala": """
        package client
        object Route {
            def forward(n: Int = sample.Codec.encode(7)): Unit = leaf.Native.receive(n)
        }
        trait Provider[T] { def get(): T }
        final class Gateway extends Provider[String] {
            override def get(): String = { sample.Codec.encode(7); "" }
        }
    """,
    "Native.scala": "package leaf\nobject Native { def receive(n: Int): Unit = () }",
    "Apps.scala": """
        package sample
        object Transit { def main(args: Array[String]): Unit = client.Route.forward() }
        object Other { def main(args: Array[String]): Unit = { Codec.encode("private-constant"); () } }
        object Dynamic {
            def dispatch(sink: Sink): Unit = sink.accept(7)
            def main(args: Array[String]): Unit = dispatch(new Codec())
        }
    """,
}


@pytest.fixture(scope="module", params=["kotlin", "scala"])
def application(tmp_path_factory, request):
    from tests.jvm_toolchain import compile_sources

    language = request.param
    root = tmp_path_factory.mktemp(language)
    api = _javac(root, _API)
    (root / "classes/client/Gateway.class").unlink()
    src = root / "sources"
    src.mkdir()
    for name, body in (_KOTLIN if language == "kotlin" else _SCALA).items():
        (src / name).write_text(body, encoding="utf-8")
    out = root / "compiled"
    compile_sources(language, src, out, (root / "classes",))
    classes = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*.class")}
    groups = {"app": {"sample/Bridge.class": api["sample/Bridge.class"]}, "gateway": {},
              "codec": {k: api[k] for k in ("sample/Codec.class", "sample/Sink.class")}}
    for name, data in classes.items():
        group = {"sample": "app", "client": "gateway", "leaf": "codec"}[name.split("/")[0]]
        groups[group][name] = data
    return language, groups


def _scan(tmp_path, application, entry, owner="sample/Codec", name="encode", descriptor="(I)I", *, runtime=False):
    language, groups = application
    inventory = tmp_path / "inventory"
    dependencies = [_jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))]
    if runtime:
        from tests.jvm_toolchain import _jars

        group, artifact, version = (("org.jetbrains.kotlin", "kotlin-stdlib", "2.2.21")
                                    if language == "kotlin" else ("org.scala-lang", "scala-library", "2.13.17"))
        library = _jars(Path(os.environ["DEPREACH_JVM_TOOLCHAIN"]), language)[artifact]
        dependencies.append(_jar(artifact, version, group=group, scope="runtime"))
    export = write(inventory / _MAVEN, _jar("app", "1.0.0", *dependencies, scope=""))
    db = write(tmp_path / "osv.json", _advisories())
    jars = tmp_path / "jars"
    jars.mkdir()

    def jar(group):
        path = jars / (group + ".jar")
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for key, data in sorted(groups[group].items()):
                archive.writestr(key, data)
        return {"file": path.name, "sha256": _digest(path)}

    if language == "kotlin" and entry != "Bridge":
        entry += "Kt"
    approval = {
        "format": "depreach.jvm.review", "schema_version": 1, "input_sha256": _digest(export), "java": 17,
        "entry": {**jar("app"), "owner": "sample/" + entry, "name": "main", "descriptor": _MAIN},
        "classpath": [{**jar("gateway"), "purl": _JAVA_PARENT}, {**jar("codec"), "purl": _JAVA_LEAF}],
        "targets": [{"purl": _JAVA_LEAF, "advisory": "TEST-JAVA", "owner": owner,
                     "name": name, "descriptor": descriptor}],
    }
    if runtime:
        (jars / library.name).write_bytes(library.read_bytes())
        approval["classpath"].append({"purl": f"pkg:maven/{group}/{artifact}@{version}",
                                      "file": library.name, "sha256": _digest(library)})
    review = write(tmp_path / "review.json", approval)
    out = tmp_path / "result"
    code = ci.main([str(inventory), "--offline", "--advisories", str(db), "--jvm-jars", str(jars),
                    "--jvm-reviewed-targets", str(review), "--fail-on", "any", "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    finding, = read(out / "findings.json")
    assert finding["reachability"]["is_reachable"] is None
    proof = finding["jvm_call_evidence"]
    assert proof["runtime_proven"] is False
    route, = _route(out, finding, _JAVA_PARENT, _JAVA_LEAF)
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == proof
    for witness in proof["witnesses"]:
        assert witness["component_ref"] == route["component_ref"]
        last = witness["steps"][-1]
        assert (last["owner"], last["name"], last["descriptor"]) == (owner, name, descriptor)
        assert last["jar_sha256"] == approval["classpath"][1]["sha256"]
    if summary["projects"][0]["jvm_calls"].get("method_flag_counts"):
        assert "Visited JVM methods" in (out / "summary.md").read_text(encoding="utf-8")
    assert all(b"private-constant" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    return proof, summary["projects"][0]["jvm_calls"], (out / "index.html").read_text(encoding="utf-8")


def test_default_argument_keeps_intermediate_method(application, tmp_path, offline):
    proof, summary, html = _scan(tmp_path, application, "Transit")
    assert proof["status"] == "reachable"
    witness, = proof["witnesses"]
    helper = "forward$default" if application[0] == "kotlin" else "forward$default$1"
    step, = [s for s in witness["steps"] if s["name"] == helper]
    assert "default_argument_helper" in step["method_flags"]
    assert summary["method_flag_counts"]["default_argument_helper"] == 1
    assert "default argument helper" in html and helper in html
    assert "does not evaluate argument masks" in html
    assert "unevaluated argument masks" in (tmp_path / "result/summary.md").read_text(encoding="utf-8")


def test_native_target_has_exact_module_owner(application, tmp_path, offline):
    owner = "leaf/Native" if application[0] == "kotlin" else "leaf/Native$"
    proof, _, _ = _scan(tmp_path, application, "Transit", owner, "receive", "(I)V")
    assert proof["status"] == "reachable" and proof["is_reachable"] is True


def test_complete_standard_library_on_selected_classpath(application, tmp_path, offline):
    proof, summary, _ = _scan(tmp_path, application, "Transit", runtime=True)
    assert proof["status"] == "reachable"
    assert summary["dependencies"] == 3 and summary["classes"] > 900


def test_constructor_flags_distinguish_kotlin_access_bridges_and_scala_ordinary_constructors(application):
    from scripts import jvm_class, jvm_review

    if application[0] == "scala":
        cls = jvm_class.parse(application[1]["gateway"]["client/Gateway.class"], java=17)
        assert jvm_review._method_flags(cls, "<init>", "()V") == []
        return
    desc = "(IILkotlin/jvm/internal/DefaultConstructorMarker;)V"
    for name, expected in (("Secret", ["synthetic"]), ("Regular", ["synthetic", "default_argument_helper"])):
        cls = jvm_class.parse(application[1]["app"]["sample/" + name + ".class"], java=17)
        assert jvm_review._method_flags(cls, "<init>", desc) == expected


def test_erased_getter_bridge_preserves_both_return_types(application, tmp_path, offline):
    proof, summary, html = _scan(tmp_path, application, "Bridge")
    assert proof["status"] == "reachable"
    witness, = proof["witnesses"]
    bridge, getter = [s for s in witness["steps"] if s["name"] == "get"]
    assert bridge["descriptor"] == "()Ljava/lang/Object;"
    assert bridge["method_flags"] == ["bridge", "synthetic"]
    assert getter["descriptor"] == "()Ljava/lang/String;" and not getter.get("method_flags")
    assert summary["method_flag_counts"]["bridge"] == 1
    assert "bridge" in html and "synthetic" in html


def test_wrong_overload_never_counts_as_an_exact_target(application, tmp_path, offline):
    proof, _, _ = _scan(tmp_path, application, "Other")
    if application[0] == "kotlin":
        assert proof["status"] == "no_path_found" and proof["is_reachable"] is False
    else:
        assert proof["status"] == "unknown" and "class_initialization" in proof["reasons"]
    assert proof["witnesses"] == []


def test_interface_dispatch_does_not_identify_a_receiver(application, tmp_path, offline):
    proof, _, _ = _scan(tmp_path, application, "Dynamic")
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert "interface_dispatch" in proof["reasons"] and proof["witnesses"] == []
