"""Compare authored Groovy bytecode with JDK disassembly without launching the applications."""
import os
from pathlib import Path
import re
import subprocess

import pytest

from scripts import ci, jvm_jars
from tests import jvm_toolchain
from tests.gradle_example import GRADLE, application, capture, lock, publish
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_ci_resolved_exports import _jar, _MAVEN, _route
from tests.test_fleet import offline
from tests.test_jvm_calls_native import _digest, _JAVAC, _MAIN
from tests.test_jvm_gradle_native import _CODEC, _GATEWAY, _prepare


_GROOVY = Path(os.getenv("DEPREACH_GROOVY_JAR", ""))
_PIN = "16b1259f5404bc43bf066556e043769b1f7570b2ca23fdaf169f12499677e936"
pytestmark = pytest.mark.skipif(not all(p.is_absolute() for p in (_GROOVY, _JAVAC, GRADLE)),
                                reason="requires explicitly provisioned Groovy 4.0.29, Gradle and JDK 21")
_INT, _TEXT = "(I)I", "(Ljava/lang/String;)I"
_SOURCES = {
    "Codec": """
        package sample
        @groovy.transform.CompileStatic
        class Codec {
            static int encode(int n) { n }
            static int encode(String text) { 0 }
        }
    """,
    "Gateway": """
        package client
        @groovy.transform.CompileStatic
        class Gateway {
            static int forward(int value = 7) { sample.Codec.encode(value) }
            static int forward(String text) { sample.Codec.encode(text) }
        }
    """,
    "Entries": """
        package sample
        import client.Gateway
        import groovy.transform.CompileStatic
        @CompileStatic class Transit {
            static void main(String[] args) { Gateway.forward() }
            @groovy.transform.CompileDynamic
            static void unused() { Gateway.forward() }
        }
        @CompileStatic class Explicit {
            static void main(String[] args) { Gateway.forward(4) }
        }
        @CompileStatic class Text {
            static void main(String[] args) { Gateway.forward("private-constant") }
        }
        @CompileStatic class Unused {
            static void spare() { Gateway.forward() }
            static void main(String[] args) { }
        }
        class Dynamic {
            static void main(String[] args) { Gateway.forward() }
        }
    """,
}


def _compile(root):
    # Copy only the pinned compiler to an isolated directory before starting Java.
    compiler = root / "groovy-4.0.29.jar"
    with _GROOVY.open("rb") as stream:
        compiler.write_bytes(jvm_toolchain._checked(stream, 7714202, _PIN))
    sources = []
    for name, body in _SOURCES.items():
        path = root / (name + ".groovy")
        path.write_text(body, encoding="utf-8")
        sources.append(path)
    output = root / "classes"
    jvm_toolchain._compile(output, "-Dgroovy.grape.enable=false", "-Dgroovy.target.bytecode=17",
                           "-cp", jvm_toolchain._classpath((compiler,)),
                           "org.codehaus.groovy.tools.FileSystemCompiler", "-d", output, *sources)
    return output


def _disassemble(output):
    javap = _JAVAC.resolve().with_name("javap" + _JAVAC.suffix)
    env = {key: str(output.parent) for key in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR")}
    env["PATH"] = str(output / "no-tools")
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    result = subprocess.run([javap, "-J-Duser.language=en", "-p", "-s", "-c", "-v",
                             *sorted(output.rglob("*.class"))], env=env, stdin=subprocess.DEVNULL,
                            cwd=output, check=True, capture_output=True, timeout=30)
    text = result.stdout.decode("utf-8").replace("\r\n", "\n")
    methods = {}
    for part in text.split("Classfile ")[1:]:
        assert "major version: 61" in part
        owner = re.search(r"this_class: +#\d+ +// (\S+)", part)[1]
        for name, descriptor, body in re.findall(
                r"^  public static (?:int|void) (\w+)\(.*?\);\n    descriptor: (\S+)\n(.*?)(?:\n\n|\n})",
                part, re.M | re.S):
            methods[owner, name, descriptor] = body
        if owner in ("sample/Dynamic", "sample/Transit"):
            assert "REF_invokeStatic org/codehaus/groovy/vmplugin/v8/IndyInterface.bootstrap:" in part
            assert re.search(r"Method arguments:\n +#\d+ forward\n +#\d+ 0", part)
    assert "invokedynamic" in methods["sample/Dynamic", "main", _MAIN]
    assert "invokedynamic" in methods["sample/Transit", "unused", "()V"]
    assert "invokedynamic" not in methods["sample/Transit", "main", _MAIN]
    assert "Gateway.forward:()I" in methods["sample/Unused", "spare", "()V"]
    assert "invokestatic" not in methods["sample/Unused", "main", _MAIN]
    return methods


@pytest.fixture(scope="module")
def resolved(tmp_path_factory):
    root = tmp_path_factory.mktemp("groovy")
    output = _compile(root)
    methods = _disassemble(output)
    classes = {p.relative_to(output).as_posix(): p.read_bytes() for p in output.rglob("*.class")}
    repo = root / "repo"
    leaf = publish(repo, "codec", "1.2.3", classes={"sample/Codec.class": classes["sample/Codec.class"]})
    parent = publish(repo, "gateway", "2.0.0", [("codec", "1.2.3")],
                     classes={"client/Gateway.class": classes["client/Gateway.class"]})
    # Resolve a local file repository only. The Gradle fixture refuses compilation.
    app = application(root, "implementation 'org.demo:gateway:2.0.0'")
    locked = lock(app)
    graph = root / "graph.json"
    selection = capture(app, graph)
    assert not selection["gaps"] and selection["artifacts"] == [
        {"id": "org.demo:gateway:2.0.0", "sha256": _digest(parent)},
        {"id": "org.demo:codec:1.2.3", "sha256": _digest(leaf)},
    ]
    assert not (app / "build" / "classes").exists()
    write(root / "build.json", {
        "schema": 1, "lock_sha256": _digest(locked), "graph_sha256": _digest(graph),
        "inputs": {name: _digest(app / name) for name in ("build.gradle", "settings.gradle")},
    })
    codec = _jar("codec", "1.2.3", group="org.demo", scope="runtime")
    gateway = _jar("gateway", "2.0.0", codec, group="org.demo")
    write(root / "maven" / _MAVEN, _jar("app", "1.0.0", gateway, group="org.demo", scope=""))
    write(root / "advisories.json", [dict(record("Maven", "org.demo:codec", "1.2.3"), id="TEST-JAVA")])
    return (root, classes, parent, leaf, None), methods


def _scan(argv, gradle):
    out = Path(argv[-1])
    code = ci.main(argv)
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    row, = read(out / "findings.json")
    stats = summary["projects"][0]["jvm_calls"]
    assert row["reachability"]["status"] == "unsupported" and stats["runtime_proven"] is False
    assert row["purl"] == _CODEC
    if gradle:
        assert stats["scope"] == "gradle_main_static_v1"
        path, = row["gradle_build_evidence"]["instances"]
        assert path["status"] == "selected" and [s["purl"] for s in path["steps"]] == [_GATEWAY, _CODEC]
    else:
        assert stats["scope"] == "jvm_main_static_v1"
        path, = _route(out, row, _GATEWAY, _CODEC)
    evidence = row["jvm_call_evidence"]
    assert evidence["runtime_proven"] is False and evidence["calls_evaluated"] is True
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == evidence
    assert all(b"private-constant" not in p.read_bytes() for p in out.rglob("*") if p.is_file())
    return evidence, stats, path["component_ref"]


def _compare(steps, methods, catalog):
    source, target = catalog["entry"], catalog["targets"][0]
    assert steps[0]["owner"] == source["owner"] and steps[-1]["descriptor"] == target["descriptor"]
    parent, leaf = catalog["classpath"][:2]
    assert [s["jar_sha256"] for s in steps] == [
        source["sha256"], *([parent["sha256"]] * (len(steps) - 2)), leaf["sha256"]]
    for i, step in enumerate(steps):
        owner = step["owner"]
        body = methods[owner, step["name"], step["descriptor"]]
        expected = ["groovy_generated"] if "groovy.transform.Generated" in body else []
        assert step.get("method_flags", []) == expected
        if i + 1 == len(steps):
            assert step["offset"] is step["opcode"] is None
            continue
        next_step = steps[i + 1]
        prefix = "" if owner == next_step["owner"] else next_step["owner"] + "."
        method = prefix + next_step["name"] + ":" + next_step["descriptor"]
        site, = re.findall(r"^ +(\d+): invokestatic +#\d+ +// Method (\S+)", body, re.M)
        assert site == (str(step["offset"]), method) and step["opcode"] == "invokestatic"


@pytest.mark.parametrize("gradle", [False, True], ids=["maven", "gradle"])
@pytest.mark.parametrize("entry,descriptor,status", [
    ("Transit", _INT, "reachable"), ("Explicit", _INT, "reachable"), ("Text", _TEXT, "reachable"),
    ("Text", _INT, "no_path_found"), ("Unused", _INT, "no_path_found"), ("Dynamic", _INT, "unknown"),
], ids=["default", "explicit", "text", "wrong-overload", "unused", "dynamic"])
def test_selected_groovy_calls_agree_with_javap(resolved, tmp_path, offline, entry, descriptor, status, gradle):
    build, methods = resolved
    argv = _prepare(build, tmp_path, entry, descriptor=descriptor)[int(gradle)]
    evidence, stats, ref = _scan(argv, gradle)
    assert evidence["status"] == status
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert evidence["reasons"] == (["groovy_dynamic_dispatch", "invokedynamic"] if entry == "Dynamic" else [])
    assert stats.get("method_flag_counts", {}) == ({"groovy_generated": 1} if entry == "Transit" else {})
    if status != "reachable":
        assert evidence["witnesses"] == []
        return
    witness, = evidence["witnesses"]
    assert witness["component_ref"] == ref
    steps = witness["steps"]
    assert [s["descriptor"] for s in steps] == [_MAIN, *(["()I"] if entry == "Transit" else []), descriptor, descriptor]
    _compare(steps, methods, read(tmp_path / ("gradle.json" if gradle else "maven.json")))


def test_complete_groovy_runtime_and_exact_generated_overload(resolved, tmp_path, offline, monkeypatch):
    build, methods = resolved
    argv, _ = _prepare(build, tmp_path, descriptor=_INT)
    # Include the exact runtime on one selected classpath. Observe a single
    # pass through the production parser without replacing any class or edge.
    original = jvm_jars.read
    counts = []

    def observe(*args, **kwargs):
        classes = original(*args, **kwargs)
        if "groovy/lang/GroovyObject" in classes:
            methods = [method for cls in classes.values() for method in cls.methods.values()]
            counts.append((len(classes), len(methods), sum(m.groovy_generated for m in methods),
                           sum("invokedynamic" in m.gaps for m in methods),
                           sum("groovy_dynamic_dispatch" in m.gaps for m in methods)))
        return classes

    monkeypatch.setattr(jvm_jars, "read", observe)
    tree = read(Path(argv[0]) / _MAVEN)
    tree["children"].append(_jar("groovy", "4.0.29", group="org.apache.groovy", scope="runtime"))
    argv[0] = str(tmp_path / "inventory")
    export = write(Path(argv[0]) / _MAVEN, tree)
    library = tmp_path / "jars/groovy-4.0.29.jar"
    library.write_bytes((build[0] / library.name).read_bytes())
    assert _digest(library) == _PIN
    catalog = read(tmp_path / "maven.json")
    catalog["input_sha256"] = _digest(export)
    catalog["classpath"].append({"file": library.name, "sha256": _PIN,
                                 "purl": "pkg:maven/org.apache.groovy/groovy@4.0.29"})
    write(tmp_path / "maven.json", catalog)
    evidence, stats, _ = _scan(argv, False)
    # Independent ASM baseline for the pinned JAR, following normal successors
    # from each method entry. Dead instructions and handler-only sites do not count.
    assert counts == [(4570, 36466, 526, 1119, 598)]
    assert stats["classes"] == 4573 and stats["dependencies"] == 3
    assert evidence["status"] == "reachable"
    witness, = evidence["witnesses"]
    _compare(witness["steps"], methods, catalog)


@pytest.mark.parametrize("change", ["entry", "gateway", "codec", "order", "java", "owner", "overload"])
def test_stale_groovy_approval_rejected_before_publication(resolved, tmp_path, offline, change):
    _, argv = _prepare(resolved[0], tmp_path, descriptor=_INT)
    review = tmp_path / "gradle.json"
    doc = read(review)
    if change in ("entry", "gateway", "codec"):
        item = doc["entry"] if change == "entry" else doc["classpath"][int(change == "codec")]
        path = tmp_path / "jars" / item["file"]
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    elif change == "order":
        doc["classpath"].reverse()
    elif change == "java":
        doc["java"] = 11
    elif change == "owner":
        doc["targets"][0]["purl"] = _GATEWAY
    else:
        doc["targets"][0]["descriptor"] = "(J)I"
    write(review, doc)
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["errors"] and not summary["findings"]
    assert all(not read(path) for path in out.rglob("findings.json"))
