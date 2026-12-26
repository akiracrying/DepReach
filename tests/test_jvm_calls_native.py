"""Compile authored classes offline, then inspect selected JARs without executing Java."""
import hashlib
import os
from pathlib import Path
import subprocess
import zipfile

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories, _jar, _JAVA_LEAF, _JAVA_PARENT, _MAVEN, _route
from tests.test_fleet import offline


_JAVAC = Path(os.environ.get("DEPREACH_JAVAC_BINARY", ""))
pytestmark = pytest.mark.skipif(not _JAVAC.is_absolute(), reason="requires an explicitly provisioned javac path")
_MAIN = "([Ljava/lang/String;)V"
_APPS = {
    "Transit": "client.Gateway.forward();",
    "Other": 'Codec.encode("private-constant");',
    "Concrete": "new Codec().accept(7);",
    "Virtual": "new Codec().send(7);",
    "Dynamic": "Sink sink = new Codec(); sink.accept(7);",
    "Reflect": 'Codec.class.getDeclaredMethod("ping").invoke(null);',
    "Lambda": "Runnable action = () -> Codec.encode(7); action.run();",
    "Field": "int value = Trigger.value;",
}


@pytest.fixture(scope="module")
def classes(tmp_path_factory):
    root = tmp_path_factory.mktemp("trusted-javac")
    return _compile(root)


def _compile(root):
    sources = {
        "Codec": """
            public class Codec implements Sink {
                public static void encode(int value) {}
                public static void encode(String value) {}
                public static void ping() {}
                public final void accept(int value) {}
                public void send(int value) {}
            }
        """,
        "Sink": "public interface Sink { void accept(int value); }",
        "Gateway": "public class Gateway { public static void forward() { sample.Codec.encode(7); } }",
        "Init": "public class Init { static { Codec.encode(7); } public static void main(String[] args) {} }",
        "Trigger": "public class Trigger { static int value; static { Codec.encode(7); } }",
    }
    for name, body in _APPS.items():
        sources[name] = (f"public class {name} {{ public static void main(String[] args) throws Exception {{ "
                         + body + " } }")
    return _javac(root, sources)


def _javac(root, sources):
    for name, value in sources.items():
        package = "client" if name == "Gateway" else "sample"
        (root / f"{name}.java").write_bytes((f"package {package};\n" + value).encode())
    output = root / "classes"
    output.mkdir()
    # Keep compiler plugins, annotation processors and ambient CLASSPATH out of the fixture.
    env = {"HOME": str(root), "USERPROFILE": str(root), "TEMP": str(root), "TMP": str(root),
           "TMPDIR": str(root), "PATH": str(root / "no-tools"),
           **({"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {})}
    subprocess.run([_JAVAC, "-proc:none", "--release", "17", "-classpath", output, "-d", output,
                    *(f"{name}.java" for name in sources)],
                   cwd=root, env=env, stdin=subprocess.DEVNULL, check=True, timeout=60)
    return {file.relative_to(output).as_posix(): file.read_bytes() for file in output.rglob("*.class")}


def _digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def _prepare(root, classes, entry, name="encode", descriptor="(I)V"):
    inventory = root / "inventory"
    gateway = _jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))
    export = write(inventory / _MAVEN, _jar("app", "1.0.0", gateway, scope=""))
    db = write(root / "osv.json", _advisories())
    jars = root / "private-artifacts"
    jars.mkdir()

    def archive(file, *members):
        path = jars / file
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as jar:
            for member in members:
                key = "client/Gateway.class" if member == "Gateway" else f"sample/{member}.class"
                jar.writestr(key, classes[key])
        return {"file": file, "sha256": _digest(path)}

    application = (entry, "Trigger") if entry == "Field" else (entry,)
    approval = {
        "format": "depreach.jvm.review", "schema_version": 1, "input_sha256": _digest(export), "java": 17,
        "entry": {**archive("app.jar", *application), "owner": "sample/" + entry, "name": "main", "descriptor": _MAIN},
        "classpath": [
            {**archive("gateway.jar", "Gateway"), "purl": _JAVA_PARENT},
            {**archive("codec.jar", "Codec", "Sink"), "purl": _JAVA_LEAF},
        ],
        "targets": [{"purl": _JAVA_LEAF, "advisory": "TEST-JAVA", "owner": "sample/Codec",
                     "name": name, "descriptor": descriptor}],
    }
    review = write(root / "review.json", approval)
    argv = [str(inventory), "--offline", "--advisories", str(db), "--jvm-jars", str(jars),
            "--jvm-reviewed-targets", str(review), "--fail-on", "any", "-o", str(root / "report")]
    return argv, approval


@pytest.mark.parametrize("entry,name,descriptor,status,reason", [
    ("Transit", "encode", "(I)V", "reachable", None),
    ("Other", "encode", "(I)V", "no_path_found", None),
    ("Other", "encode", "(Ljava/lang/String;)V", "reachable", None),
    ("Concrete", "accept", "(I)V", "reachable", None),
    ("Virtual", "send", "(I)V", "unknown", "virtual_dispatch"),
    ("Dynamic", "accept", "(I)V", "unknown", "interface_dispatch"),
    ("Reflect", "ping", "()V", "unknown", "reflection"),
    ("Lambda", "encode", "(I)V", "unknown", "invokedynamic"),
    ("Init", "encode", "(I)V", "unknown", "class_initialization"),
    ("Field", "encode", "(I)V", "unknown", "class_initialization"),
], ids=["transitive", "wrong_overload", "exact_overload", "final", "virtual", "interface", "reflection",
        "lambda", "initializer", "static-field"])
def test_selected_jvm_calls(classes, tmp_path, monkeypatch, offline, entry, name, descriptor, status, reason):
    argv, review = _prepare(tmp_path, classes, entry, name, descriptor)
    monkeypatch.setattr("os.system", lambda *args: pytest.fail("JVM review must never launch target code"))
    code = ci.main(argv)
    out = tmp_path / "report"
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    project, = summary["projects"]
    assert project["jvm_calls"]
    finding, = read(out / "findings.json")
    route, = _route(out, finding, _JAVA_PARENT, _JAVA_LEAF)
    risk, = read(out / project["artifacts"] / "open-risks.json")
    assert risk["status"] == "open"
    proof = finding["jvm_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "unknown": None, "no_path_found": False}[status]
    assert proof["calls_evaluated"] is True
    if status == "unknown":
        assert proof["reasons"]
    if reason:
        assert reason in proof["reasons"]
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == route["component_ref"] and witness["advisory"] == "TEST-JAVA"
        gateway, codec = review["classpath"]
        opcode = "invokevirtual" if entry == "Concrete" else "invokestatic"
        chain = [("sample/" + entry, "main", _MAIN, review["entry"]["sha256"], opcode)]
        if entry == "Transit":
            chain.append(("client/Gateway", "forward", "()V", gateway["sha256"], "invokestatic"))
        chain.append(("sample/Codec", name, descriptor, codec["sha256"], None))
        assert [(s["owner"], s["name"], s["descriptor"], s["jar_sha256"], s["opcode"])
                for s in witness["steps"]] == chain
        offsets = [s["offset"] for s in witness["steps"]]
        assert offsets[-1] is None and all(type(n) is int and n >= 0 for n in offsets[:-1])
        if entry == "Transit":
            assert offsets == [0, 2, None]
    else:
        assert proof["witnesses"] == []
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == proof
    for file in out.rglob("*"):
        if file.is_file():
            contents = file.read_bytes()
            assert b"private-constant" not in contents and b"private-artifacts" not in contents


@pytest.fixture(scope="module", params=[
    ("public class Codec { static void encode(int n) {} }", "access_unverified"),
    ("public class Codec { protected static void encode(int n) {} }", "access_unverified"),
    ("class Codec { public static void encode(int n) {} }", "access_unverified"),
    ("public interface Codec { static void encode(int n) {} }", "unresolved_call"),
], ids=["package_method", "protected_method", "package_class", "interface_owner"])
def incompatible_codec(request, tmp_path_factory):
    source, reason = request.param
    return _javac(tmp_path_factory.mktemp("incompatible-codec"), {"Codec": source}), reason


def test_incompatible_runtime_declaration_is_inconclusive(classes, incompatible_codec, tmp_path, offline):
    # Gateway compiled against a public class and method, but the approved runtime JAR differs.
    replacement, reason = incompatible_codec
    argv, _ = _prepare(tmp_path, {**classes, **replacement}, "Transit")
    assert ci.main(argv) == 1
    finding, = read(tmp_path / "report" / "findings.json")
    proof = finding["jvm_call_evidence"]
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert reason in proof["reasons"] and proof["witnesses"] == []


@pytest.mark.parametrize("case", ["missing", "tampered", "incompatible_java"])
def test_unapproved_or_incompatible_artifact_is_an_error(classes, tmp_path, offline, case):
    argv, review = _prepare(tmp_path, classes, "Transit")
    path = tmp_path / "private-artifacts" / "gateway.jar"
    if case == "missing":
        path.rename(path.with_suffix(".missing"))
    elif case == "tampered":
        path.write_bytes(path.read_bytes() + b"unexpected")
    else:
        review["java"] = 11
        write(tmp_path / "review.json", review)
    assert ci.main(argv) == 4
    out = tmp_path / "report"
    assert read(out / "summary.json")["errors"]
    for file in out.rglob("findings.json"):
        assert not any(row.get("jvm_call_evidence", {}).get("witnesses") for row in read(file))
