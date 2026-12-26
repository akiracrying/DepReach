"""Compare an offline Gradle selection and an authored Maven tree against identical compiled bytes."""
from pathlib import Path
import shutil
import zipfile

import pytest

from scripts import ci
from tests.gradle_example import GRADLE, application, capture, lock, publish
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_ci_resolved_exports import _MAVEN, _jar
from tests.test_fleet import offline
from tests.test_jvm_calls_native import _JAVAC, _MAIN, _compile, _digest


pytestmark = pytest.mark.skipif(not GRADLE.is_absolute() or not _JAVAC.is_absolute(),
                                reason="requires explicitly provisioned Gradle 9.3.1 and javac")
_GATEWAY = "pkg:maven/org.demo/gateway@2.0.0"
_CODEC = "pkg:maven/org.demo/codec@1.2.3"
_TEST = "pkg:maven/org.demo/codec@3.0.0"


def _resolve(root):
    classes = _compile(root)
    repo = root / "repo"
    codec = {k: classes[k] for k in ("sample/Codec.class", "sample/Sink.class")}
    runtime = publish(repo, "codec", "1.2.3", classes=codec)
    # The test JAR still defines the exact overload. Substitution must fail even
    # when the call graph would otherwise match the selected runtime binary.
    test = publish(repo, "codec", "3.0.0", classes={**codec, "sample/Trigger.class": classes["sample/Trigger.class"]})
    gateway = publish(repo, "gateway", "2.0.0", [("codec", "1.2.3")],
                      classes={"client/Gateway.class": classes["client/Gateway.class"]})
    app = application(root, """
        implementation 'org.demo:gateway:2.0.0'
        testImplementation 'org.demo:codec:3.0.0'
    """)
    locked = lock(app)
    graph = root / "graph.json"
    export = capture(app, graph)
    assert export["gaps"] == [] and export["artifacts"] == [
        {"id": "org.demo:gateway:2.0.0", "sha256": _digest(gateway)},
        {"id": "org.demo:codec:1.2.3", "sha256": _digest(runtime)},
    ]
    assert "org.demo:codec:3.0.0=testRuntimeClasspath" in locked.read_text(encoding="utf-8").splitlines()
    assert not (app / "build" / "classes").exists()
    write(root / "build.json", {
        "schema": 1, "lock_sha256": _digest(locked), "graph_sha256": _digest(graph),
        "inputs": {name: _digest(app / name) for name in ("build.gradle", "settings.gradle")},
    })
    leaf = _jar("codec", "1.2.3", group="org.demo", scope="runtime")
    parent = _jar("gateway", "2.0.0", leaf, group="org.demo")
    write(root / "maven" / _MAVEN, _jar("app", "1.0.0", parent, group="org.demo", scope=""))
    write(root / "advisories.json", [
        dict(record("Maven", "org.demo:codec", "1.2.3"), id="TEST-JAVA"),
        dict(record("Maven", "org.demo:codec", "3.0.0"), id="TEST-TESTONLY"),
    ])
    return root, classes, gateway, runtime, test


@pytest.fixture(scope="module")
def resolved(tmp_path_factory):
    return _resolve(tmp_path_factory.mktemp("j4"))


def _prepare(resolved, work, entry="Transit", method="encode", descriptor="(I)V"):
    root, classes, gateway, runtime, _ = resolved
    jars = work / "jars"
    jars.mkdir()
    app = jars / "entry.jar"
    with zipfile.ZipFile(app, "x") as archive:
        key = f"sample/{entry}.class"
        archive.writestr(key, classes[key])
    classpath = []
    for path, purl in ((gateway, _GATEWAY), (runtime, _CODEC)):
        shutil.copyfile(path, jars / path.name)
        classpath.append({"file": path.name, "sha256": _digest(path), "purl": purl})
    review = {
        "format": "depreach.jvm.review", "java": 17, "classpath": classpath,
        "entry": {"file": app.name, "sha256": _digest(app), "owner": "sample/" + entry,
                  "name": "main", "descriptor": _MAIN},
        "targets": [{"purl": _CODEC, "advisory": "TEST-JAVA", "owner": "sample/Codec",
                     "name": method, "descriptor": descriptor}],
    }
    maven, gradle = root / "maven", root / "app"
    build = root / "build.json"
    mv = write(work / "maven.json", dict(review, schema_version=1, input_sha256=_digest(maven / _MAVEN)))
    gr = write(work / "gradle.json", dict(review, schema_version=2, input_sha256=_digest(gradle / "gradle.lockfile"),
                                         gradle_build_sha256=_digest(build)))
    common = ["--offline", "--advisories", str(root / "advisories.json"), "--fail-on", "any",
              "--jvm-jars", str(jars), "--jvm-reviewed-targets"]
    return ([str(maven), *common, str(mv), "-o", str(work / "maven")],
            [str(gradle), "--gradle-graph", str(root / "graph.json"), "--gradle-build", str(build),
             *common, str(gr), "-o", str(work / "gradle")])


@pytest.mark.parametrize("entry,method,descriptor,status,reason", [
    ("Transit", "encode", "(I)V", "reachable", None),
    ("Other", "encode", "(I)V", "no_path_found", None),
    ("Other", "encode", "(Ljava/lang/String;)V", "reachable", None),
    ("Dynamic", "accept", "(I)V", "unknown", "interface_dispatch"),
], ids=["transitive", "wrong-overload", "exact-overload", "unresolved-dispatch"])
def test_native_gradle_matches_maven_calls(resolved, tmp_path, offline, entry, method, descriptor, status, reason):
    maven, gradle = _prepare(resolved, tmp_path, entry, method, descriptor)
    assert ci.main(maven) == ci.main(gradle) == 1
    expected, = read(tmp_path / "maven/findings.json")
    out = tmp_path / "gradle"
    project, = read(out / "summary.json")["projects"]
    stats = project["jvm_calls"]
    assert stats["scope"] == "gradle_main_static_v1"
    receipt = _digest(resolved[0] / "build.json")
    assert stats["gradle_build_sha256"] == project["gradle_build"]["build_sha256"] == receipt
    assert stats["counts"] == {status: 1, "unsupported": 1}
    rows = read(out / "findings.json")
    runtime, test = sorted(rows, key=lambda row: row["installed_version"])
    assert expected["purl"] == runtime["purl"] == _CODEC and test["purl"] == _TEST
    assert runtime["reachability"]["status"] == test["reachability"]["status"] == "unsupported"
    selected, = runtime["gradle_build_evidence"]["instances"]
    assert [s["purl"] for s in selected["steps"]] == [_GATEWAY, _CODEC]
    assert selected["jar_sha256"] == _digest(resolved[3])
    excluded, = test["gradle_build_evidence"]["instances"]
    assert excluded["status"] == "other_configuration" and excluded["steps"] == []
    skipped = test["jvm_call_evidence"]
    assert skipped["status"] == "unsupported" and skipped["is_reachable"] is None
    assert not skipped["calls_evaluated"] and not skipped["witnesses"]
    actual = runtime["jvm_call_evidence"]
    assert actual["status"] == status and actual["runtime_proven"] is False
    assert actual["is_reachable"] is {"reachable": True, "unknown": None, "no_path_found": False}[status]
    baseline = expected["jvm_call_evidence"]
    if reason:
        assert reason in actual["reasons"]
    if status == "reachable":
        witness, = actual["witnesses"]
        route, = baseline["witnesses"]
        assert [route["component_ref"]] == expected["component_refs"]
        assert [witness["component_ref"]] == runtime["component_refs"] == [selected["component_ref"]]
        assert witness["steps"][-1]["descriptor"] == descriptor
        assert witness["steps"][-1]["jar_sha256"] == selected["jar_sha256"]
        if entry == "Transit":
            assert [s["name"] for s in witness["steps"]] == ["main", "forward", "encode"]
        # The two inventory formats assign separate installation references.
        baseline = dict(baseline, witnesses=[dict(route, component_ref=selected["component_ref"])])
    else:
        assert actual["witnesses"] == []
    assert actual == baseline
    for row, item in zip(rows, read(out / "results.sarif")["runs"][0]["results"], strict=True):
        assert item["properties"]["jvm_call_evidence"] == row["jvm_call_evidence"]
        assert item["properties"]["gradle_build_evidence"] == row["gradle_build_evidence"]
    for path in out.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert b"private-constant" not in contents and b"private-fixture" not in contents


@pytest.mark.parametrize("change", ["test-target", "test-binary", "rebased-review", "order"])
def test_native_gradle_requires_original_runtime_bytes_and_order(resolved, tmp_path, offline, change):
    _, args = _prepare(resolved, tmp_path)
    catalog = tmp_path / "gradle.json"
    review = read(catalog)
    if change == "order":
        review["classpath"].reverse()
    elif change == "test-target":
        review["targets"][0].update(purl=_TEST, advisory="TEST-TESTONLY")
    else:
        artifact = review["classpath"][-1]
        replacement = tmp_path / "jars" / artifact["file"]
        shutil.copyfile(resolved[4], replacement)
        assert _digest(replacement) != artifact["sha256"]
        if change == "rebased-review":
            artifact["sha256"] = _digest(replacement)
    write(catalog, review)
    assert ci.main(args) == 4
    summary = read(tmp_path / "gradle/summary.json")
    assert summary["errors"] and not summary["findings"]
    assert not (tmp_path / "gradle/project-0001/findings.json").exists()
