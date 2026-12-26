"""Check Gradle's selected classpath against an authored local Maven repository."""
from hashlib import sha256
import json
import shutil

import pytest

from scripts import gradle_graph, polyglot
from tests.gradle_example import GRADLE, application, capture, lock, publish


pytestmark = pytest.mark.skipif(not GRADLE.is_absolute(), reason="requires explicitly provisioned Gradle 9.3.1")

_CODEC = "org.demo:codec:2.0"
_GATEWAY = "org.demo:gateway:1.0"
_ROUTER = "org.demo:router:1.0"
_REPLACEMENT = "org.demo:replacement:1.0"


@pytest.fixture(scope="module")
def resolved(tmp_path_factory):
    root = tmp_path_factory.mktemp("gr")
    repo = root / "repo"
    gateway = publish(repo, "gateway", "1.0", [("codec", "1.0")])
    router = publish(repo, "router", "1.0", [("codec", "2.0")])
    publish(repo, "codec", "1.0")
    selected = publish(repo, "codec", "2.0")
    publish(repo, "codec", "3.0")
    publish(repo, "test-tools", "1.0")
    replacement = publish(repo, "replacement", "1.0")
    app = application(root, """
        implementation 'org.demo:gateway:1.0'
        implementation 'org.demo:router:1.0'
        implementation 'org.demo:original:1.0'
        testImplementation 'org.demo:codec:3.0'
        testImplementation 'org.demo:test-tools:1.0'
    """, rules="""
        configurations.configureEach {
            resolutionStrategy.dependencySubstitution {
                substitute(module('org.demo:original')).using(module('org.demo:replacement:1.0'))
            }
        }
    """)
    path = lock(app)
    before = path.read_bytes()
    graph = capture(app, root / "graph.json")
    assert path.read_bytes() == before
    assert not (app / "build" / "classes").exists()
    jars = {_GATEWAY: gateway, _ROUTER: router, _REPLACEMENT: replacement, _CODEC: selected}
    return app, graph, jars, polyglot.read_lock(path)


def test_native_gradle_runtime_order_and_jar_digests(resolved):
    app, graph, jars, bom = resolved
    assert graph["gaps"] == [] and graph["components"] == sorted(jars)
    assert graph["artifacts"] == [
        {"id": key, "sha256": sha256(jar.read_bytes()).hexdigest()} for key, jar in jars.items()]
    summary = gradle_graph.select(graph, bom)
    assert summary["status"] == "analyzed"
    assert [p["jar_sha256"] for p in summary["packages"]] == [a["sha256"] for a in graph["artifacts"]]
    data = json.dumps(graph)
    for token in ("private-fixture", "file:", ".jar", str(app.parent), "build.gradle", "test-tools", "codec:3.0"):
        assert token not in data


def test_native_gradle_preserves_test_only_versions_in_lock(resolved):
    _, graph, _, bom = resolved
    summary = gradle_graph.select(graph, bom)
    inventory = {c["purl"] for c in bom["components"]}
    selected = {c["purl"] for c in summary["packages"]}
    assert "pkg:maven/org.demo/codec@2.0" in selected
    assert inventory - selected == {"pkg:maven/org.demo/codec@3.0", "pkg:maven/org.demo/test-tools@1.0"}


def test_native_gradle_constraints_do_not_shorten_transitive_paths(resolved):
    _, graph, _, bom = resolved
    assert {"from": "root", "requested": _CODEC, "to": _CODEC, "constraint": True} in graph["edges"]
    assert {"from": _GATEWAY, "requested": "org.demo:codec:1.0", "to": _CODEC, "constraint": False} in graph["edges"]
    summary = gradle_graph.select(graph, bom)
    gateway, router, replacement, codec = [item["ref"] for item in summary["packages"]]
    assert summary["constraints"] == 4
    assert gradle_graph.paths(summary)[codec] == gateway
    edges = [e for e in summary["edges"] if e["to"] == codec]
    assert edges == [{"from": gateway, "to": codec, "selection": "version_changed"},
                     {"from": router, "to": codec, "selection": "exact"}]
    assert {"from": "depreach:root", "to": replacement, "selection": "substituted"} in summary["edges"]
    assert {"from": "root", "requested": "org.demo:original:1.0", "to": _REPLACEMENT,
            "constraint": False} in graph["edges"]


def test_native_gradle_missing_dependency_and_mixed_classifier_are_explicit(resolved):
    app, _, _, bom = resolved
    root = app.parent
    other = root / "incomplete"
    other.mkdir()
    for name in ("build.gradle", "settings.gradle", "gradle.lockfile"):
        shutil.copyfile(app / name, other / name)
    publish(root / "repo", "codec", "2.0", classifier="extra")
    with (other / "build.gradle").open("a", encoding="utf-8") as build:
        build.write("dependencies { runtimeOnly 'org.demo:missing:1.0'; runtimeOnly 'org.demo:codec:2.0:extra' }\n")
    graph = capture(other, root / "incomplete.json")
    assert {"ambiguous_artifact", "unresolved_dependency"} <= set(graph["gaps"])
    assert {"from": "root", "requested": "org.demo:missing:1.0", "to": None, "constraint": False} in graph["edges"]
    assert not any(a["id"] == _CODEC for a in graph["artifacts"])
    summary = gradle_graph.select(graph, bom)
    assert summary["status"] == "incomplete" and "missing_artifact" in summary["reasons"]
    codec, = [item for item in summary["packages"] if item["purl"] == "pkg:maven/org.demo/codec@2.0"]
    assert codec["jar_sha256"] is None


def test_native_gradle_refuses_to_replace_an_existing_export(resolved):
    app, _, _, _ = resolved
    target = app.parent / "graph.json"
    before = target.read_bytes()
    result = capture(app, target, fail=True)
    assert b"Choose a new absolute file outside the project" in result.stderr
    assert target.read_bytes() == before
