"""An approved runtime selection augments the full Gradle lock without changing policy."""
from hashlib import sha256
from pathlib import Path

import pytest

from scripts import ci, gradle_graph, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_GATEWAY = "org.demo:gateway:1.0"
_CODEC = "org.demo:codec:1.2.3"
_PRIVATE = "private_build_source"


def _hash(path):
    return sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path, *, kotlin=False):
    base = tmp_path / "source"
    base.mkdir()
    ext = ".gradle.kts" if kotlin else ".gradle"
    (base / ("settings" + ext)).write_bytes(b"// private_build_source")
    (base / ("build" + ext)).write_bytes(b"throw RuntimeException(\"private_build_source\")")
    (base / "gradle").mkdir()
    (base / "gradle/libs.versions.toml").write_bytes(b"# synthetic")
    (base / "gradle.properties").write_bytes(b"demo=private_build_source")
    lock = base / "gradle.lockfile"
    lock.write_bytes((
        f"{_GATEWAY}=compileClasspath,runtimeClasspath\n"
        f"{_CODEC}=runtimeClasspath\n"
        "org.demo:codec:1.2.3=integrationTestCompileClasspath\n"
        "org.demo:codec:2.0.0=testRuntimeClasspath\n"
        "empty=annotationProcessor\n"
    ).encode())
    graph = write(tmp_path / "graph.json", {
        "format": "depreach.gradle.runtime", "schema": 1, "configuration": "runtimeClasspath", "gradle": "9.3.1",
        "components": [_GATEWAY, _CODEC], "gaps": [],
        "edges": [
            {"from": "root", "requested": "org.old:previous:1.0", "to": _GATEWAY, "constraint": False},
            {"from": _GATEWAY, "requested": "org.demo:codec:1.0", "to": _CODEC, "constraint": False},
            {"from": "root", "requested": _CODEC, "to": _CODEC, "constraint": True},
        ],
        "artifacts": [{"id": _GATEWAY, "sha256": "cd" * 32}, {"id": _CODEC, "sha256": "ef" * 32}],
    })
    files = ("settings" + ext, "build" + ext, "gradle.properties", "gradle/libs.versions.toml")
    approval = write(tmp_path / "receipt.json", {
        "schema": 1, "lock_sha256": _hash(lock), "graph_sha256": _hash(graph),
        "inputs": {name: _hash(base / name) for name in files},
    })
    db = write(tmp_path / "osv.json", [dict(record("Maven", "org.demo:codec", version), id="TEST-" + version)
                                      for version in ("1.2.3", "2.0.0")])
    return [str(base), "--offline", "--advisories", str(db), "--gradle-graph", str(graph),
            "--gradle-build", str(approval), "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("kotlin", [False, True])
def test_gradle_configuration_paths_are_separate_from_lock_policy(tmp_path, kotlin):
    args = _prepare(tmp_path, kotlin=kotlin)
    out = Path(args[-1])
    assert ci.main([*args, "--fail-on", "any"]) == 1
    summary = read(out / "summary.json")
    project, = summary["projects"]
    build = project["gradle_build"]
    assert project["provider"] == "gradle" and summary["coverage"] == "partial"
    assert build["status"] == "analyzed" and build["constraints"] == 1 and len(build["edges"]) == 2
    assert build["lock_sha256"] == project["input_sha256"] and build["build_sha256"] == _hash(Path(args[7]))
    rows = read(out / "findings.json")
    assert len(rows) == 2
    selected, test = sorted(rows, key=lambda row: row["installed_version"])
    runtime, integration = selected["gradle_build_evidence"]["instances"]
    assert runtime["status"] == "selected" and runtime["jar_sha256"] == "ef" * 32
    assert [s["selection"] for s in runtime["steps"]] == [["substituted"], ["version_changed"]]
    assert [s["purl"] for s in runtime["steps"]] == ["pkg:maven/org.demo/gateway@1.0", selected["purl"]]
    assert integration["component_ref"] != runtime["component_ref"] and integration["status"] == "other_configuration"
    assert test["gradle_build_evidence"]["instances"] == [
        {"component_ref": test["component_refs"][0], "status": "other_configuration", "steps": []}]
    for row, item in zip(rows, read(out / "results.sarif")["runs"][0]["results"], strict=True):
        assert item["properties"]["gradle_build_evidence"] == row["gradle_build_evidence"] and "codeFlows" not in item
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Gradle runtimeClasspath" in html and "other configurations" in html and "ef" * 32 in html
    assert "Gradle runtimeClasspath" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert _PRIVATE.encode() not in path.read_bytes() and b"org.old:previous" not in path.read_bytes()
    plain = tmp_path / "plain"
    assert ci.main([*args[:4], "-o", str(plain), "--fail-on", "any"]) == 1
    assert [{k: v for k, v in r.items() if k != "gradle_build_evidence"} for r in rows] == read(plain / "findings.json")
    assert ci.main([*args[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3
    assert watch.main([str(out), *args[1:4], "-o", str(tmp_path / "refresh")]) == 0
    assert all("gradle_build_evidence" not in r for r in read(tmp_path / "refresh/findings.json"))


def test_unresolved_component_preserves_finding_without_an_invented_path(tmp_path):
    args = _prepare(tmp_path)
    graph, approval = Path(args[5]), Path(args[7])
    doc = read(graph)
    doc.update(components=[_GATEWAY], artifacts=doc["artifacts"][:1], gaps=["unresolved_dependency"],
               edges=[doc["edges"][0], dict(doc["edges"][1], to=None)])
    write(graph, doc)
    write(approval, dict(read(approval), graph_sha256=_hash(graph)))
    assert ci.main(args) == 0
    row, = [r for r in read(tmp_path / "out/findings.json") if r["installed_version"] == "1.2.3"]
    evidence = row["gradle_build_evidence"]
    assert "unresolved_dependency" in evidence["reasons"]
    assert [(i["status"], i["steps"]) for i in evidence["instances"]] == [
        ("unknown", []), ("other_configuration", [])]


@pytest.mark.parametrize("case", ["missing", "extra", "type", "duplicate", "internal", "other", "lock",
                                  "settings.gradle", "build.gradle", "gradle.properties", "gradle/libs.versions.toml",
                                  "build.gradle.kts", "settings.gradle.kts", "component", "artifact", "edge", "version"])
def test_gradle_rejects_stale_untrusted_or_unbound_inputs(tmp_path, case):
    args = _prepare(tmp_path)
    base, graph, approval = map(Path, (args[0], args[5], args[7]))
    if case == "missing":
        approval = Path(args[7] + ".missing")
        args[7] = str(approval)
    elif case == "extra":
        write(approval, dict(read(approval), note="private"))
    elif case == "type":
        write(approval, dict(read(approval), schema=True))
    elif case == "duplicate":
        graph.write_bytes(b'{"schema":1,' + graph.read_bytes()[1:])
        write(approval, dict(read(approval), graph_sha256=_hash(graph)))
    elif case == "internal":
        args[5] = str(write(base / "graph.json", read(graph)))
    elif case == "other":
        (base / "requirements.txt").write_bytes(b"demo==1.0")
    elif case in ("lock", "version"):
        lock = base / "gradle.lockfile"
        lock.write_bytes(lock.read_bytes() + b"org.demo:other:1.+=runtimeClasspath\n")
        if case == "version":
            write(approval, dict(read(approval), lock_sha256=_hash(lock)))
    elif case in ("component", "artifact", "edge"):
        doc = read(graph)
        if case == "component":
            doc["components"][1] = "org.demo:codec:2.0.0"
        elif case == "artifact":
            doc["artifacts"][0]["sha256"] = "44" * 32
        else:
            doc["edges"][1]["constraint"] = True
        write(graph, doc)
        if case != "artifact":
            write(approval, dict(read(approval), graph_sha256=_hash(graph)))
    else:
        (base / case).write_bytes(b"// changed")
    assert ci.main(args) == 4
    report = read(tmp_path / "out/summary.json")
    assert report["errors"] and not report["findings"]


@pytest.mark.parametrize("change", ["gradle.lockfile", "settings.gradle", "build.gradle", "settings.gradle.kts",
                                    "gradle/libs.versions.toml", "graph.json", "receipt.json"])
def test_gradle_detects_changes_during_analysis(tmp_path, monkeypatch, change):
    args = _prepare(tmp_path)
    original = gradle_graph.select
    path = (tmp_path if change.endswith(".json") else Path(args[0])) / change

    def modified(*values):
        result = original(*values)
        path.write_bytes(b"{}")
        return result

    monkeypatch.setattr(gradle_graph, "select", modified)
    assert ci.main(args) == 4


@pytest.mark.parametrize("stage", ["build_plan", "prepare"])
@pytest.mark.parametrize("change", ["gradle.lockfile", "build.gradle", "graph.json", "receipt.json"])
def test_gradle_rechecks_the_selection_after_planning_before_export(tmp_path, monkeypatch, change, stage):
    args = _prepare(tmp_path)
    original = getattr(ci, stage)
    path = (tmp_path if change.endswith(".json") else Path(args[0])) / change

    def modified(*values, **options):
        result = original(*values, **options)
        path.write_bytes(b"{}")
        return result

    monkeypatch.setattr(ci, stage, modified)
    assert ci.main(args) == 4
    assert not (tmp_path / "out/project-0001/findings.json").exists()
    assert not read(tmp_path / "out/summary.json")["findings"]


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--gradle-build", "repeat"], ["--apply"], ["--base-root", "."],
                                   ["--cargo-metadata", "extra"], ["--gradle-graph", "repeat"]])
def test_one_complete_gradle_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
