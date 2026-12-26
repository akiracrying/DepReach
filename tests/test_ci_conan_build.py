"""Approved Conan contexts stay distinct through scans, exported paths and rechecks."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, ci_data, conan_graph, dependency_explain, discovery, polyglot, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_conan_graph import _selection
from tests.test_fleet import offline
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(root):
    lock, export, public = _selection()
    source = root / "inventory"
    path = write(source / "conan.lock", lock)
    (source / "conanfile.py").write_text('raise RuntimeError("never run a private recipe")', encoding="utf-8")
    graph = write(root / "graph.json", export)
    approval = write(root / "build.json", {
        "schema": 1, "graph_sha256": _hash(graph), "lock_sha256": _hash(path), "public_recipes": public,
    })
    db = write(root / "osv.json", [record("ConanCenter", "codec")])
    return [str(source), "--offline", "--advisories", str(db), "--conan-graph", str(graph),
            "--conan-build", str(approval), "-o", str(root / "out")]


def test_two_conan_contexts_one_affected_version(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "conan" and summary["coverage"] == "partial"
    assert project["instances"] == 3 and project["versions_checked"] == 2
    build = project["conan_build"]
    assert build["host"] == 2 and build["build"] == 1 and build["build_sha256"] == _hash(Path(argv[7]))
    row, = read(out / "findings.json")
    host, tool = row["dependency_paths"]
    assert row["component_refs"] == ["conan:2", "conan:3"] and row["purl"] == "pkg:conan/codec@1.2.3"
    assert host["status"] == tool["status"] == "resolved"
    assert [s["context"] for s in host["steps"]] == ["host", "host"]
    assert [s["context"] for s in tool["steps"]] == ["build"]
    assert host["conan"]["recipe_revision"] == tool["conan"]["recipe_revision"] == "b" * 32
    for field in ("configuration_sha256", "package_revision", "package_id"):
        assert host["conan"][field] != tool["conan"][field]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(out / "results.sarif")["runs"][0]["results"]
    assert item["properties"]["dependency_paths"] == row["dependency_paths"] and "codeFlows" not in item
    html = (out / "index.html").read_text(encoding="utf-8")
    assert all(t in html for t in ("Conan selection", "Build dependency", "Host dependency", "Package revision",
                                    host["conan"]["package_id"], tool["conan"]["package_id"]))
    assert "Conan selection" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private" not in path.read_bytes().lower()
    assert ci.main([*argv[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3
    _, packets, _ = dependency_explain.packets(out, 1)
    counts = packets[0][-1]["evidence"][0]["value"]
    assert counts["transitive"] == counts["direct"] == 1
    for i in range(2):
        refresh = tmp_path / f"refresh{i}"
        assert watch.main([str(out), *argv[1:4], "-o", str(refresh)]) == 0
        again, = read(refresh / "findings.json")
        assert again["dependency_paths"] == row["dependency_paths"]
        assert read(refresh / "summary.json")["projects"][0]["conan_build"] == build
        out = refresh


def test_conan_lock_alone_or_third_party_sbom_cannot_assert_public_origin(tmp_path):
    args = _prepare(tmp_path)
    root = Path(args[0])
    assert discovery.discover(root) == ([], [{"path": "conan.lock", "reason": "conan_approved_graph_required"}])
    assert ci.main([*args[:4], *args[-2:]]) == 3
    assert not read(tmp_path / "out/summary.json")["versions_checked"]
    assert polyglot._cdx_package({"purl": "pkg:conan/codec@1.2.3"}) is None
    (root / "conan.lock").unlink()
    assert discovery.discover(root) == ([], [{"path": "conanfile.py", "reason": "unsupported_or_missing_lock"}])


@pytest.mark.parametrize("damage", ["extra", "type", "duplicate", "omitted", "internal", "other", "lock",
                                    "graph", "revision", "private", "alias", "ambiguous", "context", "settings"])
def test_conan_selection_rejects_mixed_inputs_before_lookup(tmp_path, monkeypatch, damage):
    args = _prepare(tmp_path)
    def unexpected(*a, **k):
        pytest.fail("No lookup before validating build evidence")
    monkeypatch.setattr(ci_data.Advisories, "lookup", unexpected)
    root, graph, approval = map(Path, (args[0], args[5], args[7]))
    build = read(approval)
    if damage == "extra":
        build["private"] = True
    elif damage == "type":
        build["schema"] = True
    elif damage == "omitted":
        build["public_recipes"].pop()
    elif damage == "internal":
        args[7] = str(write(root / "build.json", build))
    elif damage == "other":
        (root / "requirements.txt").write_bytes(b"example==1")
    elif damage in ("graph", "lock"):
        path = graph if damage == "graph" else root / "conan.lock"
        path.write_bytes(path.read_bytes() + b"\n")
    elif damage != "duplicate":
        export = read(graph)
        node = export["graph"]["nodes"]["2"]
        if damage == "revision":
            node.update(rrev="d" * 32)
        elif damage == "private":
            node.update(channel="private")
        elif damage == "alias":
            node.update(name="another")
        elif damage == "ambiguous":
            node["dependencies"]["99"] = {}
        elif damage == "context":
            node.update(context="build")
        else:
            node["settings"] = []
        write(graph, export)
        build["graph_sha256"] = _hash(graph)
    write(approval, build)
    if damage == "duplicate":
        approval.write_bytes(b'{"public_recipes":[],' + approval.read_bytes()[1:])
    assert ci.main(args) == 4
    report = read(tmp_path / "out/summary.json")
    assert report["errors"] and not report["findings"]


@pytest.mark.parametrize("key", [0, 5, 7])
def test_conan_changed_files_during_capture_fail(tmp_path, monkeypatch, key):
    args = _prepare(tmp_path)
    original = conan_graph.select
    path = Path(args[key]) if key else Path(args[0]) / "conan.lock"

    def changed(*inputs):
        graph = original(*inputs)
        path.write_bytes(b"{}")
        return graph

    monkeypatch.setattr(conan_graph, "select", changed)
    assert ci.main(args) == 4


@pytest.mark.parametrize("damage", ["context", "package", "edge", "digest", "unknown", "counts",
                                    "graph_sha256", "build_sha256", "target", "manifest"])
def test_conan_watch_requires_exact_configuration_and_package_edges(tmp_path, damage):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 0
    out = tmp_path / "out"
    if damage in ("context", "package", "edge"):
        def mutate(bom):
            if damage == "edge":
                bom["dependencies"].pop()
            else:
                props = bom["components"][0]["properties"]
                if damage == "context":
                    props[0]["value"] = "build"
                else:
                    props[2]["value"] = "a" * 40
        rewrite_bom(out, mutate)
    else:
        summary = read(out / "summary.json")
        build = summary["projects"][0]["conan_build"]
        if damage == "digest":
            build["selection_sha256"] = "a" * 64
        elif damage.endswith("_sha256"):
            build[damage] = "d" * 64
        elif damage == "target":
            summary["target_os"] = "unrelated"
        elif damage == "manifest":
            summary["projects"][0]["manifest_sha256"] = "a" * 64
        elif damage == "counts":
            build["build"] = True
        else:
            build["options"] = {"private": "text"}
        write(out / "summary.json", summary)
    assert watch.main([str(out), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--conan-build", "repeat"], ["--apply"], ["--base-root", "."],
                                   ["--pub-deps", "extra"], ["--conan-graph", "repeat"]])
def test_dedicated_conan_build(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
