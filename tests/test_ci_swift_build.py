"""A SwiftPM selection adds package witnesses without claiming module usage."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, swift_graph, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record, SWIFT_PIN, URL
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(root):
    folder = root / "inventory"
    pins = [SWIFT_PIN]
    for name, digit in (("Gateway", "b"), ("Adapter", "c")):
        pins.append(dict(SWIFT_PIN, identity=name.lower(), location=f"https://github.com/Team/{name}.git",
                         state={"version": "2.0.0", "revision": digit * 40}))
    lock = write(folder / "Package.resolved", {"version": 3, "pins": pins})
    project = folder / "Package.swift"
    project.write_bytes(b'// PrivateApp, never evaluated\nfatalError("never execute")\n')

    def node(pin, *children):
        return {"name": "PrivateDisplay", "identity": pin["identity"], "url": pin["location"],
                "version": pin["state"]["version"], "path": "/private/build/" + pin["identity"],
                "dependencies": list(children), "traits": ["PrivateTrait"]}

    deps = write(root / "deps.json", {
        "identity": "privateapp", "name": "PrivateApp", "url": "/private/app", "path": "/private/app",
        "version": "unspecified", "dependencies": [node(pin, node(SWIFT_PIN)) for pin in pins[1:]],
    })
    approval = write(root / "approval.json", {
        "schema": 1, "lock_sha256": _hash(lock), "manifest_sha256": _hash(project), "deps_sha256": _hash(deps),
        "revisions": {p["identity"]: p["state"]["revision"] for p in pins},
    })
    db = write(root / "osv.json", [record("SwiftURL", URL)])
    return [str(folder), "--offline", "--advisories", str(db), "--swift-deps", str(deps),
            "--swift-build", str(approval), "-o", str(root / "out")]


def test_two_parents_one_swift_revision_and_no_module_inference(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "swift" and summary["coverage"] == "partial"
    graph = project["swift_build"]
    assert graph["lock_sha256"] == project["input_sha256"] and graph["build_sha256"] == _hash(Path(argv[7]))
    assert len(graph["packages"]) == 3 and len(graph["edges"]) == 4
    row, = read(out / "findings.json")
    proof = row["swift_build_evidence"]
    assert proof["status"] == "selected" and [proof["component_ref"]] == row["component_refs"]
    parent, leaf = proof["steps"]
    assert leaf["purl"] == row["purl"] and leaf["revision"] == "a" * 40
    assert {"from": parent["ref"], "to": leaf["ref"]} in graph["edges"]
    assert sum(e["to"] == leaf["ref"] for e in graph["edges"]) == 2
    assert all(step in graph["packages"] for step in (parent, leaf))
    assert row["dependency_paths"][0]["status"] == "unknown"
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(out / "results.sarif")["runs"][0]["results"]
    assert item["properties"]["swift_build_evidence"] == proof and "codeFlows" not in item
    html = (out / "index.html").read_text(encoding="utf-8")
    assert all(t in html for t in ("SwiftPM selection", "3 pinned revisions", leaf["revision"], parent["purl"]))
    assert "SwiftPM selection" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private" not in path.read_bytes().lower()
    plain = tmp_path / "plain"
    assert ci.main([*argv[:4], "-o", str(plain), "--fail-on", "any"]) == 1
    assert [{k: v for k, v in row.items() if k != "swift_build_evidence"}] == read(plain / "findings.json")
    assert ci.main([*argv[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3
    refresh = tmp_path / "refresh"
    assert watch.main([str(out), *argv[1:4], "-o", str(refresh)]) == 0
    assert "swift_build_evidence" not in read(refresh / "findings.json")[0]


@pytest.mark.parametrize("damage", ["revision", "unknown", "omitted", "missing", "internal", "other", "type",
                                    "extra", "duplicate", "manifest", "lock", "deps", "hidden", "display", "orphan"])
def test_swift_requires_bound_source_and_complete_checkout_map(tmp_path, damage):
    argv = _prepare(tmp_path)
    base, deps, approval = map(Path, (argv[0], argv[5], argv[7]))
    receipt = read(approval)
    manifest = base / "Package.swift"
    if damage == "revision":
        receipt["revisions"]["examplekit"] = "d" * 40
    elif damage == "unknown":
        receipt["revisions"]["private"] = "a" * 40
    elif damage == "omitted":
        del receipt["revisions"]
    elif damage == "missing":
        manifest.unlink()
    elif damage == "internal":
        argv[7] = str(write(base / "approval.json", receipt))
    elif damage == "other":
        (base / "requirements.txt").write_bytes(b"example==1")
    elif damage == "type":
        receipt["schema"] = True
    elif damage == "extra":
        receipt["unrecognized"] = "private"
    elif damage in ("manifest", "deps", "lock"):
        path = {"lock": base / "Package.resolved", "manifest": manifest, "deps": deps}[damage]
        path.write_bytes(path.read_bytes() + b"\n")
    elif damage != "duplicate":
        export = read(deps)
        child = export["dependencies"][1]["dependencies"][0]
        if damage == "hidden":
            child["url"] = "https://github.com/other/ExampleKit"
        elif damage == "display":
            child.update(identity="module", name="examplekit")
        else:
            export["dependencies"] = export["dependencies"][:1]
        write(deps, export)
        receipt["deps_sha256"] = _hash(deps)
    write(approval, receipt)
    if damage == "duplicate":
        approval.write_bytes(b'{"revisions":{},' + approval.read_bytes()[1:])
    assert ci.main(argv) == 4
    summary = read(tmp_path / "out/summary.json")
    assert summary["errors"] and not summary["findings"]


@pytest.mark.parametrize("name", ["Package@swift-5.9.swift", "Package@swift-6.swift", "package@SWIFT-6.1.SWIFT"])
def test_swift_rejects_alternate_manifests(tmp_path, name):
    argv = _prepare(tmp_path)
    (Path(argv[0]) / name).write_bytes(b"// other selection")
    assert ci.main(argv) == 4
    assert not read(tmp_path / "out/summary.json")["findings"]


@pytest.mark.parametrize("index", [0, 5, 7, None])
def test_swift_rejects_input_changes_during_binding(tmp_path, monkeypatch, index):
    argv = _prepare(tmp_path)
    path = Path(argv[index or 0])
    if index is None:
        path /= "Package@swift-6.swift"
    elif index == 0:
        path /= "Package.swift"
    original = swift_graph.select

    def modified(*args):
        graph = original(*args)
        path.write_bytes(b"{}")
        return graph

    monkeypatch.setattr(swift_graph, "select", modified)
    assert ci.main(argv) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--swift-build", "repeat"], ["--apply"], ["--base-root", "."],
                                   ["--pub-deps", "extra"], ["--swift-deps", "repeat"]])
def test_only_one_complete_swift_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
