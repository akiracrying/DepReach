"""An approved Dart graph augments the full public lock inventory without changing the gate."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, pub_graph, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_pub_lock import _hosted


pytestmark = pytest.mark.usefixtures("offline")
_PRIVATE = "confidential_example"


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(root):
    folder = root / "inventory"
    project = write(folder / "pubspec.yaml", {
        "name": _PRIVATE, "version": "2.0.0", "environment": {"sdk": "^3.6.0"},
        "dependencies": {"flutter": {"sdk": "flutter"}, "gateway": "^1.0.0"},
        "dev_dependencies": {"private_tests": {"path": "../" + _PRIVATE}},
    })
    lock = write(folder / "pubspec.lock", {
        "packages": {
            "flutter": {"source": "sdk", "description": "flutter", "dependency": "direct main", "version": "0.0.0"},
            "gateway": _hosted("gateway"),
            "private_tests": {"dependency": "direct dev", "source": "path", "version": "1.0.0",
                              "description": {"path": "../" + _PRIVATE, "relative": True}},
            "codec": _hosted("codec", "transitive"), "tool": _hosted("tool", "transitive"),
            "ui_lib": _hosted("ui_lib", "transitive"),
        },
        "sdks": {"dart": ">=3.6.0 <4.0.0", "flutter": ">=3.0.0"},
    })

    def node(name, source, kind, version, children, dev=None):
        data = {"name": name, "source": source, "kind": kind, "version": version,
                "dependencies": children + (dev or []), "directDependencies": children}
        if dev is not None:
            data["devDependencies"] = dev
        return data

    deps = write(root / "deps.json", {
        "root": _PRIVATE, "sdks": [{"name": "Dart", "version": "3.14.5"}, {"name": "Flutter", "version": "3.38.0"}],
        "executables": [_PRIVATE],
        "packages": [
            node(_PRIVATE, "root", "root", "2.0.0", ["flutter", "gateway"], ["private_tests"]),
            node("gateway", "hosted", "direct", "1.2.3", ["codec"]),
            node("flutter", "sdk", "direct", "0.0.0", ["ui_lib"]),
            node("private_tests", "path", "dev", "1.0.0", ["codec", "tool"]),
            *(node(name, "hosted", "transitive", "1.2.3", []) for name in ("codec", "tool", "ui_lib")),
        ],
    })
    approval = write(root / "approval.json", {"schema": 1, "lock_sha256": _hash(lock),
                                             "manifest_sha256": _hash(project), "deps_sha256": _hash(deps)})
    db = write(root / "osv.json", [dict(record("Pub", name), id=f"TEST-{name}")
                                   for name in ("codec", "ui_lib", "tool", "private_tests", "flutter")])
    return [str(folder), "--offline", "--advisories", str(db), "--pub-deps", str(deps),
            "--pub-build", str(approval), "-o", str(root / "out")]


def test_pub_main_dev_and_flutter_paths_are_separate_from_lock_policy(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main([*argv, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    project, = summary["projects"]
    build = project["pub_build"]
    assert project["provider"] == "pub" and summary["coverage"] == "partial"
    assert build["lock_sha256"] == project["input_sha256"] and build["build_sha256"] == _hash(Path(argv[7]))
    assert len(build["packages"]) == 6 and len(build["edges"]) == 7
    rows = read(out / "findings.json")
    assert {r["package"] for r in rows} == {"codec", "tool", "ui_lib"}
    for row, item in zip(rows, read(out / "results.sarif")["runs"][0]["results"], strict=True):
        proof = row["pub_build_evidence"]
        assert item["properties"]["pub_build_evidence"] == proof and "codeFlows" not in item
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert proof["status"] == "selected" and row["component_refs"] == [proof["component_ref"]]
        paths = {p["scope"]: p["steps"] for p in proof["paths"]}
        sources = {scope: [s["source"] for s in steps] for scope, steps in paths.items()}
        assert sources == {
            "codec": {"main": ["hosted", "hosted"], "dev": ["path", "hosted"]},
            "tool": {"dev": ["path", "hosted"]}, "ui_lib": {"main": ["sdk", "hosted"]},
        }[row["package"]]
        assert all(steps[-1]["purl"] == row["purl"] for steps in paths.values())
    html = (out / "index.html").read_text(encoding="utf-8")
    assert all(text in html for text in ("Dart pub selection", "Application", "Development", "Flutter 3.38.0",
                                         "sdk:1", "path:1", "pkg:pub/gateway@1.2.3"))
    assert "Dart pub selection" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (_PRIVATE.encode(), b"private_tests", b"../"))
    plain = tmp_path / "plain"
    assert ci.main([*argv[:4], "-o", str(plain), "--fail-on", "any"]) == 1
    assert [{k: v for k, v in r.items() if k != "pub_build_evidence"} for r in rows] == read(plain / "findings.json")
    assert ci.main([*argv[:-1], str(tmp_path / "strict"), "--require-complete"]) == 3
    refresh = tmp_path / "refresh"
    assert watch.main([str(out), *argv[1:4], "-o", str(refresh)]) == 0
    assert all("pub_build_evidence" not in r for r in read(refresh / "findings.json"))


@pytest.mark.parametrize("case", ["missing", "extra", "type", "duplicate", "sidecar", "internal", "other",
                                  "lock", "manifest", "deps", "conflict", "orphan", "anchor", "alias"])
def test_pub_rejects_stale_untrusted_or_ambiguous_evidence(tmp_path, case):
    argv = _prepare(tmp_path)
    base, deps, approval = map(Path, (argv[0], argv[5], argv[7]))
    manifest = base / "pubspec.yaml"
    if case == "missing":
        manifest.unlink()
    elif case == "extra":
        write(approval, dict(read(approval), note="private"))
    elif case == "type":
        write(approval, dict(read(approval), schema=True))
    elif case == "duplicate":
        approval.write_bytes(b'{"schema":1,' + approval.read_bytes()[1:])
    elif case == "sidecar":
        (base / "pubspec_overrides.yaml").write_bytes(b"{}")
    elif case == "internal":
        argv[7] = str(write(base / "approval.json", read(approval)))
    elif case == "other":
        (base / "requirements.txt").write_bytes(b"example==1")
    elif case in ("manifest", "deps", "lock"):
        path = {"lock": base / "pubspec.lock", "deps": deps, "manifest": manifest}[case]
        path.write_bytes(path.read_bytes() + b"\n")
    elif case in ("anchor", "alias"):
        manifest.write_text("name: &app private\n" if case == "anchor" else "name: *app\n", encoding="utf-8")
        write(approval, dict(read(approval), manifest_sha256=_hash(manifest)))
    else:
        export = read(deps)
        if case == "conflict":
            export["packages"][-1]["version"] = "2.0.0"
        else:
            export["packages"][2].update(dependencies=[], directDependencies=[])
        write(deps, export)
        write(approval, dict(read(approval), deps_sha256=_hash(deps)))
    assert ci.main(argv) == 4
    report = read(tmp_path / "out/summary.json")
    assert report["errors"] and not report["findings"]


@pytest.mark.parametrize("change", ["lock", "manifest", "deps", "sidecar"])
def test_pub_detects_changes_during_analysis(tmp_path, monkeypatch, change):
    argv = _prepare(tmp_path)
    original = pub_graph.select
    base = Path(argv[0])
    path = {"lock": base / "pubspec.lock", "manifest": base / "pubspec.yaml", "deps": Path(argv[5]),
            "sidecar": base / "pubspec_overrides.yaml"}[change]

    def modified(*args):
        graph = original(*args)
        path.write_bytes(b"{}")
        return graph

    monkeypatch.setattr(pub_graph, "select", modified)
    assert ci.main(argv) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--pub-build", "repeat"], ["--apply"], ["--base-root", "."],
                                   ["--cargo-metadata", "extra"], ["--pub-deps", "repeat"]])
def test_one_complete_pub_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
