"""Rebar discovery and rechecks must preserve the public registry boundary."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")


def _approved(root, *, graph=True):
    from tests.test_ci_rebar_build import _prepare
    return _prepare(root, graph=graph)


def _private(root):
    source = root / "inventory"
    source.mkdir()
    (source / "rebar.config").write_text("do_not_evaluate().", encoding="ascii")
    (source / "rebar.config.script").write_text("do_not_evaluate().", encoding="ascii")
    (source / "rebar.lock").write_text(
        '{"1.2.0", [{<<"internal_app">>,{pkg,<<"secret_codec">>,<<"1.2.3">>},0}]}.\n'
        '[{pkg_hash_ext,[{<<"internal_app">>,<<"' + 'A' * 64 + '">>}]}].\n', encoding="ascii")
    db = write(root / "db.json", [record("Hex", "secret_codec")])
    return [str(source), "--offline", "--advisories", str(db), "-o", str(root / "out")]


def test_lock_without_registry_never_supplies_coordinates(tmp_path, monkeypatch):
    args = _private(tmp_path)
    source = Path(args[0])
    assert discover(source) == ([source / "rebar.lock"], [])
    assert "erlang" in detect_project_type(str(source))
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("No identity was approved"))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda _, refs: pytest.fail("No batch") if refs else None)
    assert ci.main(args) == 3
    report = Path(args[-1])
    summary = read(report / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "rebar" and project["rebar_counts"] == {
        "pins": 1, "other": 0, "direct": 1, "packages": 1,
    }
    assert "rebar_registry_unknown" in project["inventory_reasons"] and "rebar_build" not in project
    assert summary["versions_checked"] == summary["findings"] == 0
    assert "--rebar-build" in (report / "index.html").read_text(encoding="utf-8")
    for path in report.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in
                           (b"secret_codec", b"internal_app", b"do_not_evaluate", b"A" * 64))


@pytest.mark.parametrize("filename", ["rebar.config", "rebar.config.script"])
def test_missing_rebar_lock_is_a_discovery_gap(tmp_path, filename):
    (tmp_path / filename).write_bytes(b"do_not_evaluate().")
    assert discover(tmp_path) == ([], [{"path": filename, "reason": "unsupported_or_missing_lock"}])


@pytest.mark.parametrize("graph", [False, True])
def test_watch_preserves_only_the_approved_evidence(tmp_path, graph):
    argv = _approved(tmp_path, graph=graph)
    assert ci.main(argv) == 1
    original = Path(argv[-1])
    row, = read(original / "findings.json")
    path = row["dependency_paths"][0]
    assert path["status"] == ("resolved" if graph else "unknown") and path["rebar_level"] > 0
    assert path["outer_sha256"] in (original / "index.html").read_text(encoding="utf-8")
    assert "Rebar3" in (original / "summary.md").read_text(encoding="utf-8")
    assert read(original / "results.sarif")["runs"][0]["results"][0]["properties"]["dependency_paths"] == row["dependency_paths"]
    _, packets, _ = dependency_explain.packets(original, 1)
    assert packets
    for target in ("refresh", "repeat"):
        output = tmp_path / target
        assert watch.main([str(original), *argv[1:4], "-o", str(output)]) == 0
        updated, = read(output / "findings.json")
        assert updated["dependency_paths"] == row["dependency_paths"]
        assert updated["reachability"]["is_reachable"] is None
        before = read(original / "summary.json")["projects"][0]
        after = read(output / "summary.json")["projects"][0]
        assert after["rebar_build"] == before["rebar_build"]
        assert after["rebar_counts"] == before["rebar_counts"]
        original = output


@pytest.mark.parametrize("case", ["coordinates", "edges", "checksum", "level", "lookup", "counts", "receipt",
                                  "approval", "coverage", "status", "manifest", "pin", "update", "path",
                                  "underreported", "boolean", "digest", "verdict", "bogus_paths", "missing_check"])
def test_watch_rejects_rebar_contradictions_before_matching(tmp_path, case, monkeypatch):
    argv = _approved(tmp_path)
    assert ci.main(argv) == 1
    previous = Path(argv[-1])
    path = previous / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    if case in {"coordinates", "edges", "checksum", "level", "lookup"}:
        def change(bom):
            node = bom["components"][-1]
            if case == "coordinates":
                node["purl"] += "?repository_url=private"
            elif case == "edges":
                bom["dependencies"].clear()
            elif case == "lookup":
                node["name"] = "private"
            else:
                field = "outer_sha256" if case == "checksum" else "rebar_level"
                prop, = [p for p in node["properties"] if p["name"] == "depreach:" + field]
                prop["value"] = "f" * 64 if case == "checksum" else "999"
        rewrite_bom(previous, change)
    else:
        if case == "counts":
            project["rebar_counts"]["pins"] += 1
        elif case == "receipt":
            project["rebar_build"]["build_sha256"] = "f" * 64
        elif case == "approval":
            del project["rebar_build"]
        elif case == "coverage":
            summary["coverage"] = "complete_for_inputs"
        elif case == "status":
            project["completeness"] = "complete"
        elif case == "manifest":
            project["manifest"] = "mix.lock"
        elif case == "pin":
            project["input_sha256"] = "f" * 64
        elif case == "update":
            project["update"] = "applied"
        elif case == "digest":
            del summary["findings_sha256"]
        elif case in {"underreported", "boolean", "missing_check"}:
            if case != "underreported":
                project["lookup_issues"] = ["lookup_incomplete"]
            summary["versions_checked"] = project["versions_checked"] = {
                "underreported": 1, "boolean": True, "missing_check": 0,
            }[case]
        else:
            findings = previous / "findings.json"
            row, = read(findings)
            if case == "verdict":
                row["reachability"].update(status="reachable", is_reachable=True)
            elif case == "bogus_paths":
                row["reachability"]["paths"] = [["entry", "target"]]
            else:
                row["dependency_paths"][0]["rebar_level"] = 0
            write(findings, [row])
            summary["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
        write(path, summary)
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("Untrusted watch inventory"))
    assert watch.main([str(previous), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("flag", ["--rebar-build", "--omit-dev", "--base-root", "--apply", "--pub-deps"])
def test_approval_is_a_dedicated_scan(tmp_path, flag):
    extra = [flag] if flag in {"--omit-dev", "--apply"} else [flag, "extra"]
    with pytest.raises(SystemExit) as exc:
        ci.main([*_private(tmp_path), "--rebar-build", "receipt", *extra])
    assert exc.value.code == 2


@pytest.mark.parametrize("name", ["rebar.lock", "approval"])
def test_late_changes_to_approved_rebar_inputs_publish_no_findings(tmp_path, name, monkeypatch):
    argv = _approved(tmp_path)
    changed = Path(argv[0]) / name if name == "rebar.lock" else Path(argv[argv.index("--rebar-build") + 1])
    original = ci.write_json

    def write_and_change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            changed.write_bytes(changed.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", write_and_change)
    assert ci.main(argv) == 4
    assert all(not read(file) for file in Path(argv[-1]).rglob("findings.json"))
