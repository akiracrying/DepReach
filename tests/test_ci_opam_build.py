"""An opam switch root describes an explicit installation, not an application call."""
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
_CODEC = "pkg:opam/codec@1.2~rc2"
_GATEWAY = "pkg:opam/gateway@2.0"
_COMPILER = "pkg:opam/ocaml-base-compiler@5.2.0"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path, *, mode="approved"):
    inventory = tmp_path / "source"
    inventory.mkdir(parents=True)
    selection = inventory / "opam-switch.export"
    root = "gateway.1.9" if mode == "stale" else "gateway.2.0"
    selection.write_text(f"""opam-version: "2.0"
compiler: [ "ocaml-base-compiler.5.2.0" ]
roots: [ "{root}" "private-pin.1.0" ]
installed: [
  "codec.1.2~rc2"
  "gateway.2.0"
  "ocaml-base-compiler.5.2.0"
  "private-pin.1.0"
]
pinned: [ "private-pin.dev" ]
""", encoding="utf-8")
    receipt = {"schema": 1, "selection_sha256": _sha(selection), "repository": "https://opam.ocaml.org",
               "packages": [{"name": "gateway", "version": "2.0", "opam_sha256": "1" * 64},
                            {"name": "codec", "version": "1.2~rc2", "opam_sha256": "2" * 64},
                            {"name": "ocaml-base-compiler", "version": "5.2.0", "opam_sha256": "3" * 64}]}
    if mode != "missing":
        receipt["edges"] = [{"from": "gateway.2.0", "to": "codec.1.2~rc2"}]
    approval = write(tmp_path / "approval.json", receipt)
    hit = record("opam", "codec")
    hit["affected"][0].update(versions=[], ranges=[{"type": "ECOSYSTEM", "events": [
        {"introduced": "1.2~rc01"}, {"fixed": "1.2"}]}])
    db = write(tmp_path / "snapshot.json", [hit, record("npm", "codec", "1.2~rc2"),
                                             dict(record("opam", "Codec", "1.2~rc2"), id="TEST-case"),
                                             dict(record("opam", "private-pin", "1.0"), id="TEST-pin")])
    return [str(inventory), "--offline", "--advisories", str(db),
            *(["--opam-build", str(approval)] if mode != "raw" else []),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("mode", ["approved", "missing", "stale", "raw"])
def test_selected_switch_and_rechecks(tmp_path, mode, monkeypatch):
    argv = _prepare(tmp_path, mode=mode)
    inventory, report = Path(argv[0]), Path(argv[-1])
    assert "ocaml" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "opam-switch.export"], [])
    calls = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    raw = mode == "raw"
    assert ci.main(argv) == (3 if raw else 1)
    summary = read(report / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "opam" and summary["coverage"] == "partial"
    assert calls == project["packages"] == ([] if raw else [_CODEC, _GATEWAY, _COMPILER])
    assert project["opam_counts"] == {
        "installed": 4, "approved": 0 if raw else 3, "other": 4 if raw else 1, "pinned": 1, "roots": 2,
        "approved_roots": int(mode in ("approved", "missing")), "compiler": 1, "approved_compiler": int(not raw),
        "edges": int(mode in ("approved", "stale"))}
    assert "opam_pinned_package" in project["inventory_reasons"]
    assert "opam_missing_root" in project["inventory_reasons"]
    assert ("opam_build" in project) != raw
    html = (report / "index.html").read_text(encoding="utf-8")
    assert "OCaml" in html and "opam" in (report / "summary.md").read_text(encoding="utf-8")
    rows = read(report / "findings.json")
    if raw:
        assert not rows and project["completeness"] == "unknown"
        assert not watch._load(report)[0]["findings"]
    else:
        row, = rows
        assert row["purl"] == _CODEC and row["installed_version"] == "1.2~rc2"
        assert row["osv_fix_versions"] == ["1.2"] and row["cve"] == "TEST-opam"
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        path, = row["dependency_paths"]
        assert path["opam"] == {"switch_root": False, "compiler": False, "opam_sha256": "2" * 64}
        assert path["status"] == ("resolved" if mode == "approved" else "unknown")
        assert [s["purl"] for s in path["steps"]] == ([_GATEWAY, _CODEC] if mode == "approved" else [])
        if mode == "stale":
            assert [p["purl"] for p in path["locked_parents"]] == [_GATEWAY]
            assert "Approved switch parents" in html
        result, = read(report / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == [path]
        assert dependency_explain.packets(report, 1)[1]
        for number in range(2):
            output = tmp_path / str(number)
            assert watch.main([str(report), *argv[1:4], "-o", str(output)]) == 0
            assert read(output / "findings.json") == rows
            assert read(output / "summary.json")["projects"][0]["opam_build"] == project["opam_build"]
            report = output
        assert calls == project["packages"] * 3
    for root in (report, Path(argv[-1])):
        for file in root.rglob("*"):
            if file.is_file():
                data = file.read_bytes()
                assert b"private-pin" not in data
                assert not raw or (b"codec" not in data and b"gateway" not in data)


def test_compiler_is_not_implicitly_a_switch_root(tmp_path):
    argv = _prepare(tmp_path)
    write(Path(argv[3]), [record("opam", "ocaml-base-compiler", "5.2.0")])
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    row, = read(report / "findings.json")
    path, = row["dependency_paths"]
    assert path["opam"]["compiler"] and not path["opam"]["switch_root"]
    assert path["status"] == "unknown" and not path["steps"]
    assert "Compiler package" in (report / "index.html").read_text(encoding="utf-8")
    assert watch._load(report)[0]["findings"]


@pytest.mark.parametrize("case", ["digest", "metadata", "schema", "empty", "roots", "registry", "extra",
                                  "unknown", "overlap", "mixed", "pin", "alias", "cycle", "type", "overlay"])
def test_untrusted_or_conflicting_selection_blocks_lookup(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    root, receipt = Path(argv[0]), Path(argv[5])
    approval = read(receipt)
    if case == "digest":
        approval["selection_sha256"] = "0" * 64
    elif case == "metadata":
        approval["packages"][1]["opam_sha256"] = "not-a-digest"
    elif case == "schema":
        approval["schema"] = True
    elif case == "empty":
        approval["packages"] = []
    elif case == "roots":
        approval["roots"] = ["codec"]
    elif case == "registry":
        approval["repository"] = "https://private.invalid"
    elif case == "extra":
        approval["packages"][1]["repo"] = "unknown"
    elif case == "unknown":
        approval["edges"][0]["to"] = "unapproved.1.0"
    elif case == "overlap":
        receipt = root / "approval.json"
        argv[5] = str(receipt)
    elif case == "mixed":
        write(root / "nested" / "renv.lock", {})
    elif case == "pin":
        approval["packages"].append({"name": "private-pin", "version": "1.0", "opam_sha256": "0" * 64})
    elif case == "alias":
        approval["packages"][1]["version"] = "1.2~rc02"
    elif case == "cycle":
        approval["edges"].append({"from": "codec.1.2~rc2", "to": "gateway.2.0"})
    elif case == "type":
        approval["edges"] = None
    else:
        lock = root / "opam-switch.export"
        lock.write_bytes(lock.read_bytes() + b'package "codec" { version: "1.2~rc2" }\n')
        approval["selection_sha256"] = _sha(lock)
    write(receipt, approval)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("input_name", ["opam-switch.export", "approval.json"])
def test_late_drift_prevents_publication(tmp_path, input_name, monkeypatch):
    argv = _prepare(tmp_path)
    target = tmp_path / input_name if input_name == "approval.json" else Path(argv[0]) / input_name
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("case", ["roots", "build", "digest", "registry", "count", "graph", "link", "compiler",
                                  "switch_root", "opam_sha256", "complete", "row", "provider", "manifest",
                                  "authority", "role", "versions", "fix", "context", "severity", "path"])
def test_recheck_refuses_contradictory_evidence(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    path = report / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    if case == "roots":
        project["opam_counts"]["approved_roots"] = 2
    elif case == "registry":
        project["opam_build"]["repository"] = "https://invalid.invalid"
    elif case == "build":
        del project["opam_build"]
    elif case == "digest":
        project["input_sha256"] = "a" * 64
    elif case == "graph":
        project["opam_graph_sha256"] = "a" * 64
    elif case == "count":
        project["opam_counts"]["pinned"] = True
    elif case in ("link", "compiler", "switch_root", "opam_sha256"):
        def mutate(bom):
            if case == "link":
                bom["dependencies"].clear()
            else:
                field, = [p for p in bom["components"][0]["properties"] if p["name"] == "depreach:" + case]
                field["value"] = "a" * 64 if case == "opam_sha256" else "true"
        rewrite_bom(report, mutate)
        summary = read(path)
    elif case == "manifest":
        project["manifest"] = "renv.lock"
    elif case == "provider":
        project["provider"] = "cyclonedx"
    elif case == "complete":
        summary["coverage"] = "complete_for_inputs"
    elif case == "authority":
        summary["advisories"]["source"] = "vdb"
    else:
        findings = report / "findings.json"
        row, = read(findings)
        if case == "role":
            row["reachability"].update(status="reachable", is_reachable=True)
        elif case == "versions":
            row["source_records"][0]["ranges"] = []
        elif case == "severity":
            row["severity"] = "CRITICAL"
        elif case == "fix":
            row["osv_fix_versions"] = ["1.2.4"]
        elif case == "context":
            row["dependency_paths"][0]["opam"]["compiler"] = True
        elif case == "path":
            row["dependency_paths"][0]["opam"]["switch_root"] = 0
        else:
            row["dependency_paths"][0]["steps"] = []
        write(findings, [row])
        if case != "severity":
            write(report / project["artifacts"] / "findings.json", [row])
        summary["findings_sha256"] = _sha(findings)
    write(path, summary)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert watch.main([str(report), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--opam-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--renv-build", "other"], ["--cabal-build", "other"]])
def test_approval_is_isolated(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
