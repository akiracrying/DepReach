"""Preserve local roots and component roles across Cabal scans and rechecks."""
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
_CODEC = "pkg:hackage/Codec@1.2.3"
_ROOT = "app-1-inplace-demo"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _prepare(tmp_path, *, mode="approved"):
    inventory = tmp_path / "source"
    rows, packages = [], []

    def add(name, uid, version, digit, component="lib", depends=()):
        source = {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": "https://hackage.haskell.org/"}}
        unit = {"id": uid, "type": "configured", "style": "global", "pkg-src": source,
                "pkg-src-sha256": digit * 64, "pkg-name": name, "pkg-version": version,
                "component-name": component, "depends": list(depends), "exe-depends": []}
        rows.append(unit)
        packages.append({"unit_id": uid, "name": name, "version": version, "sha256": digit * 64})
        return unit

    add("Codec", "codec-app", "1.2.3", "1")
    add("Codec", "codec-build", "1.2.3", "1")
    add("Codec", "codec-new", "1.2.3.0", "2")
    add("gateway", "gateway-lib", "2.0", "3", depends=["codec-app" if mode != "patched" else "codec-new"])
    add("generator", "gen-tool", "1", "4", component="exe:gen", depends=["codec-build"])
    parts = {"exe:demo": {"depends": ["gateway-lib", "base-4.19", "unapproved"],
                          "exe-depends": [] if mode == "isolated" else ["gen-tool"]}}
    if mode != "isolated":
        parts.update(setup={"depends": ["codec-build"]})
    if mode == "shared":
        parts["test:smoke"] = {"depends": ["codec-app"]}
    rows.extend([
        {"id": _ROOT, "type": "configured", "style": "local", "pkg-name": "app", "pkg-version": "1",
         "pkg-src": {"type": "local", "path": "/sensitive/repo"}, "components": parts},
        {"id": "base-4.19", "type": "pre-existing", "pkg-name": "base", "pkg-version": "4.19", "depends": []},
        {"id": "unapproved", "type": "configured", "style": "global", "pkg-name": "PrivateCodec",
         "pkg-version": "1.2.3", "component-name": "lib", "depends": ["codec-build"],
         "pkg-src": {"type": "source-repo", "source-repo": {"location": "https://sensitive.invalid"}}},
    ])
    lock = write(inventory / "cabal-plan.json", {"compiler-id": "ghc-9.8.2", "arch": "x86_64", "os": "linux",
                                              "cabal-version": "3.12.1.0", "install-plan": rows})
    approval = write(tmp_path / "approval.json", {
        "schema": 1, "plan_sha256": _sha(lock), "roots": [_ROOT], "packages": packages})
    hit = record("Hackage", "Codec")
    hit["affected"][0].update(versions=[], ranges=[{"type": "ECOSYSTEM", "events": [
        {"introduced": "1.2.3"}, {"fixed": "1.2.3.0"}]}])
    db = write(tmp_path / "snapshot.json", [hit, record("npm", "Codec"),
                                             dict(record("Hackage", "codec"), id="TEST-case")])
    return [str(inventory), "--offline", "--advisories", str(db),
            *(["--cabal-build", str(approval)] if mode != "raw" else []),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("mode", ["approved", "isolated", "shared", "patched", "raw"])
def test_selected_hackage_units_and_rechecks(tmp_path, mode, monkeypatch):
    argv = _prepare(tmp_path, mode=mode)
    inventory, report = Path(argv[0]), Path(argv[-1])
    assert "haskell" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "cabal-plan.json"], [])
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
    assert project["provider"] == "cabal" and summary["coverage"] == "partial"
    assert calls == project["packages"] and len(calls) == (0 if raw else 4)
    assert project["instances"] == (0 if raw else 5)
    counts = project["cabal_counts"]
    assert counts["units"] == 8 and counts["local"] == counts["pre_existing"] == 1
    assert counts["setup"] == counts["tools"] == int(mode not in ("raw", "isolated"))
    assert counts["missing_edges"] == (0 if raw else 2)
    assert ("cabal_build" in project) != raw
    html = (report / "index.html").read_text(encoding="utf-8")
    assert "Cabal" in html and "Cabal" in (report / "summary.md").read_text(encoding="utf-8")
    rows = read(report / "findings.json")
    if raw:
        assert not rows and project["completeness"] == "unknown"
        assert not watch._load(report)[0]["findings"]
    else:
        row, = rows
        assert row["purl"] == _CODEC and row["installed_version"] == "1.2.3"
        assert row["osv_fix_versions"] == ["1.2.3.0"] and row["cve"] == "TEST-Hackage"
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        app, build = row["dependency_paths"]
        assert app["cabal"]["unit_id"] == "codec-app" and build["cabal"]["unit_id"] == "codec-build"
        assert app["status"] == ("unknown" if mode == "patched" else "resolved")
        assert build["status"] == ("unknown" if mode == "isolated" else "resolved")
        assert build["cabal"]["roles"] == ([] if mode == "isolated" else ["setup", "tool"])
        assert app["cabal"]["roles"] == {"shared": ["library", "test"], "patched": []}.get(mode, ["library"])
        if mode == "approved":
            assert [step["unit_id"] for step in app["steps"]] == ["gateway-lib", "codec-app"]
            assert app["steps"][0]["cabal_edges"] == [
                {"kind": "library", "component": "exe:demo", "root_unit_id": _ROOT}]
            assert build["steps"][0]["cabal_edges"][0]["component"] == "setup"
        assert _ROOT in html and "codec-build" in html
        result, = read(report / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == [app, build]
        assert dependency_explain.packets(report, 1)[1]
        for number in range(2):
            output = tmp_path / str(number)
            assert watch.main([str(report), *argv[1:4], "-o", str(output)]) == 0
            assert read(output / "findings.json") == rows
            assert read(output / "summary.json")["projects"][0]["cabal_build"] == project["cabal_build"]
            report = output
        assert calls == project["packages"] * 3
    for root in (report, Path(argv[-1])):
        for file in root.rglob("*"):
            if file.is_file():
                data = file.read_bytes()
                assert b"sensitive" not in data and b"PrivateCodec" not in data
                assert not raw or (b"codec-app" not in data and _ROOT.encode() not in data)


def test_omitted_links_are_disclosed_in_html_and_retained_in_sbom(tmp_path):
    argv = _prepare(tmp_path)
    lock, receipt = Path(argv[0]) / "cabal-plan.json", Path(argv[5])
    plan, approval = read(lock), read(receipt)
    units = plan["install-plan"]
    root = next(row for row in units if row["id"] == _ROOT)
    for i in range(10):
        uid = f"worker-{i}"
        units.append(dict(root, id=uid, components={"exe:worker": {"depends": ["gateway-lib"]}}))
        approval["roots"].append(uid)
    write(lock, plan)
    write(receipt, dict(approval, plan_sha256=_sha(lock)))
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    row, = read(report / "findings.json")
    step = row["dependency_paths"][0]["steps"][0]
    assert step["omitted_cabal_edges"] == 3 and len(step["cabal_edges"]) == 8
    assert "3 additional component links omitted" in (report / "index.html").read_text(encoding="utf-8")
    assert b"worker-9" in (report / "project-0001/sbom.json").read_bytes()
    assert watch._load(report)[0]["findings"]


@pytest.mark.parametrize("case", ["digest", "missing", "tree", "schema", "empty", "roots", "extra", "url",
                                  "unknown", "overlap", "mixed", "compiler", "arch", "version", "os", "conflict"])
def test_invalid_or_mismatched_selection_fails_before_lookup(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    root, receipt = Path(argv[0]), Path(argv[5])
    lock = root / "cabal-plan.json"
    approval, plan = read(receipt), read(lock)
    if case == "digest":
        approval["plan_sha256"] = "0" * 64
    elif case == "missing":
        approval["packages"][1]["unit_id"] = "unapproved"
    elif case == "tree":
        approval["packages"][1]["sha256"] = "0" * 64
    elif case == "schema":
        approval["schema"] = True
    elif case == "empty":
        approval["packages"] = []
    elif case == "roots":
        approval["roots"] = ["base-4.19"]
    elif case == "unknown":
        approval["roots"] = ["unknown"]
    elif case == "extra":
        approval["edges"] = []
    elif case == "overlap":
        receipt = root / "approval.json"
        argv[5] = str(receipt)
    elif case == "mixed":
        write(root / "nested" / "renv.lock", {})
    else:
        if case == "url":
            plan["install-plan"][0]["pkg-src"]["repo"]["uri"] = "https://private.invalid"
        elif case == "conflict":
            plan["install-plan"][0]["pkg-src-sha256"] = approval["packages"][0]["sha256"] = "8" * 64
        else:
            plan[{"compiler": "compiler-id", "version": "cabal-version"}.get(case, case)] = "../private"
        write(lock, plan)
        approval["plan_sha256"] = _sha(lock)
    write(receipt, approval)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("input_name", ["cabal-plan.json", "approval.json"])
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


@pytest.mark.parametrize("case", ["roots", "build", "digest", "platform", "count", "graph", "link", "ref",
                                  "unit_id", "component", "source_sha256", "incoming", "complete", "row",
                                  "provider", "manifest", "authority", "role", "versions", "fix", "context",
                                  "aliases", "source", "duplicate", "severity", "unit", "parent"])
def test_recheck_refuses_contradictory_evidence(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    report = Path(argv[-1])
    path = report / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    if case == "roots":
        project["cabal_build"]["roots"] = ["app-1"]
    elif case == "platform":
        project["cabal_build"]["os"] = "darwin"
    elif case == "build":
        del project["cabal_build"]
    elif case == "digest":
        project["input_sha256"] = "a" * 64
    elif case == "graph":
        project["cabal_graph_sha256"] = "a" * 64
    elif case == "count":
        project["cabal_counts"]["tools"] = True
    elif case in ("link", "ref", "unit_id", "component", "source_sha256", "incoming"):
        def mutate(bom):
            part = bom["components"][0]
            if case == "link":
                bom["dependencies"].clear()
            elif case == "ref":
                part["bom-ref"] = "depreach:cabal:66"
            else:
                field, = [p for p in part["properties"] if p["name"] == "depreach:" + case]
                field["value"] = {"unit_id": "codec-build", "component": "exe:app",
                                  "source_sha256": "a" * 64, "incoming": "[]"}[case]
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
        elif case == "aliases":
            row["aliases"] = [row["cve"]]
        elif case == "source":
            row["source_records"][0]["package"] = {"purl": "pkg:hackage/Other@1.2.3"}
        elif case == "duplicate":
            row["source_records"].append(row["source_records"][0])
        elif case == "severity":
            row["severity"] = "CRITICAL"
        elif case == "fix":
            row["osv_fix_versions"] = ["1.2.4"]
        elif case == "unit":
            row["dependency_paths"][0]["cabal"]["unit_id"] = "codec-build"
        elif case == "context":
            row["dependency_paths"][1]["cabal"]["roles"] = ["library"]
        elif case == "parent":
            row["dependency_paths"][0]["steps"][0]["cabal_edges"][0]["root_unit_id"] = "app"
        else:
            row["dependency_paths"][0]["steps"] = []
        write(findings, [row])
        if case not in ("duplicate", "severity"):
            write(report / project["artifacts"] / "findings.json", [row])
        summary["findings_sha256"] = _sha(findings)
    write(path, summary)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert watch.main([str(report), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("extra", [["--omit-dev"], ["--cabal-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--renv-build", "other"], ["--julia-build", "other"]])
def test_approval_is_isolated(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
