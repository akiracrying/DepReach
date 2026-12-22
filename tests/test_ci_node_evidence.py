"""Bind a synthetic reviewed target through a real archive, resolver, CLI and exports."""
import hashlib
import json
from pathlib import Path

import pytest

from scripts import ci, npm_inventory
from tests.test_ci import advisory, write, read
from tests.test_node_reviewed import catalog, target, MODULE
from tests.test_npm_sources import archive, sri


@pytest.fixture
def project(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution is permitted")

    monkeypatch.setattr("requests.get", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "source"
    manifest = {"name": "app", "dependencies": {"inner": "1.2.3"}}
    write(root / "package.json", manifest)
    raw = archive("inner", "1.2.3", {"package/index.js": MODULE.encode()})
    url = "https://registry.npmjs.org/inner/-/inner-1.2.3.tgz"
    pkg = {"version": "1.2.3", "resolved": url, "integrity": sri(raw)}
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": manifest, "node_modules/inner": pkg}})
    (root / "main.cjs").write_text("const lib = require('inner'); lib.run('privateSourceValue');", encoding="utf-8")
    cache = tmp_path / "trusted-cache"
    cache.mkdir()
    key = hashlib.sha256(json.dumps(["pkg:npm/inner@1.2.3", url, sri(raw)]).encode()).hexdigest()
    (cache / (key + ".tgz")).write_bytes(raw)
    write(tmp_path / "advisories.json", [advisory("npm", "inner")])
    write(tmp_path / "targets.json", catalog())
    return root


def run(root, *opts, name="report", evidence=True):
    out = root.parent / name
    review = ["--npm-reviewed-targets", str(root.parent / "targets.json"), "--npm-entry-file", "main.cjs",
              "--npm-archive-cache", str(root.parent / "trusted-cache")] if evidence else []
    code = ci.main([str(root), "--offline", "--advisories", str(root.parent / "advisories.json"),
                    "--fail-on", "any", "-o", str(out), *review, *opts])
    assert code == 1, read(out / "summary.json")
    for path in out.rglob("*"):
        if path.is_file():
            assert b"privateSourceValue" not in path.read_bytes() and b"privateArgument" not in path.read_bytes()
            assert b"_verified_modules" not in path.read_bytes()
    result = read(out / "findings.json")[0]
    assert result["reachability"]["status"] == "unsupported" and result["reachability"]["is_reachable"] is None
    return result, out


def test_fresh_archives_bind_static_evidence_without_changing_policy(project):
    old, _ = run(project, name="ordinary", evidence=False)
    finding, out = run(project)
    evidence = finding.pop("reviewed_static_evidence")
    assert evidence["status"] == "reviewed_static_path", (evidence, read(out / "summary.json"))
    assert old == finding and not evidence["runtime_proven"] and not evidence["conditions_evaluated"]
    witness, = evidence["witnesses"]
    assert witness["advisory"] == "TEST-1"
    assert witness["entry"] == "main.cjs" and witness["steps"][-1]["target"]["qualified_name"] == "run"
    assert witness["component_ref"] == finding["component_refs"][0]
    result = read(out / "results.sarif")["runs"][0]["results"][0]
    assert "codeFlows" not in result and result["properties"]["reviewedStaticEvidence"] == evidence
    assert "inner" in (out / "index.html").read_text(encoding="utf-8")
    summary = read(out / "summary.json")
    assert summary["projects"][0]["static_evidence"]["counts"] == {"reviewed_static_path": 1}


@pytest.mark.parametrize("case", ["missing", "corrupt", "module", "hash", "uninvoked", "stale"])
def test_failed_capture_preserves_published_match_but_never_invents_a_path(project, case, monkeypatch):
    cached = next((project.parent / "trusted-cache").glob("*.tgz"))
    if case == "missing":
        cached.rename(cached.with_suffix(".missing"))
    elif case == "corrupt":
        cached.write_bytes(b"corrupt")
    elif case == "module":
        write(project.parent / "targets.json", catalog(target(module_source_sha256="b" * 64)))
    elif case == "hash":
        write(project.parent / "targets.json", catalog(target(source_sha256="a" * 64)))
    elif case == "uninvoked":
        (project / "main.cjs").write_text("const lib = require('inner'); function unused(){lib.run();}")
    else:
        from scripts import npm_sources
        fresh = npm_sources.prepare_npm_sources

        def changed(*args, **kw):
            result = fresh(*args, **kw)
            (Path(result["sources"][0]["source"]) / "extra.js").write_text("// changed after verification")
            return result
        monkeypatch.setattr(npm_sources, "prepare_npm_sources", changed)
    finding, out = run(project)
    evidence = finding["reviewed_static_evidence"]
    assert evidence["status"] == "unknown" and not evidence["witnesses"] and evidence["reasons"]
    assert finding["purl"] == "pkg:npm/inner@1.2.3"
    if case in {"missing", "corrupt", "stale"}:
        assert read(out / "summary.json")["coverage"] == "partial"


def test_invalid_catalog_rejected_before_provider_or_project_execution(project, monkeypatch):
    write(project.parent / "targets.json", {"invalid": "private-token"})
    out = project.parent / "report"
    monkeypatch.setattr(ci, "Advisories", lambda *a, **kw: pytest.fail("Unexpected data query"))
    assert ci.main([str(project), "--npm-reviewed-targets", str(project.parent / "targets.json"),
                    "--npm-entry-file", "main.cjs", "--npm-archive-cache", str(project.parent / "trusted-cache"),
                    "-o", str(out)]) == 4
    stats = read(out / "summary.json")
    assert stats["errors"][0]["stage"] == "reviewed_targets" and "private-token" not in str(stats)


def test_local_inventory_command_uses_same_binding(tmp_path, project, monkeypatch):
    out = tmp_path / "review"
    def query(*args, **kwargs):
        return [{"purl": "pkg:npm/inner@1.2.3", "component_refs": ["npm-instance:node_modules/inner"],
                 "cve": "TEST-1", "installed_version": "1.2.3", "package": "inner", "severity": "HIGH"}]
    monkeypatch.setattr("scripts.composition_analysis.check_vulnerabilities_from_sbom", query)
    assert npm_inventory.main(["--input", str(project), "--output", str(out), "--scan",
                               "--reviewed-targets", str(tmp_path / "targets.json"), "--entry-file", "main.cjs",
                               "--cache-only", "--source-cache", str(tmp_path / "trusted-cache")]) == 3
    finding = read(out / "vulnerabilities.json")[0]
    assert finding["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    assert finding["reachability"]["is_reachable"] is None
