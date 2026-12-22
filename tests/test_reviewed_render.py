"""Render captured JS call evidence without promoting it to a runtime verdict."""
import copy
import json

import pytest

from scripts import ci_html, html_report
from scripts.node_reviewed import load_reviewed, reviewed_paths
from scripts.npm_paths import instance_ref
from scripts.reachability_result import result
from scripts.sarif_report import vulns_to_sarif


PURL = "pkg:npm/leaf@1.0.0"
BRIDGE = "node_modules/bridge"
ACTIVE = BRIDGE + "/node_modules/leaf"
OTHER = "node_modules/other/node_modules/leaf"
ENTRY = "src/main.js"
SHA = "a" * 64


@pytest.fixture
def finding(tmp_path):
    """Run the real review join on a captured, synthetic two-step path to one of two copies."""
    row = {"package": "leaf", "installed_version": "1.0.0", "purl": PURL, "manifest": "package-lock.json",
           "cve": "TEST-123", "severity": "HIGH", "reachability": result("unsupported"),
           "component_refs": [instance_ref(OTHER), instance_ref(ACTIVE)]}
    inventory = {"input_sha256": SHA, "tree_complete": True, "instances": [
        {"location": location, "source_kind": "registry_tarball", "name": name,
         "version": "1.0.0", "purl": f"pkg:npm/{name}@1.0.0"}
        for location, name in [(BRIDGE, "bridge"), (OTHER, "leaf"), (ACTIVE, "leaf")]]}
    bridge = {"instance": BRIDGE, "relative_file": "index.cjs", "module_source_sha256": SHA, "symbol": "wrap@8"}
    leaf = {"instance": ACTIVE, "relative_file": "lib/parse.js", "module_source_sha256": SHA,
            "symbol": "api.parse@10", "purl": PURL, "qualified_name": "api.parse", "line": 2,
            "start_byte": 10, "end_byte": 40, "source_sha256": SHA}
    steps = [
        {"caller": {"instance": "", "relative_file": ENTRY, "symbol": "<module>", "module_source_sha256": SHA},
         "line": 1, "column": 4, "start_byte": 4, "end_byte": 8, "invocation_semantics": "direct_call",
         "target": {**bridge, "qualified_name": "wrap", "source_sha256": SHA, "line": 2,
                    "purl": "pkg:npm/bridge@1.0.0", "start_byte": 8, "end_byte": 45}},
        {"caller": bridge, "line": 3, "column": 4, "start_byte": 18, "end_byte": 34,
         "invocation_semantics": "direct_call", "target": leaf}]
    report = {"scope": "static_call_path_candidates", "status": "unsupported", "schema_version": 1,
              "inventory_sha256": SHA, "input_sha256": SHA, "target_is_runtime_proven": False,
              "requested": [ENTRY], "resolved": [ENTRY], "truncated": False, "reasons": [], "counts": {"paths": 1},
              "_verified_modules": {("", ENTRY): SHA, (BRIDGE, "index.cjs"): SHA, (ACTIVE, "lib/parse.js"): SHA},
              "paths": [{"entry": ENTRY, "steps": steps}]}
    catalog = tmp_path / "catalog.json"
    target = {key: leaf[key] for key in ("purl", "relative_file", "qualified_name", "start_byte",
                                        "source_sha256", "module_source_sha256")}
    catalog.write_text(json.dumps({"schema_version": 1, "targets": [{**target, "advisory": row["cve"]}],
                                  "review": {"basis": "Fixture", "references": ["https://example.test/fixture"]}}),
                       encoding="utf-8")
    evidence = reviewed_paths(row, inventory, report, load_reviewed(catalog))
    assert evidence["status"] == "reviewed_static_path" and len(evidence["witnesses"]) == 1, evidence["reasons"]
    assert evidence["reasons"] == ["reviewed_instance_path_unconfirmed"]
    return {**row, "reviewed_static_evidence": evidence}


def _render(root, row):
    original = copy.deepcopy(row)
    findings, sbom = root / "findings.json", root / "sbom.json"
    findings.write_text(json.dumps([row]), encoding="utf-8")
    sbom.write_text(json.dumps({"components": [{"purl": PURL, "name": "leaf", "version": "1.0.0",
                                               "bom-ref": ref} for ref in row["component_refs"]]}), encoding="utf-8")
    report = root / "report.html"
    html_report.generate_html_report("fixture", sbom, findings, report)
    summary = {"status": "observed", "coverage": "complete_for_inputs", "applied": [], "errors": [], "skipped": [],
               "policy": {"triggered": False, "fail_on": "never"}, "projects_scanned": 1,
               "versions_checked": 1, "findings": 1,
               "projects": [{"manifest": row["manifest"], "status": "scanned", "artifacts": "project-0001",
                             "update": "not_requested", "completeness": "complete"}]}
    ci_html.write_report(root, summary, [row])
    sarif, = vulns_to_sarif([row])["runs"][0]["results"]
    assert row == original
    return report.read_text(encoding="utf-8"), (root / "index.html").read_text(encoding="utf-8"), sarif


def _block(html):
    assert html.count('<details class="reviewed-static">') == 1
    block = html.split('<details class="reviewed-static">', 1)[1].split("</details>", 1)[0]
    assert "Runtime reachability and exploit conditions were not assessed." in block
    return block


@pytest.mark.parametrize("verdict", ["unknown", "unsupported"])
def test_reviewed_path_uses_only_witnessed_installation(tmp_path, finding, verdict):
    finding["reachability"] = result(verdict)
    standalone, ci, sarif = _render(tmp_path, finding)
    assert f'data-reachable="unknown" data-status="{verdict}"' in standalone
    assert "Reachable: 0" in standalone
    for html in (standalone, ci):
        body = _block(html)
        assert OTHER not in body and instance_ref(ACTIVE) in body
        assert body.index(ENTRY) < body.index(BRIDGE + "/index.cjs") < body.index(ACTIVE + "/lib/parse.js")
        assert "wrap@8" in body and "api.parse@10" in body and "reviewed instance path unconfirmed" in body
        assert "Additional recorded paths · 0" in body
    properties = sarif["properties"]
    evidence = properties["reviewedStaticEvidence"]
    assert evidence == finding["reviewed_static_evidence"]
    assert evidence["is_reachable"] is None and not evidence["conditions_evaluated"] and not evidence["runtime_proven"]
    assert properties["reachabilityStatus"] == verdict and properties["isReachable"] is None
    assert properties["reachability"] == finding["reachability"] and "codeFlows" not in sarif


@pytest.mark.parametrize("status", ["unknown", "unsupported"])
def test_review_limitations_do_not_relabel_verdict(tmp_path, finding, status):
    finding["reachability"] = result("no_path_found")
    finding["reviewed_static_evidence"].update(status=status, witnesses=[], reasons=["unconfirmed_instance"])
    standalone, ci, sarif = _render(tmp_path, finding)
    assert 'data-status="no_path_found"' in standalone
    for html in (standalone, ci):
        body = _block(html)
        assert f"Reviewed npm evidence · {status}" in body and "unconfirmed instance" in body
        assert "Reviewed target" not in body
    assert sarif["properties"]["isReachable"] is False
    assert sarif["properties"]["reviewedStaticEvidence"]["is_reachable"] is None and "codeFlows" not in sarif


def test_report_without_review_field_has_no_extra_evidence(tmp_path, finding):
    finding.pop("reviewed_static_evidence")
    standalone, ci, sarif = _render(tmp_path, finding)
    assert "Reviewed npm evidence" not in standalone + ci
    assert "reviewedStaticEvidence" not in sarif["properties"] and "codeFlows" not in sarif


def test_sarif_keeps_independent_call_paths_unchanged(tmp_path, finding):
    evidence = finding.pop("reviewed_static_evidence")
    finding["reachability"] = result("reachable", paths=[[{
        "symbol": "independent", "file": str(tmp_path / "independent.js"), "line": 2}]])
    original = vulns_to_sarif([finding])
    reviewed = vulns_to_sarif([{**finding, "reviewed_static_evidence": evidence}])
    entry, = reviewed["runs"][0]["results"]
    assert entry["codeFlows"] and entry["properties"].pop("reviewedStaticEvidence") == evidence
    assert reviewed == original


def test_untrusted_fields_are_escaped_and_only_one_chain_is_shown(tmp_path, finding):
    attack = '</code><img src=x onerror="bad()"><script>bad()</script>'
    evidence = finding["reviewed_static_evidence"]
    first, = evidence["witnesses"]
    second = {**first, "entry": "other-entry.js"}
    evidence["witnesses"].extend([second, second])
    first["entry"] = attack + "x" * 20000
    first["steps"][0]["target"]["relative_file"] = attack
    first["steps"][-1]["target"]["symbol"] = attack
    evidence["reasons"] = [attack] * 100
    standalone, ci, sarif = _render(tmp_path, finding)
    for html in (standalone, ci):
        body = _block(html)
        assert "<img src=x" not in html and "<script>bad()" not in html
        assert body.count("&lt;img src=x") == 11 and len(body) < 4000
        assert "other-entry.js" not in body and "Additional recorded paths · 2" in body
    assert len(sarif["properties"]["reviewedStaticEvidence"]["witnesses"]) == 3


@pytest.mark.parametrize("invalid", ["instance", "location", "depth", "empty"])
def test_inconsistent_or_unbounded_witness_is_not_shown_as_a_chain(tmp_path, finding, invalid):
    witness, = finding["reviewed_static_evidence"]["witnesses"]
    if invalid == "instance":
        witness["component_ref"] = instance_ref(OTHER)
    elif invalid == "location":
        witness["steps"][-1]["target"]["instance"] = OTHER
    elif invalid == "depth":
        witness["steps"] *= 100
    else:
        witness["steps"] = []
    standalone, ci, sarif = _render(tmp_path, finding)
    assert "Reviewed target" not in _block(standalone) + _block(ci)
    assert sarif["properties"]["isReachable"] is None and "codeFlows" not in sarif
