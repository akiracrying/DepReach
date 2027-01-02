"""Replay a fresh, host-attested scan of the single adapted requirements project."""
from datetime import datetime, timezone
import json
import re

from scripts import ci, python_fix, repair_adaptation_checks, repair_rank, watch
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


_ENV = ("include_dev", "python_version", "target_os", "target_cpu", "node_version", "libc")


def _same(actual, expected):
    _require(repair_rank._digest(actual) == repair_rank._digest(expected))


def _inventory(root, run, summary, read, releases):
    project, = summary["projects"]
    path = root / "requirements.txt"
    _require(ci.discover(root) == ([path], []))
    _require(project["manifest"] == path.name and project["provider"] == "pinned_requirements"
             and project["artifacts"] == "project-0001" and project["status"] == "scanned"
             and not project["lookup_issues"] and summary["include_dev"] is True)
    bom, inventory, paths, _ = ci.load_inventory(
        path, pin_lookup=releases.graph_lookup, **{k: summary[k] for k in _ENV})
    directory = run / project["artifacts"]
    _same(read(directory / "inventory.json")[0], inventory)
    _same(read(directory / "sbom.json")[0], bom)
    _require(inventory["input_sha256"] == project["input_sha256"]
             and inventory["completeness"] == project["completeness"] == "partial"
             and inventory["reasons"] == project["inventory_reasons"] == ["transitive_closure_not_established"])
    if "pin_graph" in inventory:
        _require(inventory["pin_graph"]["status"] == "resolved")
        _same(project["pin_graph"], inventory["pin_graph"])
    return bom, inventory, paths


def _replay(*, checks, report, advisories, releases, run_id, receipt, receipt_sha256):
    return _scan_replay(False, None, checks=checks, report=report, advisories=advisories, releases=releases,
                        run_id=run_id, receipt=receipt, receipt_sha256=receipt_sha256)


def _scan_replay(keyword, installed, /, *, checks, report, advisories, releases, run_id, receipt, receipt_sha256):
    host = _authenticated((receipt, receipt_sha256))
    _require(type(run_id) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", run_id))
    inputs = checks["inputs"]
    root, prior, folder, report = (_root(_local(p)) for p in (
        inputs["root"], inputs["run"], checks["destination"], report))
    locations = [p.resolve() for p in (root, prior, folder, report)]
    for i, path in enumerate(locations):
        _require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in locations[:i]))
    db, metadata = _local(advisories), _local(releases)
    _require(all(not path.resolve().is_relative_to(p) for path in (db, metadata) for p in locations))
    _require(repair_adaptation_checks._compare(keyword, **checks) == "recommend_human_review_and_fresh_rescan")
    read = repair_rank._Reader(repair_rank._MAX_RUN)
    review, review_pin = read(folder / "review.json")
    original, old_pin = read(prior / "summary.json")
    summary, pin = read(report / "summary.json")
    _require(review["evidence"]["summary_sha256"] == old_pin)
    schema = "depreach.keyword-rescan.v1" if keyword else "depreach.adaptation-rescan.v1"
    extra = {}
    if keyword:
        extra["installed_sha256"] = None
        if installed is not None:
            record = _authenticated(installed)
            extra["installed_sha256"] = installed[1]
            _same(record, dict(schema="depreach.keyword-installed.v1", run_id=run_id,
                               build_sha256=checks["adapted_build_sha256"], snapshot_sha256=review["adapted_sha256"],
                               packages=summary["projects"][0]["packages"]))
    _same(host, dict(schema=schema, **extra, attempt_id=checks["attempt_id"], run_id=run_id,
                     scanned_on=datetime.now(timezone.utc).date().isoformat(), review_sha256=review_pin,
                     snapshot_sha256=review["adapted_sha256"], build_sha256=checks["adapted_build_sha256"],
                     environment_sha256=checks["environment_sha256"], summary_sha256=pin))
    watch._load(report, read=read)
    _require(original["policy"]["require_complete"] is False)
    _same([summary[k] for k in _ENV], [original[k] for k in _ENV])
    provider = ci.Advisories(snapshot=db, offline=True)
    source = ci.Releases(snapshot=metadata)
    for scan in (original, summary):
        _same(scan["advisories"], provider.info)
        _same(scan["releases"]["pypi"], source.info)
    old, old_inventory, old_paths = _inventory(root, prior, original, read, source)
    bom, inventory, paths = _inventory(folder / "candidate", report, summary, read, source)
    _same(old_inventory["environment"], inventory["environment"])
    rows, prior_checked, prior_gaps = ci._matches(old, old_paths, provider, "requirements.txt")
    _require(not prior_gaps and prior_checked == len(old["components"]))
    _same(rows, read(prior / "findings.json")[0])
    proposed = read(prior / "project-0001/proposed-sbom.json")[0]
    _transition(old, proposed, bom, review["evidence"], rows)
    findings, checked, gaps = ci._matches(bom, paths, provider, "requirements.txt")
    project, = summary["projects"]
    _require(not gaps and not findings and checked == len(bom["components"]) == project["versions_checked"]
             and project["update"] == "no_changes" and summary["versions_checked"] == checked)
    # Rebuild the supported observation, including exact JSON types. Additional
    # CI modes require their own replay and cannot be inferred from exit status.
    expected = dict(manifest="requirements.txt", artifacts="project-0001", status="scanned",
                    sbom_sha256=read(report / "project-0001/sbom.json")[1],
                    open_risks_sha256=read(report / "project-0001/open-risks.json")[1],
                    provider="pinned_requirements", input_sha256=inventory["input_sha256"],
                    manifest_sha256=inventory.get("manifest_sha256"), completeness="partial",
                    inventory_reasons=inventory["reasons"], instances=len(bom["components"]),
                    versions_checked=checked, packages=sorted({c["purl"] for c in bom["components"]}),
                    lookup_issues=[], findings=0, update="no_changes")
    if "pin_graph" in inventory:
        expected["pin_graph"] = inventory["pin_graph"]
    _same(summary, dict(format="depreach.ci", schema_version=1, projects=[expected], skipped=[], errors=[],
                        applied=[], scope="declarative_inventory", excluded_directories=sorted(ci.EXCLUDED),
                        advisories=provider.info, releases=dict(pypi=source.info, npm=ci.NpmReleases().info),
                        findings_sha256=read(report / "findings.json")[1], projects_scanned=1,
                        versions_checked=checked, findings=0, coverage="partial", status="observed", exit_code=0,
                        policy=dict(fail_on="any", require_complete=False, new_only=False, triggered=False),
                        **{k: original[k] for k in _ENV}))
    raw = _read(folder / "candidate/requirements.txt", 1 << 20)
    _require(_digest(raw) == inventory["input_sha256"])
    plan = ci.build_plan(findings, raw)
    updated, proposal = python_fix.propose_updates(raw, plan, lookup_release=source.lookup,
                                                   lookup_findings=provider.checked,
                                                   python_version=summary["python_version"])
    _require(updated == raw and proposal["status"] == "no_changes")
    proposal.update(project_tests="not_run", apply_eligible=False, before_sha256=_digest(raw),
                    after_sha256=_digest(updated))
    for name, record in (("plan.json", plan), ("proposal.json", proposal)):
        saved, digest = read(report / "project-0001" / name)
        _same(saved, record)
        encoded = json.dumps(record, indent=2, ensure_ascii=False).encode()
        _require(digest in {_digest(encoded), _digest(encoded.replace(b"\n", b"\r\n"))})
    for file in ("findings.json", "project-0001/findings.json", "project-0001/open-risks.json"):
        _require(read(report / file)[0] == [])
    _require(_digest(_read(db, 8 << 20)) == provider.info["sha256"]
             and _digest(_read(metadata, 8 << 20)) == source.info["sha256"])
    read.confirm()
    _require(repair_adaptation_checks._compare(keyword, **checks) == "recommend_human_review_and_fresh_rescan")
    read.confirm()
    _require(_digest(_read(report / "summary.json", 16 << 20)) == pin)
    _require(_digest(_read(folder / "review.json", 16384)) == review_pin)
    return host, review


def eligible(**inputs):
    """Allow review only. The original risk remains open."""
    try:
        _replay(**inputs)
        return True
    except Exception:
        return False


def _transition(old, proposed, current, evidence, rows):
    from collections import Counter
    from packageurl import PackageURL

    start, target = evidence["purl"], evidence["target_purl"]
    name = PackageURL.from_string(start).name
    _same(current, proposed)
    original = Counter(c["purl"] for c in old["components"])
    affected = {c["bom-ref"] for c in old["components"] if c["purl"] == start}
    _require(original[start] == len(affected) > 0 and rows)
    _require(all(r["purl"] == start and set(r["component_refs"]) == affected for r in rows))
    original[target] += original.pop(start)
    _require(Counter(c["purl"] for c in current["components"]) == original)
    for c in current["components"]:
        package = PackageURL.from_string(c["purl"])
        if package.name == name:
            _require(c["purl"] == target and c["name"] == name and c["version"] == package.version)
    _require(len({c["bom-ref"] for c in current["components"]}) == len(current["components"]))
    def edges(bom):
        refs = {c["bom-ref"]: c["purl"] for c in bom["components"]}
        refs["depreach:root"] = "depreach:root"

        def normalized(ref):
            _require(ref in refs)
            return target if refs[ref] == start else refs[ref]

        return Counter((normalized(edge["ref"]), tuple(sorted(map(normalized, edge["dependsOn"]))))
                       for edge in bom["dependencies"])

    _require(edges(old) == edges(current))
