"""Bind reviewed JS call witnesses to in-memory analysis of verified archive bytes."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile

from scripts.node_reviewed import reviewed_paths


def bind_capture(report, inventory, sources, analysis):
    """Only invoked by the analyzer in the same process, before any report is read back."""
    digest = inventory["input_sha256"]
    if (sources["inventory_sha256"] != digest or analysis["input_sha256"] != report.get("input_sha256")
            or any(not row["location"] for row in sources["sources"])):
        raise ValueError("Unrelated JS capture")
    captured = {row["instance"]: row["sha256"] for row in analysis["source_captures"]}
    instances = {item["location"]: item for item in inventory["instances"]}
    trusted = {""}
    for record in sources["sources"]:
        location = record["location"]
        item = instances[location]
        if (record.get("provenance") == "npm_lockfile_verified_tarball"
                and record.get("purl") == item.get("purl")
                and record.get("integrity_algorithm") in ("sha256", "sha384", "sha512")
                and record.get("integrity") == item.get("integrity")
                and record.get("resolved") == item.get("resolved")
                and record.get("archive_sha256") and record.get("capture_sha256")
                and record["capture_sha256"] == captured.get(location)):
            trusted.add(location)
    if set(captured) - trusted or analysis.get("manifest_warnings"):
        # A re-exporting intermediary might not itself appear as a call target.
        # A changed intermediate module invalidates the entire binding chain.
        trusted.clear()
        report["reasons"] = sorted(set(report["reasons"]) | {"unverified_module_capture"})
    report["inventory_sha256"] = digest
    report["_verified_modules"] = {
        (module["instance"], module["relative_file"]): module["source_sha256"]
        for module in analysis["modules"] if module["instance"] in trusted and module["parse_complete"]
    }
    if analysis.get("typescript_profile") == "node24-strip":
        report["_verified_typescript"] = frozenset(
            name for name in analysis["typescript_modules"] if ("", name) in report["_verified_modules"]
        )


def attach(findings, inventory, report, catalog, *, typescript=None):
    """Keep the original advisory verdict and policy independent of source witnesses."""
    counts = Counter()
    budget = 4 * 1024 * 1024
    for row in findings:
        evidence = reviewed_paths(row, inventory, report, catalog)
        if typescript:
            evidence["typescript_profile"] = typescript
        size = len(json.dumps(evidence))
        if size > budget:
            evidence.update(witnesses=[], status="unknown", reasons=["reviewed_scan_evidence_limit"])
        else:
            budget -= size
        row["reviewed_static_evidence"] = evidence
        counts[evidence["status"]] += 1
    return dict(counts)


def review_ci(findings, inventory, catalog, entries, cache, exclude_root, *, typescript=None):
    """Use a private throwaway source directory. Never fetch, install or retain archives in CI."""
    from scripts.node_imports import audit_node_imports
    from scripts.npm_sources import prepare_npm_sources

    report = {}
    stats = {"catalog_sha256": catalog.sha256, "entries": entries, "scope": "reviewed_js_static_paths",
             "runtime_proven": False, "status": "not_applicable", "reasons": []}
    if typescript:
        stats.update(typescript_profile=typescript, typescript_modules=0)
    candidates = {t.purl for t in catalog.targets}
    if not any(row["purl"] in candidates for row in findings):
        stats["counts"] = attach(findings, inventory, report, catalog, typescript=typescript)
        return stats
    if len(inventory["instances"]) > 256:
        stats.update(status="incomplete", reasons=["reviewed_instance_limit"])
    elif any(i["source_kind"] != "registry_tarball" for i in inventory["instances"]):
        stats.update(status="incomplete", reasons=["reviewed_source_kind_unsupported"])
    else:
        try:
            with tempfile.TemporaryDirectory(prefix="dr-js-") as directory:
                temp = Path(directory)
                if temp.resolve().is_relative_to(Path(inventory["root"]).resolve()):
                    raise ValueError("Unsafe temporary directory")
                inv = {**inventory, "scan_output_root": str(exclude_root)}
                sources = prepare_npm_sources(inv, temp / "sources", archive_cache=cache, jobs=1,
                                              offline=True, bind_sources=True)
                reasons = {issue["reason"] for issue in sources["issues"]}
                if sources["complete"]:
                    result = audit_node_imports(inv, sources, temp / "audit", entry_files=entries,
                                                capture_entrypoints=report, typescript=typescript)
                    if typescript:
                        verified = report["_verified_typescript"]
                        stats["typescript_modules"] = len(verified)
                        if set(entries) - verified:
                            reasons.add("typescript_entry_unconfirmed")
                    stats.update(input_sha256=result["input_sha256"], parser_versions=result["parser_versions"])
                    reasons.update(report["reasons"])
                    stats["entrypoint_candidates"] = len(report["paths"])
                    with_bytes = sorted((s["location"], s["archive_sha256"]) for s in sources["sources"])
                    stats["archives_sha256"] = hashlib.sha256(json.dumps(with_bytes).encode()).hexdigest()
                else:
                    reasons.add("verified_sources_incomplete")
                stats.update(status="incomplete" if reasons else "analyzed", reasons=sorted(reasons))
        except (ValueError, KeyError, TypeError, ImportError, OSError, RuntimeError, RecursionError):
            report = {}
            stats.update(status="incomplete", reasons=["static_analysis_unavailable"])
    stats["counts"] = attach(findings, inventory, report, catalog, typescript=typescript)
    return stats
