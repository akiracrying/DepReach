"""Queue unresolved call reviews without inferring a target, entry or witnessed path."""
from collections import Counter, deque
from heapq import nsmallest
import re

from packageurl import PackageURL

from scripts import shadow_build, shadow_candidates
from scripts.osv import package_key
from scripts.reach_explain import _check


# Match exact row codes for the current adapter. A code known only to a
# different language still contributes to the count but cannot create a flag.
_DISPATCH = {
    "python": {"dynamic_call"},
    "go": {"indirect_call", "interface_dispatch", "reflection"},
    "jvm": {"clojure_var_dispatch", "groovy_dynamic_dispatch", "interface_dispatch", "invokedynamic",
            "reflection", "special_dispatch", "virtual_dispatch"},
    "dotnet": {"indirect_call", "interface_dispatch", "reflection", "virtual_dispatch"},
    "rust": {"rust_async_dispatch", "rust_indirect_call", "rust_unresolved_dispatch"},
    "php": {"php_dynamic_call", "php_unresolved_dispatch"},
    "ruby": {"ruby_dynamic_call", "ruby_implicit_dispatch", "ruby_unresolved_dispatch"},
    "dart": {"dart_dynamic_dispatch"},
    "swift": {"swift_dynamic_dispatch", "swift_indirect_call"},
    "erlang": {"dynamic_apply", "dynamic_fun"},
    "elixir": {"dynamic_apply", "dynamic_fun", "protocol_dispatch"},
    "gleam": {"dynamic_apply", "dynamic_fun"},
    "deno": {"dynamic_import", "dynamic_dispatch"},
    "r": {"dynamic_dispatch"},
    "julia": {"dynamic_call", "uncertain_dispatch"},
    "haskell": {"higher_order"},
    "ocaml": {"higher_order"},
    "cpp": {"cpp_indirect_call"},
}
_BOUNDED = {
    **dict.fromkeys(shadow_build._PROFILES, {"call_depth_limit", "call_edge_limit", "call_node_limit"}),
    "python": {"call_limit", "import_depth_limit", "input_limit", "path_depth_limit", "source_limit",
               "syntax_tree_limit", "reviewed_project_limit", "reviewed_scan_evidence_limit"},
    "javascript": {"reviewed_evidence_limit", "reviewed_scan_evidence_limit"},
    "typescript": {"reviewed_evidence_limit", "reviewed_scan_evidence_limit"},
}
_NODE_IDENTITY = {
    "ambiguous_reviewed_advisory", "component_ref_mismatch", "instance_identity_unverified", "instance_missing",
    "instance_purl_mismatch", "invalid_function_identity", "module_capture_mismatch", "verified_capture_unavailable",
}
_IDENTITY = {
    "python": {"ambiguous_reviewed_advisory", "invalid_wheel_identity", "reviewed_python_incomplete_wheel_set",
               "reviewed_python_module_mismatch", "reviewed_python_wheel_unverified"},
    "javascript": _NODE_IDENTITY,
    "typescript": _NODE_IDENTITY,
    "erlang": {"unreviewed_instances"},
    "elixir": {"unreviewed_instances"},
    "gleam": {"unapproved_dependency_call", "unreviewed_instances"},
    "deno": {"unverified_dependency", "unreviewed_instances", "missing_export", "shadowed_binding"},
    "r": {"unverified_dependency"},
    "julia": {"unverified_dependency"},
    "haskell": {"unreviewed_instances", "unverified_dependency"},
    "ocaml": {"unverified_dependency"},
    "cpp": {"cpp_signature_mismatch", "cpp_unresolved_symbol", "cpp_unverified_dependency"},
}
_EXCLUDED = {"reachable": "witnessed", "reviewed_static_path": "witnessed",
             "no_path_found": "no_path_found", "unsupported": "unsupported"}
_NO_TARGET = "no_reviewed_target_for_advisory_version"
_UNSUPPORTED = {_NO_TARGET, "reviewed_catalog_or_package_unsupported",
                *(f"no_reviewed_{name}_target" for name in shadow_build._PROFILES)}


def _static_language(project):
    gaps = project["inventory_reasons"]
    _check(gaps == sorted(set(gaps)))
    if project["provider"] != "npm":
        _check(project["completeness"] == "partial" and "transitive_closure_not_established" in gaps)
        return "python"
    _check(project["completeness"] == ("partial" if gaps else "complete"))
    stats = project["static_evidence"]
    if "parser_versions" in stats:
        parsers = stats["parser_versions"]
        _check(parsers.keys() == {"tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript"}
               and all(re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,127}", value) for value in parsers.values()))
    return "typescript" if "typescript_profile" in stats else "javascript"


def _static_review(row, review, language):
    npm = language != "python"
    pkg = PackageURL.from_string(row["purl"])
    _check(pkg.type == ("npm" if npm else "pypi") and row["package"] == package_key(pkg)[1]
           and row["installed_version"] == pkg.version)
    if review["status"] == "unsupported":
        _check(review["reasons"] == [_NO_TARGET] or
               (npm and review["reasons"] == ["reviewed_catalog_or_package_unsupported"]))
        return
    # Apply the same alias and installation checks as ordinary ranking. A
    # verified version and identifier cannot simultaneously be mismatched.
    shadow_candidates._targets(row, None, npm)
    _check(_UNSUPPORTED.isdisjoint(review["reasons"])
           and {"advisory_identity_invalid", "finding_version_mismatch"}.isdisjoint(review["reasons"]))


def _priority(item):
    features = item["features"]
    return (not features["identity"], not features["bounded"], not features["dispatch"],
            not features["partial"], -features["instances"], -features["limitations"],
            item.get("run_index", 0), item["project_index"], item["finding_index"])


def _eligible(summary, rows, digest, build, omitted):
    records = iter(rows)
    for number, project in enumerate(summary["projects"], 1):
        language = _static_language(project) if "static_evidence" in project else build
        if language and not project["lookup_issues"]:
            _check(project["versions_checked"] == len(project["packages"]))
        for index in range(1, project["findings"] + 1):
            row = next(records)
            if not language:
                omitted["inventory_only"] += 1
                continue
            review = row[build + "_call_evidence" if build else "reviewed_static_evidence"]
            status = review["status"]
            if not build:
                _static_review(row, review, language)
            if status != "unknown":
                omitted[_EXCLUDED[status]] += 1
                continue
            reasons = set(review["reasons"])
            _check(reasons and review["is_reachable"] is None and not review["witnesses"])
            features = {
                "language": language, "instances": min(100, len(row["component_refs"])),
                "limitations": min(100, len(reasons)), "dispatch": not reasons.isdisjoint(_DISPATCH.get(language, ())),
                "bounded": not reasons.isdisjoint(_BOUNDED[language]),
                "identity": not reasons.isdisjoint(_IDENTITY.get(language, ())),
                "partial": project["completeness"] != "complete" or bool(project["lookup_issues"]),
            }
            # The summary binds the full findings, including each installation
            # and the original evidence. Only a local digest leaves this reader.
            binding = shadow_candidates._digest([digest, number, index, row["fingerprint"], review])
            yield {"project_index": number, "finding_index": index, "binding_sha256": binding,
                   "features": features}


def _pool(records, limit):
    summary, rows, digest, boms = records
    _check(re.fullmatch(r"[1-9]\.[0-9]{1,2}(?:\.[0-9]{1,3})?", summary["python_version"]))
    build = shadow_build.validate(summary, rows, boms)
    if not build:
        shadow_build.validate_policy(summary, rows)
    omitted = Counter()
    # Inspect the full run. A later finding can displace an earlier one.
    best = nsmallest(limit, _eligible(summary, rows, digest, build, omitted), key=_priority)
    risk = summary.get("risk", {})
    run = {"scan_exit_code": summary["exit_code"], "policy": summary["policy"].copy(),
           "kev_triggered": risk["triggered"] if risk.get("fail_on_kev") else None,
           "findings": len(rows), "unresolved": len(rows) - sum(omitted.values()),
           "candidates": 0, "omitted": dict(omitted)}
    return run, deque(best)


def collect(roots, limit):
    """Take one finding per run per round, then apply the same priority across the selected set."""
    pools, evidence = shadow_candidates.validated_batch(roots, limit, minimum=1, projector=_pool)
    runs, selected, omitted = [], [], Counter()
    for index, (run, _) in enumerate(pools, 1):
        run["run_index"] = index
        runs.append(run)
    while len(selected) < limit and any(queue for _, queue in pools):
        for run, queue in pools:
            if queue:
                selected.append(dict(queue.popleft(), run_index=run["run_index"]))
                run["candidates"] += 1
                if len(selected) == limit:
                    break
    for run in runs:
        if skipped := run["unresolved"] - run["candidates"]:
            run["omitted"]["limit"] = skipped
        omitted.update(run["omitted"])
    return runs, sorted(selected, key=_priority), dict(omitted), evidence
