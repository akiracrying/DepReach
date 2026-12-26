"""Attribute V8 function counts only to exact, reviewed instances in this scan."""
from collections import Counter
import hashlib
import json

from scripts.discovery import NPM, check_path, declaration_bytes
from scripts.npm_paths import instance_ref


_SCOPE = "node_v8_function_ranges"
_MAX_EVIDENCE = 4 * 1024 * 1024


def _matches_installation(root, inventory):
    """Match the declarations as bytes. Never resolve a package from the supplied tree."""
    try:
        lock = inventory["lockfile"]
        if lock not in NPM:
            return False
        for name in NPM - {lock}:
            try:
                (root / name).lstat()
            except FileNotFoundError:
                continue
            return False
        for filename, field in ((lock, "lock_sha256"), ("package.json", "manifest_sha256")):
            path = root / filename
            check_path(path)
            before = path.lstat()
            if before.st_nlink != 1:
                return False
            digest = hashlib.sha256(declaration_bytes(path, 32 * 1024 * 1024)).hexdigest()
            after = path.lstat()
            if (digest != inventory[field] or before.st_ino != after.st_ino or after.st_nlink != 1
                    or before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size):
                return False
    except (OSError, ValueError, KeyError):
        return False
    return True


def _instance(ref, target, coverage, matched):
    result = {"component_ref": ref, "status": "unknown", "qualified_name": None, "count": None}
    if target is None:
        return {**result, "reason": "reviewed_instance_path_unconfirmed"}
    result.update({k: target[k] for k in ("qualified_name", "relative_file", "source_sha256",
                                           "module_source_sha256", "start_byte", "end_byte")})
    if not matched:
        return {**result, "reason": "installation_inputs_mismatch"}
    count, reason = coverage.observe(target)
    if reason is not None or type(count) is not int or count < 0:
        return {**result, "reason": reason or "function_count_unknown"}
    return {**result, "status": "function_count_reported" if count else "not_observed",
            "count": count, "reason": None}


def _evaluate(row, coverage, matched):
    evidence = row["reviewed_static_evidence"]
    if evidence["status"] == "unsupported":
        return "unsupported", [], "no_reviewed_target"
    refs = set(row["component_refs"])
    if not refs or len(refs) > 256:
        return "unknown", [], "instance_limit"
    instances, witnessed = [], set()
    if evidence["status"] == "reviewed_static_path":
        for path in evidence["witnesses"]:
            target = path["steps"][-1]["target"]
            ref = instance_ref(target["instance"])
            if (ref not in refs or ref != path["component_ref"] or ref != target["instance_ref"]
                    or row["purl"] != target["purl"]):
                return "unknown", [], "instance_mismatch"
            identity = ref, target["relative_file"], target["start_byte"], target["end_byte"]
            if identity not in witnessed:
                witnessed.add(identity)
                instances.append(_instance(ref, target, coverage, matched))
    for ref in sorted(refs - {item["component_ref"] for item in instances}):
        instances.append(_instance(ref, None, coverage, matched))
    if any(item["status"] == "function_count_reported" for item in instances):
        return "function_count_reported", instances, None
    if all(item["status"] == "not_observed" for item in instances) and not evidence["reasons"]:
        return "not_observed", instances, None
    reason = next((item["reason"] for item in instances if item["reason"]), "incomplete_reviewed_paths")
    return "unknown", instances, reason


def correlate(rows, inventory, catalog, coverage, root):
    """Keep test counts separate from reachability, policy and the reviewed static path."""
    matched = _matches_installation(root.absolute(), inventory)
    fields = {"scope": _SCOPE, "report_sha256": coverage.sha256, "catalog_sha256": catalog.sha256,
              "installation_matches_inputs": matched, "build_identity_verified": False,
              "conditions_evaluated": False, "runtime_proven": False, "is_reachable": None}
    remaining, counts, targets = _MAX_EVIDENCE, Counter(), Counter()
    for row in rows:
        status, instances, reason = "unknown", [], "test_evidence_limit"
        if remaining > 0:
            evidence = _evaluate(row, coverage, matched)
            remaining -= len(json.dumps(evidence[1]))
            if remaining >= 0:
                status, instances, reason = evidence
        row["test_evidence"] = {**fields, "status": status, "reason": reason, "instances": instances}
        counts[status] += 1
        targets.update(item["status"] for item in instances)
    incomplete = targets["unknown"] or counts["unsupported"] or counts["unknown"]
    state = "incomplete" if incomplete else "analyzed"
    return {**fields, "counts": dict(counts), "target_counts": dict(targets),
            "status": state if rows else "not_applicable"}
