"""Join explicit reviewed npm targets to fresh static witnesses, never verdicts.

The caller supplies the trusted catalog and the in-memory capture of this run.
No module, registry path or reference in a record is opened here.
"""
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re

from packageurl import PackageURL

from scripts.node_entrypoints import MAX_DEPTH, MAX_ENTRIES, MAX_PATHS
from scripts.node_resolution import MAX_SOURCE_FILE_BYTES
from scripts.npm_inventory import VERSION
from scripts.npm_paths import instance_ref
from scripts.review_catalog import _ID, _SHA, _exact, _reference, _text, read_catalog


MAX_BYTES = 1024 * 1024
MAX_TARGETS = 2048
MAX_WITNESSES = 16
MAX_EVIDENCE_BYTES = 128 * 1024
_FUNCTION = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*")
_PART = re.compile(r"[A-Za-z0-9_@.~+$-]+")
_PACKAGE = re.compile(r"(?:@[A-Za-z0-9_~-][A-Za-z0-9_.~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9_.~-]*")
_CALLER = {"instance", "relative_file", "symbol", "module_source_sha256"}
_TARGET = _CALLER | {"purl", "qualified_name", "start_byte", "end_byte", "line", "source_sha256"}
_STEP = {"caller", "target", "line", "column", "start_byte", "end_byte", "invocation_semantics"}


@dataclass(frozen=True, slots=True)
class _Target:
    advisory: str
    purl: str
    relative_file: str
    qualified_name: str
    start_byte: int
    source_sha256: str
    module_source_sha256: str


@dataclass(frozen=True, slots=True)
class ReviewedCatalog:
    sha256: str
    targets: tuple[_Target, ...]
    references: tuple[str, ...] = field(default=(), repr=False)


def _relative(value):
    return _text(value, 512) and all(part not in {".", ".."} and _PART.fullmatch(part)
                                     for part in value.split("/"))


def _module(value):
    return (_relative(value) and value.endswith((".js", ".cjs", ".mjs"))
            and "node_modules" not in value.lower().split("/"))


def typescript_entry(value):
    return (_relative(value) and value.endswith((".ts", ".cts", ".mts"))
            and value.rsplit("/", 1)[-1].rsplit(".", 1)[0].strip(".") != ""
            and not value.lower().endswith((".d.ts", ".d.cts", ".d.mts"))
            and "node_modules" not in value.lower().split("/"))


def typescript_version(value):
    return isinstance(value, str) and bool(re.fullmatch(r"24(?:\.(?:0|[1-9][0-9]{0,5})){2}", value))


def _verified_module(report, location, file):
    return (_module(file) or (location == "" and typescript_entry(file)
            and file in report.get("_verified_typescript", ())))


def _package(purl):
    if not _text(purl, 512) or not purl.startswith("pkg:npm/"):
        return None
    try:
        pkg = PackageURL.from_string(purl)
        name = f"{pkg.namespace}/{pkg.name}" if pkg.namespace else pkg.name
        if (pkg.type == "npm" and not pkg.qualifiers and not pkg.subpath and pkg.to_string() == purl
                and _text(pkg.version, 256, VERSION) and _text(name, 214, _PACKAGE)):
            return name, pkg.version
    except ValueError:
        pass
    return None


def _offset(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_SOURCE_FILE_BYTES


def load_reviewed(path: Path) -> ReviewedCatalog:
    """Load one explicitly selected review document. Reference URLs are provenance only."""
    data, raw = read_catalog(path, max_bytes=MAX_BYTES)
    if (not _exact(data, {"schema_version", "targets", "review"})
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["targets"], list) or not 1 <= len(data["targets"]) <= MAX_TARGETS):
        raise ValueError("Invalid reviewed npm catalog schema")
    review = data["review"]
    if (not _exact(review, {"basis", "references"}) or not _text(review["basis"], 256)
            or not isinstance(review["references"], list) or not 1 <= len(review["references"]) <= 8
            or not all(_reference(url) for url in review["references"])
            or len(set(review["references"])) != len(review["references"])):
        raise ValueError("Invalid npm review provenance")

    targets, modules, symbols = {}, {}, {}
    for row in data["targets"]:
        if (not _exact(row, _Target.__annotations__.keys()) or not _text(row["advisory"], 192, _ID)
                or not _package(row["purl"]) or not _module(row["relative_file"])
                or not _text(row["qualified_name"], 256, _FUNCTION) or not _offset(row["start_byte"])
                or not _text(row["source_sha256"], 64, _SHA) or not _text(row["module_source_sha256"], 64, _SHA)):
            raise ValueError("Invalid reviewed npm target")
        target = _Target(**row)
        module = target.purl, target.relative_file
        identity = target.qualified_name, target.source_sha256
        if (target in targets or modules.setdefault(module, target.module_source_sha256) != target.module_source_sha256
                or symbols.setdefault((module, target.start_byte), identity) != identity):
            raise ValueError("Duplicate or conflicting reviewed npm target")
        targets[target] = None
    return ReviewedCatalog(hashlib.sha256(raw).hexdigest(), tuple(targets), tuple(review["references"]))


class _Gap(ValueError):
    pass


def _instances(inventory, report):
    if (not _text(inventory.get("input_sha256"), 64, _SHA)
            or report.get("inventory_sha256") != inventory["input_sha256"]
            or not _text(report.get("input_sha256"), 64, _SHA)
            or not isinstance(report.get("_verified_modules"), dict)):
        raise _Gap("verified_capture_unavailable")
    instances = inventory.get("instances")
    if not isinstance(instances, list) or len(instances) > 50_000:
        raise _Gap("inventory_instances_invalid")
    index = {}
    for item in instances:
        if not isinstance(item, dict) or not _text(item.get("location"), 2048) or item["location"] in index:
            raise _Gap("inventory_instances_invalid")
        index[item["location"]] = item
    return index


def _identity(location, index):
    if location == "":
        return None
    if not _relative(location) or "node_modules" not in location.split("/") or location not in index:
        raise _Gap("instance_missing")
    item = index[location]
    if (item.get("source_kind") != "registry_tarball" or item.get("link")
            or item.get("source_location", location) != location
            or _package(item.get("purl")) != (item.get("name"), item.get("version"))):
        raise _Gap("instance_identity_unverified")
    return item["purl"]


def _span(row):
    return (_offset(row["line"], 1) and _offset(row["start_byte"])
            and _offset(row["end_byte"], row["start_byte"] + 1))


def _chain(path, report, index):
    entry, steps = path["entry"], path["steps"]
    if (not _verified_module(report, "", entry) or entry not in report["resolved"] or entry not in report["requested"]
            or not isinstance(steps, list) or not 1 <= len(steps) <= MAX_DEPTH):
        raise _Gap("invalid_entrypoint_path")
    verified = report["_verified_modules"]
    previous, seen, evidence = None, set(), []
    for step in steps:
        if (not _exact(step, _STEP) or not _exact(step["caller"], _CALLER) or not _exact(step["target"], _TARGET)
                or step["invocation_semantics"] not in ("direct_call", "constructor_call")
                or not _span(step) or not _offset(step["column"]) or not _span(step["target"])):
            raise _Gap("invalid_call_step")
        caller, target = step["caller"], step["target"]
        if previous is None:
            if (caller["instance"], caller["relative_file"], caller["symbol"]) != ("", entry, "<module>"):
                raise _Gap("entrypoint_caller_mismatch")
        elif (any(caller[key] != previous[key] for key in _CALLER)
              or not previous["start_byte"] <= step["start_byte"] < step["end_byte"] <= previous["end_byte"]
              or step["line"] < previous["line"]):
            raise _Gap("caller_chain_mismatch")
        for node in (caller, target):
            if (not isinstance(node["instance"], str)
                    or not _verified_module(report, node["instance"], node["relative_file"])
                    or not _text(node["module_source_sha256"], 64, _SHA)
                    or verified.get((node["instance"], node["relative_file"])) != node["module_source_sha256"]):
                raise _Gap("module_capture_mismatch")
        if target["purl"] != _identity(target["instance"], index):
            raise _Gap("instance_purl_mismatch")
        key = target["instance"], target["relative_file"], target["symbol"]
        if (not _text(target["qualified_name"], 256, _FUNCTION)
                or target["symbol"] != f'{target["qualified_name"]}@{target["start_byte"]}'
                or not _text(target["source_sha256"], 64, _SHA) or key in seen):
            raise _Gap("invalid_function_identity")
        seen.add(key)
        evidence.append({**step, "caller": {**caller, "instance_ref": instance_ref(caller["instance"])},
                         "target": {**target, "instance_ref": instance_ref(target["instance"])}})
        previous = target
    return evidence


def _candidates(finding, inventory, report, targets, reasons):
    if (not isinstance(report, dict) or not isinstance(inventory, dict)
            or report.get("scope") != "static_call_path_candidates"
            or report.get("status") != "unsupported" or report.get("target_is_runtime_proven") is not False
            or any(report.get(k) is not None for k in ("is_reachable", "entrypoint_reachable", "vulnerability_reachable"))
            or type(report.get("schema_version")) is not int or report["schema_version"] != 1
            or any(not isinstance(report.get(field), list) or len(report[field]) > cap for field, cap in
                   (("paths", MAX_PATHS), ("requested", MAX_ENTRIES), ("resolved", MAX_ENTRIES)))
            or not all(_text(entry, 512) for entry in (*report["requested"], *report["resolved"]))
            or type(report.get("truncated")) is not bool or not isinstance(report.get("reasons"), list)
            or not isinstance(report.get("counts"), dict) or type(report["counts"].get("paths")) is not int
            or report["counts"]["paths"] != len(report["paths"])):
        raise _Gap("entrypoint_report_unavailable")
    if report.get("truncated") is not False or report.get("reasons") or inventory.get("tree_complete") is not True:
        reasons.add("incomplete_static_analysis")
    index = _instances(inventory, report)
    refs = finding.get("component_refs")
    if (not isinstance(refs, list) or not 1 <= len(refs) <= 1024
            or not all(_text(ref, 2048) for ref in refs) or len(set(refs)) != len(refs)):
        raise _Gap("component_refs_invalid")
    selected = set(refs)
    for location, item in index.items():
        if item.get("purl") == finding["purl"]:
            selected.discard(instance_ref(location))
    if selected:
        raise _Gap("component_ref_mismatch")

    witnesses, used = [], set()
    remaining = MAX_EVIDENCE_BYTES
    for path in report["paths"]:
        if not _exact(path, {"entry", "steps"}):
            raise _Gap("invalid_entrypoint_path")
        steps = path["steps"]
        if not isinstance(steps, list) or not steps or not isinstance(steps[-1], dict):
            raise _Gap("invalid_entrypoint_path")
        last = steps[-1].get("target")
        if not isinstance(last, dict) or last.get("purl") != finding["purl"]:
            continue
        candidate = {key: last.get(key) for key in _Target.__annotations__ if key != "advisory"}
        if not any(all(getattr(t, k) == v for k, v in candidate.items()) for t in targets):
            # Report a stale digest only for the selected installation and exact coordinates.
            location = last.get("instance")
            if (isinstance(location, str) and location in index and instance_ref(location) in refs
                    and any(t.relative_file == candidate["relative_file"]
                            and t.qualified_name == candidate["qualified_name"]
                            and t.start_byte == candidate["start_byte"] for t in targets)):
                reasons.add("module_capture_mismatch")
            continue
        try:
            evidence = _chain(path, report, index)
        except _Gap as gap:
            reasons.add(str(gap))
            continue
        ref = evidence[-1]["target"]["instance_ref"]
        if ref not in refs:
            continue
        key = path["entry"], ref, last["relative_file"], last["symbol"]
        if key in used:
            raise _Gap("ambiguous_entrypoint_path")
        used.add(key)
        witness = {"entry": path["entry"], "steps": evidence, "component_ref": ref,
                   "advisory": targets[0].advisory, "purl": finding["purl"]}
        remaining -= len(json.dumps([witness], indent=4))
        if remaining < 0 or len(witnesses) >= MAX_WITNESSES:
            reasons.add("reviewed_evidence_limit")
            break
        witnesses.append(witness)
    if set(refs) - {w["component_ref"] for w in witnesses}:
        reasons.add("reviewed_instance_path_unconfirmed")
    return witnesses


def _advisory_ids(finding):
    aliases = finding.get("aliases", [])
    if not isinstance(aliases, list) or len(aliases) > 128:
        return set()
    ids = [finding.get("cve"), *aliases]
    return set(ids) if all(_text(label, 192, _ID) for label in ids) else set()


def _matching(finding, catalog):
    ids = _advisory_ids(finding)
    return [t for t in catalog.targets if t.purl == finding["purl"] and t.advisory in ids]


def select_fix_target(finding, catalog, bindings, component_ref):
    """npm references cover a whole catalog. Never guess which of two targets a link describes."""
    from scripts.osv import matched_fix

    binding = matched_fix(finding, bindings)
    if binding is None:
        return None
    ids, url = binding
    targets = _matching(finding, catalog)
    if len(targets) != 1 or catalog.references != (url,):
        return None
    target, = targets
    if target.advisory not in ids or finding["installed_version"] != _package(target.purl)[1]:
        return None
    from dataclasses import asdict
    from scripts.shadow_candidates import _witness_target

    review = finding.get("reviewed_static_evidence")
    if (not review or review["status"] != "reviewed_static_path" or review["catalog_sha256"] != catalog.sha256
            or component_ref not in finding["component_refs"]):
        return None
    expected = asdict(target)
    if any(w["component_ref"] == component_ref == w["steps"][-1]["target"]["instance_ref"]
           and _witness_target(w, True) == expected for w in review["witnesses"]):
        return catalog.targets.index(target) + 1
    return None


def selection_reason(finding, catalog):
    """Explain one binding gap locally. Reference URLs are provenance only."""
    review = finding["reviewed_static_evidence"]
    if review["catalog_sha256"] != catalog.sha256:
        return "reviewed_catalog_mismatch"
    ids = _advisory_ids(finding)
    if not ids:
        return "advisory_identity_invalid"
    targets = _matching(finding, catalog)
    if not targets:
        package = finding["purl"].rpartition("@")[0]
        if any(t.advisory in ids and t.purl.rpartition("@")[0] == package for t in catalog.targets):
            return "reviewed_version_unmatched"
        return "reviewed_advisory_absent"
    if len({t.advisory for t in targets}) != 1:
        return "ambiguous_reviewed_advisory"
    if len(catalog.references) != 1:
        return "ambiguous_reviewed_reference"
    supplied = finding.get("references", [])
    if not isinstance(supplied, list) or len(supplied) > 128 or not all(_text(url, 1024) for url in supplied):
        return "ambiguous_reviewed_reference"
    if supplied and catalog.references[0] not in supplied:
        return "reviewed_reference_unmatched"
    for reason in ("finding_version_mismatch", "verified_capture_unavailable", "module_capture_mismatch",
                   "instance_identity_unverified", "invalid_function_identity"):
        if reason in review["reasons"]:
            return reason
    return None


def reviewed_paths(finding, inventory, entrypoint_report, catalog):
    """Match only the supplied bulletin's versioned targets, without changing the finding."""
    result = {"status": "unsupported", "witnesses": [], "reasons": [], "conditions_evaluated": False,
              "runtime_proven": False, "is_reachable": None,
              "catalog_sha256": catalog.sha256 if isinstance(catalog, ReviewedCatalog) else None}
    package = _package(finding.get("purl")) if isinstance(finding, dict) else None
    if not isinstance(catalog, ReviewedCatalog) or not package:
        return {**result, "reasons": ["reviewed_catalog_or_package_unsupported"]}
    if finding.get("installed_version", package[1]) != package[1]:
        return {**result, "status": "unknown", "reasons": ["finding_version_mismatch"]}
    ids = _advisory_ids(finding)
    if not ids:
        return {**result, "status": "unknown", "reasons": ["advisory_identity_invalid"]}
    targets = _matching(finding, catalog)
    if not targets:
        return {**result, "reasons": ["no_reviewed_target_for_advisory_version"]}
    reasons = set()
    try:
        if len({t.advisory for t in targets}) != 1:
            raise _Gap("ambiguous_reviewed_advisory")
        witnesses = _candidates(finding, inventory, entrypoint_report, targets, reasons)
    except _Gap as gap:
        reasons.add(str(gap))
        witnesses = []
    result.update(status="reviewed_static_path" if witnesses else "unknown",
                  witnesses=witnesses, reasons=sorted(reasons))
    if witnesses:
        result.update(input_sha256=entrypoint_report["input_sha256"], inventory_sha256=inventory["input_sha256"])
    return result
