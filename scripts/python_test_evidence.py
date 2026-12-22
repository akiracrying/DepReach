"""Compare reported test lines with a reviewed wheel, independently of static paths."""
from collections import Counter
import hashlib

from packageurl import PackageURL

from scripts.python_covered_lines import assess


_SCOPE = "coverage_py_function_lines"
# Bound repeated parsing when several targets share a large module.
_MAX_ANALYSIS = 8 * 1024 * 1024


def _gap(reason, *, status="unknown"):
    return {"status": status, "reason": reason, "first_line": None, "lines_reported": 0}


def _module(relative):
    return relative[:-3].removesuffix("/__init__").replace("/", ".")


def correlate(rows, matches, wheels, catalog, coverage, stats):
    """Only wheel bytes are parsed. Report filenames, contexts and paths stay private."""
    sources = {(purl, path.relative_to(wheel.root).as_posix()): raw
               for purl, wheel in wheels.items() for path, raw in wheel.files}
    budget = _MAX_ANALYSIS
    cache, counts = {}, Counter()
    shared = {"scope": _SCOPE, "report_sha256": coverage.sha256, "catalog_sha256": catalog.sha256,
              "runtime_proven": False, "conditions_evaluated": False, "is_reachable": None,
              "build_identity_verified": False}

    def evaluate(target):
        nonlocal budget
        purl, relative = target["purl"], target["relative_file"]
        source = sources.get((purl, relative))
        if not wheels:
            return _gap(next(iter(stats["reasons"]), "reviewed_python_wheel_unverified"))
        module, _, function = target["qualified_name"].rpartition(".")
        digest = target["module_source_sha256"]
        if module != _module(relative) or source is None or hashlib.sha256(source).hexdigest() != digest:
            return _gap("reviewed_python_module_mismatch")
        record, reason = coverage.get(relative, digest)
        if reason:
            return _gap(reason)
        if len(source) > budget:
            return _gap("test_evidence_limit")
        budget -= len(source)
        result = assess(source, function, target["line"], record)
        if result["status"] in {"body_line_reported", "not_observed"}:
            result.update(module_source_sha256=digest, wheel_sha256=catalog.wheels[purl][1],
                          qualified_name=target["qualified_name"], definition_line=target["line"])
        return result

    for row, selected in zip(rows, matches, strict=True):
        if not selected:
            result = _gap("no_reviewed_target_for_advisory_version", status="unsupported")
        elif len(selected) != 1:
            result = _gap("ambiguous_reviewed_target")
        elif (len(row["component_refs"]) != 1
              or row.get("installed_version") != PackageURL.from_string(row["purl"]).version):
            result = _gap("finding_version_mismatch")
        else:
            target = selected[0]
            key = (target["purl"], target["relative_file"], target["qualified_name"], target["line"])
            if key not in cache:
                cache[key] = evaluate(target)
            result = cache[key]
        row["test_evidence"] = {**shared, **result}
        counts[result["status"]] += 1
    state = "incomplete" if counts["unknown"] or counts["unsupported"] else "analyzed"
    return {**shared, "counts": dict(counts), "status": state if rows else "not_applicable"}
