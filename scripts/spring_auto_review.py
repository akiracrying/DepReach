"""Match Spring reviews to original JVM findings and exact runtime installations."""
from collections import Counter, defaultdict
import json
import re
import zipfile

from packageurl import PackageURL

from scripts import build_calls, jvm_review, spring_entries, spring_entry_review
from scripts.build_calls import require
from scripts.ci_diff import fingerprint
from scripts.discovery import load_inventory
from scripts.jvm_entry_review import _same


def _validated(path, jars, catalog, output, project, findings, gradle_graph, gradle_build):
    require(project["manifest"] == path.name and project["status"] == "scanned"
            and type(findings) is list and type(project["findings"]) is int and project["findings"] == len(findings))
    gradle = None
    if path.name == "gradle.lockfile":
        from scripts.gradle_build import Selection
        require(gradle_graph is not None and gradle_build is not None)
        gradle = Selection(path, gradle_graph, gradle_build, output)
    else:
        require(path.name == "maven-deps.json" and gradle_graph is None and gradle_build is None)
    capture = jvm_review.Review(path, jars, catalog, output, gradle=gradle)
    require(project["input_sha256"] == capture.input_sha256)
    bom, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    require(project["provider"] == inventory["provider"])
    refs = defaultdict(list)
    for component in bom["components"]:
        refs[component["purl"]].append(component["bom-ref"])
    rows = [dict(row) for row in findings]
    for row in rows:
        package = PackageURL.from_string(row["purl"])
        require(row["manifest"] == path.name and fingerprint(row) == row["fingerprint"]
                and package.type == "maven" and row["package"] == f"{package.namespace}:{package.name}"
                and row["installed_version"] == package.version and refs.get(row["purl"])
                and sorted(refs[row["purl"]]) == row["component_refs"]
                and _same(paths.for_finding(row), row["dependency_paths"]))
    if gradle:
        gradle.bind(bom, inventory)
    require(_same(capture.attach(inventory, rows, paths), project["jvm_calls"]))
    fields = ["jvm_call_evidence"]
    if gradle:
        require(_same(gradle.attach(rows), project["gradle_build"]))
        fields.append("gradle_build_evidence")
    require(all(_same(row[k], saved[k]) for row, saved in zip(rows, findings) for k in fields))
    installations = (capture._gradle_refs(inventory, paths) if gradle
                     else jvm_review._runtime_refs(paths, capture.selected.keys()))
    return capture, rows, installations


def _matches(capture, rows, installations):
    counts = Counter(row["fingerprint"] for row in rows)
    for row in rows:
        purl = row["purl"]
        ref = installations.get(purl)
        key = build_calls.match(row, capture.targets, set())
        item = dict(fingerprint=row["fingerprint"], purl=purl, advisory=key[1] if key else row["cve"],
                    component_ref=ref)
        if counts[row["fingerprint"]] != 1:
            item.update(status="ambiguous", reason="ambiguous_finding")
        elif ref is None:
            item.update(status="unavailable", reason="no_runtime_installation")
        elif key is None:
            item.update(status="unavailable", reason="no_reviewed_jvm_target")
        elif not spring_entry_review._matched_source(row, key[1]):
            item.update(status="unavailable", reason="no_matched_source_record")
        elif len(capture.targets[key]) != 1:
            item.update(status="ambiguous", reason="ambiguous_reviewed_target")
        else:
            target, = capture.targets[key]
            require(ref in row["component_refs"] and capture.packages[target[0]] == purl)
            item.update(status="eligible", target=capture._step(target, None))
        yield item


def applicable(path, jars, catalog, output, *, project, findings, gradle_graph=None, gradle_build=None):
    """Enumerate matches without inferring an advisory from a package alone."""
    try:
        capture, rows, refs = _validated(path, jars, catalog, output, project, findings, gradle_graph, gradle_build)
        result = list(_matches(capture, rows, refs))
        capture.confirm()
        return result
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, zipfile.BadZipFile):
        raise ValueError("Invalid Spring auto review") from None


_MAX_FINDINGS = 32
_RESULT_BYTES = 2 * 1024 * 1024


def _batch(capture, rows, installations, project):
    items = list(_matches(capture, rows, installations))
    counts = Counter(item["status"] for item in items)
    totals = dict(total=len(items), eligible=counts["eligible"], unavailable=counts["unavailable"],
                  ambiguous=counts["ambiguous"])
    # Reserve the first slots for evidence. Uncovered advisories cannot crowd out reviewed ones.
    order = sorted(range(len(items)), key=lambda i: (items[i]["status"] != "eligible", items[i]["fingerprint"]))
    chosen = order[:_MAX_FINDINGS]
    discovery = spring_entries._discover(capture, count_all=True)
    reasons = set(discovery["reasons"])
    if len(items) > len(chosen):
        reasons.add("finding_limit")
    if counts["ambiguous"] or counts["unavailable"]:
        reasons.add("incomplete_target_coverage")
    budget = _RESULT_BYTES
    results, eligible = [], []
    for i in chosen:
        item = items[i]
        if item["status"] == "eligible":
            item.update(handlers=[], reasons=discovery["reasons"])
        budget -= len(json.dumps(item)) + 2
        if budget < 0:
            reasons.add("result_byte_limit")
            break
        results.append(item)
        if item["status"] == "eligible":
            eligible.append((item, rows[i]))

    # Walk each handler once, then look up every eligible target in its predecessor map.
    pins = discovery["candidates"]
    for pin in pins:
        if not eligible or budget < 0:
            break
        capture.traverse((pin["owner"], pin["name"], pin["descriptor"]))
        capture.used.clear()
        for item, row in eligible:
            data = capture._assess(row, installations)
            handler = spring_entry_review._handler(pin, data)
            budget -= len(json.dumps(handler)) + 2
            if budget < 0:
                reasons.add("result_byte_limit")
                break
            item["handlers"].append(handler)
            reasons.update(data["reasons"])
    for item, _ in eligible:
        if len(item["handlers"]) != len(pins):
            item["reasons"] = sorted(set(item["reasons"]) | {"result_byte_limit"})
    reviewed = sum(len(item["handlers"]) for item, _ in eligible)
    totals.update(returned=len(results), omitted=len(items) - len(results),
                  eligible_omitted=counts["eligible"] - len(eligible), handlers=discovery["total"],
                  handler_reviews=reviewed, handler_reviews_omitted=counts["eligible"] * discovery["total"] - reviewed)
    capture.confirm()
    return dict(scope="spring_mvc_auto_v1", totals=totals, findings=results,
                status="incomplete" if reasons else "analyzed", reasons=sorted(reasons),
                truncated=discovery["truncated"] or bool({"result_byte_limit", "finding_limit"} & reasons),
                input_sha256=capture.input_sha256, review_sha256=capture.catalog_sha256,
                entry_sha256=discovery["entry_sha256"], java=capture.java,
                **({"configuration": capture.gradle.build["configuration"], "gradle_build_sha256": capture.build_sha256,
                    "classpath_sha256": project["jvm_calls"]["classpath_sha256"]} if capture.gradle else {}),
                registration_proven=False, runtime_proven=False, is_reachable=None)


def review(path, jars, catalog, output, *, project, findings, gradle_graph=None, gradle_build=None):
    """Review eligible findings in one bounded pass over the approved application."""
    try:
        capture, rows, refs = _validated(path, jars, catalog, output, project, findings, gradle_graph, gradle_build)
        return _batch(capture, rows, refs, project)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, zipfile.BadZipFile):
        raise ValueError("Invalid Spring auto review") from None


def ci_review(root, output, report, rows, args):
    """Report automatic review separately after the scan decision is final."""
    try:
        require(not report["errors"] and not report["skipped"])
        project, = report["projects"]
        path = root / ("gradle.lockfile" if args.gradle_graph else "maven-deps.json")
        return review(path, args.jvm_jars, args.jvm_reviewed_targets, output, project=project, findings=rows,
                      gradle_graph=args.gradle_graph, gradle_build=args.gradle_build)
    except Exception:
        return {"status": "unknown", "reasons": ["spring_auto_review_unavailable"], "findings": [],
                "registration_proven": False, "runtime_proven": False, "is_reachable": None}


def _identifier(value):
    # Avoid terminal controls, workflow command syntax and arbitrary diagnostic text.
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_$][a-zA-Z0-9_$./:@()+;\[~-]{0,159}", value):
        if "::" not in value:
            return value
    return "[see JSON]"


def _method(step):
    return _identifier(step["owner"] + "." + step["name"] + step["descriptor"])


def summary(report):
    """Render bounded operator guidance using only validated identities and fixed messages."""
    totals = report["totals"]
    lines = [
        "Spring MVC conditional paths",
        f"Findings {totals['total']} | eligible {totals['eligible']} | ambiguous {totals['ambiguous']} | "
        f"unavailable {totals['unavailable']}",
        f"Handlers {totals['handlers']} | reviews {totals['handler_reviews']} | "
        f"omitted findings {totals['omitted']} | omitted handler reviews {totals['handler_reviews_omitted']}",
        "Paths assume handler invocation. Verify registration and runtime exposure separately.",
    ]
    for item in report["findings"]:
        ref = _identifier(item["component_ref"]) if item["component_ref"] else "[no runtime copy]"
        lines.append(f"- {_identifier(item['advisory'])} | {_identifier(item['purl'])} | {ref}")
        if item["status"] == "ambiguous":
            lines.append("  Resolve duplicate finding or target identities before review.")
        elif item["status"] == "unavailable":
            lines.append("  Check the selected runtime installation and supply an exact reviewed target.")
        else:
            lines.append(f"  Reviewed target {_method(item['target'])}")
            paths = [h for h in item["handlers"] if h["status"] == "path_found"]
            for handler in paths[:2]:
                steps = handler["witnesses"][0]["steps"]
                names = [_method(s) for s in steps[:3]]
                if len(steps) > 3:
                    names += (["..."] if len(steps) > 4 else []) + [_method(steps[-1])]
                lines.append("  Conditional path " + " -> ".join(names))
            if len(paths) > 2:
                lines.append(f"  See JSON for {len(paths) - 2} more conditional paths.")
            if not paths:
                lines.append("  No witness in returned records. Keep the finding open.")
            if item["reasons"] or any(h["reasons"] for h in item["handlers"]):
                lines.append("  Review missing mappings, dispatch gaps or limits in JSON.")
    if report["truncated"]:
        lines.append("Results truncated. Review omitted findings or handlers individually.")
    return "\n".join(lines)


def main(argv=None):
    return spring_entry_review._cli(argv, automatic=review, render=summary)


if __name__ == "__main__":
    raise SystemExit(main())
