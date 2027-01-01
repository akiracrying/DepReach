"""Match Spring reviews to original JVM findings and exact runtime installations."""
from collections import Counter, defaultdict
import zipfile

from packageurl import PackageURL

from scripts import build_calls, jvm_review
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
