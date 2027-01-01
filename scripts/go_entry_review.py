"""Conditional Go paths from an explicitly selected application function."""

from packageurl import PackageURL

from scripts import build_calls, go_scope
from scripts.build_calls import require
from scripts.ci_diff import fingerprint
from scripts.discovery import load_inventory
from scripts.go_call_review import Review


def _bind(path, capture, project, finding):
    require(path.name == "go-deps.json" and finding["manifest"] == project["manifest"]
            and finding["manifest"].split("/")[-1] == path.name
            and finding["fingerprint"] == fingerprint(finding))
    summary = project["go_calls"]
    require(summary["scope"] == "go_main_static_v1"
            and summary["calls_sha256"] == capture.calls_sha256
            and summary["review_sha256"] == capture.review_sha256)
    bom, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    package = PackageURL.from_string(finding["purl"])
    require(finding["package"] == f"{package.namespace}/{package.name}"
            and finding["installed_version"] == package.version)
    refs = sorted(c["bom-ref"] for c in bom["components"] if c["purl"] == finding["purl"])
    require(refs and refs == finding["component_refs"]
            and paths.for_finding(finding) == finding["dependency_paths"])
    if "go_package_evidence" in finding:
        go_scope.previous_count(finding, paths, inventory_complete=True)
    # Reproduce main on a private row before changing the traversal root.
    row = dict(finding)
    capture.attach(inventory, [row], paths)
    require(finding["go_call_evidence"] == row["go_call_evidence"] and len(capture.used) == 1)
    targets = capture.targets[next(iter(capture.used))]
    require(len(targets) == 1)
    return targets[0]


def review(path, calls, catalog, output, *, project, finding, package, symbol, file, line, sha256):
    """Inspect one possible entry using a trusted CI project and its original finding."""
    try:
        require(path.name == "go-deps.json")
        capture = Review(path, calls, catalog, output)
        graph = capture.graph
        require(package == graph["entry"] and type(symbol) is str
                and symbol not in {"main", "_"} and "." not in symbol)
        entry = package, symbol
        node = graph["functions"][entry]
        require(type(line) is int and line == node["line"] and file == node["file"]
                and sha256 == graph["sources"][package, file])
        target = _bind(path, capture, project, finding)

        capture.used.clear()
        capture.previous, capture.gaps = build_calls.walk(entry, capture._outgoing)
        data = capture._assess(finding)
        capture.confirm()
    except (KeyError, TypeError, ValueError, AttributeError, OSError, IndexError):
        raise ValueError("Invalid Go entry review") from None

    return {
        "scope": "go_selected_entry_static_v1",
        "entry": {"package": package, "symbol": symbol, "file": file, "line": line, "sha256": sha256},
        "target": target, "fingerprint": finding["fingerprint"], "build": graph["build"],
        "input_sha256": capture.input_sha256, "calls_sha256": capture.calls_sha256,
        "review_sha256": capture.review_sha256,
        "status": "path_found" if data["witnesses"] else data["status"],
        "witnesses": data["witnesses"], "reasons": data["reasons"],
        "registration_proven": False, "runtime_proven": False, "is_reachable": None,
    }
