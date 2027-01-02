"""Conditional application paths from statically discovered web handlers."""
import hashlib
from pathlib import Path

from scripts import flask_entries
from scripts import fastapi_entries as py


def _paths(root, report, target, *, snapshot=None):
    root = py._root(root).resolve()
    snapshot = snapshot or py._capture(root, None)
    files = dict(snapshot.files)
    for name, digest in report["sources"].items():
        if root / name not in files or hashlib.sha256(files[root / name]).hexdigest() != digest:
            raise ValueError
    graph = py.build_python_graph(root, source_snapshots=[snapshot])
    results = {}
    for entry in report["entries"]:
        key = entry["function"], entry["source"], entry["line"]
        if key in results:
            continue
        result = py._review_path(root, key[1], None, [entry], key[0], target,
                                 captured=(graph, root / key[1], []))
        if result["status"] in {"path_found", "no_path_found"}:
            symbol = graph.symbols[target]
            file = Path(symbol["file"])
            result["definition"] = dict(source=file.relative_to(root).as_posix(), line=symbol["line"],
                                        sha256=hashlib.sha256(files[file]).hexdigest())
        results[key] = result
    return results


def trace(root, report, target):
    if not report["entries"]:
        return report
    try:
        results = _paths(root, report, target)
    except flask_entries._ERRORS + (LookupError,):
        results = {}
    entries = []
    for row in report["entries"]:
        result = results.get((row["function"], row["source"], row["line"]))
        if result is None:
            result = py._review(row["function"], target, "unknown", ["graph_input_mismatch"])
        entries.append(dict(row, review=result))
    return dict(report, entries=entries)


def review(root, source, app, target, *, explain_factory=False):
    report = flask_entries.discover(root, source, app, explain_factory=explain_factory)
    return trace(root, report, target)


def ci_evidence(path, summary, rows, reviewer, discovery, *args):
    """Join one reviewed wheel witness to conditional paths in the same capture."""
    from packageurl import PackageURL
    from scripts.ci_diff import fingerprint
    from scripts.python_reviewed import _matching
    from scripts.spring_entry_review import _matched_source

    try:
        stats = summary["static_evidence"]
        row, = [r for r in rows if _matching(r, reviewer.catalog)]
        target, = _matching(row, reviewer.catalog)
        evidence = row["reviewed_static_evidence"]
        witness, = evidence["witnesses"]
        caller = witness["steps"][0]["caller"]
        pkg = PackageURL.from_string(row["purl"])
        if (not _matched_source(row, target["advisory"])
                or evidence["status"] != "reviewed_static_path"
                or evidence["inventory_sha256"] != summary["input_sha256"]
                or evidence["input_sha256"] != stats["input_sha256"]
                or evidence["catalog_sha256"] != reviewer.catalog.sha256
                or row["installed_version"] != pkg.version
                or row["component_refs"] != [f"python:{pkg.name}@{pkg.version}"]
                or witness["component_ref"] != row["component_refs"][0]
                or witness["purl"] != row["purl"] or witness["advisory"] != target["advisory"]
                or caller["symbol"] != witness["entry"]):
            raise ValueError
        root = path.parent
        report = discovery(root, *args)
        snapshot = py._capture(root, reviewer.output)
        if snapshot.digest != stats["app_sha256"]:
            raise ValueError
        results = _paths(root, report, witness["entry"], snapshot=snapshot)
        matches = []
        for entry in report["entries"]:
            result = results[entry["function"], entry["source"], entry["line"]]
            definition = result.get("definition", {})
            if (result["status"] == "path_found"
                    and definition["source"] == caller["relative_file"]
                    and definition["sha256"] == caller["module_source_sha256"]):
                matches.append(dict(entry, review=result))
        if not matches:
            if discovery is flask_entries.discover and args[-1:] == ("create_app",):
                if not report["entries"]:
                    return report
                if not report["reasons"] and all(r["status"] == "no_path_found" for r in results.values()):
                    return flask_entries._report([], {"no_static_handler_path"}, report["sources"])
            raise ValueError
        return dict(report, entries=matches, status="conditional", component_ref=witness["component_ref"],
                    finding_fingerprint=fingerprint(dict(row, manifest=summary["manifest"])),
                    inventory_sha256=summary["input_sha256"], input_sha256=evidence["input_sha256"],
                    target=target["qualified_name"], advisory=target["advisory"], purl=row["purl"],
                    wheel_sha256=witness["wheel_sha256"], excluded=len(report["entries"]) - len(matches))
    except Exception:
        # Supplemental reporting cannot change scanning or policy.
        return flask_entries._report([], {"web_binding_unconfirmed"}, {})


def emit(report, framework, as_json):
    import json

    payload = dict(report, schema_version=1, framework=framework)
    raw = json.dumps(payload, sort_keys=True)
    if len(raw) > 256_000:
        payload = dict(flask_entries._report([], {"output_limit"}, {}), schema_version=1, framework=framework)
        raw = json.dumps(payload, sort_keys=True)
    if as_json:
        print(raw)
    else:
        entries = payload["entries"]
        print(f"{framework}: {len(entries)} conditional registrations. Runtime not proven.")
        if "factory" in payload:
            origin = payload["factory"]
            print(f"Factory {origin['function']} at {origin['source']}:{origin['line']}"
                  f" registers at {origin['registration_lines']}. Invocation unproven.")
        for row in entries[:12]:
            item = row["review"]
            route = " -> ".join(item["path"]) or row["function"]
            print(f"{row['verb']} {item['status']} {route[:200]}")
            if item["reasons"]:
                print("Path gaps: " + ", ".join(item["reasons"])[:240])
        if len(entries) > 12:
            print("Additional candidates omitted. Use --json.")
        print("Discovery gaps: " + (", ".join(payload["reasons"]) or "none recorded"))
    return 0 if payload["entries"] else 2


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--source", required=True)
    parser.add_argument("--app", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--explain-factory", action="store_true", help="Include verified factory source locations")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    return emit(review(args.root, args.source, args.app, args.target, explain_factory=args.explain_factory), "Flask", args.json)


if __name__ == "__main__":
    raise SystemExit(main())
