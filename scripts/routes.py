"""Discover FastAPI or Express routes and review static call paths offline."""
import argparse
import json
from pathlib import Path
import re

from scripts.fastapi_entries import discover


def _text(value):
    # Escape control characters and non-ASCII text even on legacy terminals.
    return json.dumps(value, ensure_ascii=True)[1:-1]


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(_text(message))


def _path_summary(review):
    detail = [review["status"]]
    if review["path"]:
        detail.append(" -> ".join(map(_text, review["path"])))
    if review["reasons"]:
        detail.append("Gaps | " + ", ".join(review["reasons"]))
    print("  " + " | ".join(detail))


def _injection_summary(review):
    handler = _text(review["handler"]) if review["handler"] else "Unsupported handler"
    print(f"Immediate Depends | {handler} | {review['status']}")
    for site in review["providers"]:
        origin = site["origin"]
        if site["parameter"] is not None:
            origin += " " + _text(site["parameter"])
        print(f"  {_text(site['function'])} (line {site['line']}) | {origin} | Depends line {site['depends_line']}")
    if review["reasons"]:
        print("Injection gaps | " + ", ".join(review["reasons"]))


def _provider_summary(path):
    provider = _text(path["provider"]) if path["provider"] else "Invalid provider"
    target = _text(path["target"]) if path["target"] else "Invalid target"
    print(f"Static provider path | {provider} | target {target}")
    _path_summary(path)


def _summary(report, target):
    entries = report["entries"]
    label = "route" if len(entries) == 1 else "routes"
    print(f"FastAPI discovery | {report['status']} | {len(entries)} {label}")
    if report["reasons"]:
        print("Discovery gaps | " + ", ".join(report["reasons"]))
    if "injection_review" in report:
        _injection_summary(report["injection_review"])
        if "provider_path_review" in report:
            _provider_summary(report["provider_path_review"])
    elif target is None:
        for entry in entries:
            print(f"{entry['verb']} {_text(entry['route'])} | {_text(entry['function'])} (line {entry['line']})")
    else:
        print("Local target | " + _text(target))
        injections = report.get("injection_reviews")
        for index, review in enumerate(report["handler_reviews"]):
            handler = _text(review["handler"]) if review["handler"] else "Unsupported handler"
            for route in review["routes"]:
                print(f"{route['verb']} {_text(route['route'])} | {handler} (line {route['line']})")
            if injections is not None:
                print(f"Static handler path | {handler}")
            _path_summary(review)
            if injections is not None:
                _injection_summary(injections[index])
        for path in report.get("provider_path_reviews", []):
            _provider_summary(path)
    print("Static evidence only. Runtime dispatch and exploitability are unverified.")


def _express_routes(entries):
    for row in entries:
        print(f"{row['verb']} {_text(row['route'])} (line {row['registration_line']}) | "
              f"{_text(row['handler'])} (definition line {row['definition_line']})")


def _express_summary(report):
    entries = report["entries"]
    label = "route" if len(entries) == 1 else "routes"
    print(f"Express discovery | {report['status']} | {len(entries)} {label}")
    if report["reasons"]:
        print("Discovery gaps | " + ", ".join(report["reasons"]))
    if "parser_unavailable" in report["reasons"]:
        print("Check the optional depreach[node] parser installation.")
    if "handler_reviews" not in report:
        _express_routes(entries)
    reviews = [report["path_review"]] if "path_review" in report else report.get("handler_reviews", [])
    for review in reviews:
        if "handler_reviews" in report:
            _express_routes(review["routes"])
        handler = _text(review["handler"] or "<invalid>")
        target = _text(review["target"] or "<invalid>")
        print(f"Static review | {handler} | target {target} | {review['status']}")
        for call in review["calls"]:
            print(f"  {_text(call['caller'])} -> {_text(call['callee'])} "
                  f"(line {call['line']}, byte column {call['column']})")
        if review["reasons"]:
            print("Review gaps | " + ", ".join(review["reasons"]))
    print("Static evidence only. Runtime dispatch and exploitability are unverified.")


def _express_package(parser, args):
    from scripts import express_package_calls, express_paths, node_reviewed
    from scripts.reach_entrypoints import _root

    if not all(express_paths._valid_name(value) for value in (args.app[0], args.handler[0])):
        parser.error("Select an Express application and handler by name")
    if not all(re.fullmatch("[0-9a-f]{64}", digest) for digest in (
            args.source_sha256[0], args.inventory_sha256[0], args.catalog_sha256[0])):
        parser.error("Supply three lowercase SHA-256 digests")
    if args.via and not express_paths._valid_name(args.via[0]):
        parser.error("Use --via with one local function name")
    index = args.target_index[0]
    ref = args.component_ref[0]
    if (not re.fullmatch("[1-9][0-9]{0,3}", index) or len(ref) > 2048
            or not ref.isprintable() or (ref != "auto" and not ref.startswith("npm-instance:node_modules/"))):
        parser.error("Select a one-based catalog target and an exact npm installation reference or auto")
    path, cache = args.npm_reviewed_targets[0], args.npm_archive_cache[0]
    try:
        root = _root(args.root)
        cache = _root(cache)
        if cache.resolve().is_relative_to(root.resolve()) or _root(path.parent).resolve().is_relative_to(root.resolve()):
            raise ValueError
        catalog = node_reviewed.load_reviewed(path)
        if catalog.sha256 != args.catalog_sha256[0] or int(index) > len(catalog.targets):
            raise ValueError
    except (OSError, ValueError, RuntimeError, OverflowError):
        parser.error("Check the project, external cache, trusted catalog, digest and target index")

    report = express_package_calls.review(
        root, source=args.source[0], source_sha256=args.source_sha256[0], app=args.app[0],
        handler=args.handler[0], catalog=catalog, target_index=int(index), component_ref=ref,
        inventory_sha256=args.inventory_sha256[0], archive_cache=cache, via=args.via[0] if args.via else None)
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        print("Express npm | " + report["status"])
        if report["status"] == "path_found":
            target = report["target"]
            print(f"Locked installation | {_text(target['purl'])} | {_text(report['component_ref'])}")
            print(f"Reviewed advisory | {_text(target['advisory'])}")
            _express_routes(report["routes"])
            for call, destination in zip(report["calls"], report["path"][1:], strict=True):
                alias = f" via {_text(call['local'])}" if "component_ref" in call else ""
                print(f"Static call | {_text(call['source'])}:{call['line']} {_text(call['caller'])} "
                      f"-> {_text(destination['source'])}:{destination['line']} "
                      f"{_text(call['callee'])}{alias}")
        else:
            print("Review gaps | " + ", ".join(report["reasons"]))
        print(" ".join(report["limitations"]))
    return 0 if report["status"] == "path_found" else 3


def _express_import(parser, args):
    from scripts import express_imports, express_paths

    source, sibling = args.source[0], args.target_source[0]
    reexport = args.reexport_source[0] if args.reexport_source else None
    reexport_pin = args.reexport_sha256[0] if args.reexport_sha256 else None
    offset = args.target_start_byte[0]
    try:
        siblings = express_imports._siblings(source, sibling)
        if reexport is not None:
            siblings = (siblings and express_imports._siblings(source, reexport)
                        and express_imports._siblings(sibling, reexport))
    except ValueError:
        siblings = False
    if not siblings:
        parser.error("Select distinct sibling Express files with the same supported extension")
    if not all(express_paths._valid_name(name) for name in (args.app[0], args.handler[0], args.target[0])):
        parser.error("Select one application, handler and exported function by name")
    if not all(re.fullmatch("[0-9a-f]{64}", digest) for digest in (args.source_sha256[0], args.target_sha256[0])):
        parser.error("Supply both SHA-256 values as 64 lowercase hexadecimal digits")
    if reexport is not None and not re.fullmatch("[0-9a-f]{64}", reexport_pin):
        parser.error("Supply a lowercase SHA-256 digest for the re-export file")
    if not re.fullmatch("0|[1-9][0-9]{0,5}", offset) or int(offset) >= express_paths.MAX_BYTES:
        parser.error("Supply a zero-based decimal declaration byte offset within the file limit")

    helper = args.via[0] if args.via else None
    if helper is not None and not express_paths._valid_name(helper):
        parser.error("Use --via with one local function name")

    report = express_imports.review(
        args.root, source=source, app=args.app[0], handler=args.handler[0], target=args.target[0],
        target_source=sibling, target_start_byte=int(offset),
        source_sha256=args.source_sha256[0], target_sha256=args.target_sha256[0], helper=helper,
        reexport_source=reexport, reexport_sha256=reexport_pin)
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        print("Express import | " + report["status"])
        _express_routes(report["routes"])
        if helper is not None:
            print(f"Required helper | {_text(helper)}")
        if site := report.get("reexport_site"):
            print(f"Re-export | {_text(site['source'])}:{site['line']} "
                  f"{_text(site['original'])} as {_text(site['exported'])}")
        for call, destination in zip(report["calls"], report["path"][1:], strict=True):
            alias = "" if call["source"] == call["target_source"] else f" via {_text(call['local'])}"
            print(f"  {_text(call['source'])}:{call['line']} | {_text(call['caller'])} "
                  f"-> {_text(call['target_source'])}:{destination['line']} "
                  f"{_text(call['callee'])}{alias}")
        if report["reasons"]:
            print("Review gaps | " + ", ".join(report["reasons"]))
        print(" ".join(report["limitations"]))
    return 0 if report["status"] == "path_found" else 3


def _express(args, target):
    from scripts.express_entries import discover as discover_express

    report = discover_express(args.root, args.source[0], args.app[0],
                              handler=args.handler[0] if args.handler else None, target=target)
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        _express_summary(report)
    if target is not None:
        reviews = [report["path_review"]] if args.handler else report["handler_reviews"]
        if not reviews or any(row["status"] != "path_found" or row["reasons"] for row in reviews):
            return 3
    return 0 if report["status"] == "candidates" else 3


def main(argv=None):
    parser = _Parser(prog="depreach routes", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, metavar="ROOT")
    parser.add_argument("--framework", action="append", default=[], choices=("fastapi", "express"),
                        help="Route framework (default fastapi)")
    parser.add_argument("--source", action="append", required=True, help="Python, JS or TS file relative to ROOT")
    parser.add_argument("--app", action="append", required=True, help="Top-level application binding name")
    parser.add_argument("--handler", action="append", default=[], help="FastAPI handler for --depends or Express handler for --target")
    parser.add_argument("--depends", action="count", default=0,
                        help="Review immediate providers for --handler or all handlers with --target")
    parser.add_argument("--provider", action="append", default=[], help="Review one listed provider with --target")
    parser.add_argument("--target", action="append", default=[], help="Local function, e.g. lib.parse for FastAPI or parse for Express")
    parser.add_argument("--via", action="append", default=[], metavar="HELPER",
                        help="Require one named local helper in a pinned Express sibling or npm review")
    parser.add_argument("--npm-reviewed-targets", type=Path, action="append", help="Trusted external npm catalog")
    parser.add_argument("--catalog-sha256", action="append", help="Independent digest of the review catalog")
    parser.add_argument("--target-index", action="append", help="One-based npm target number")
    parser.add_argument("--component-ref", action="append", help="Exact npm installation reference or auto")
    parser.add_argument("--inventory-sha256", action="append", help="Expected npm inventory input digest")
    parser.add_argument("--npm-archive-cache", type=Path, action="append", help="External offline npm archive cache")
    parser.add_argument("--reexport-source", action="append", default=[],
                        help="Explicit sibling forwarding the Express target under a named alias")
    parser.add_argument("--reexport-sha256", action="append", default=[],
                        help="Expected SHA-256 of --reexport-source")
    parser.add_argument("--target-source", action="append", default=[], help="Express sibling file exporting --target")
    parser.add_argument("--source-sha256", action="append", default=[], help="Expected SHA-256 of the handler file")
    parser.add_argument("--target-sha256", action="append", default=[], help="Expected SHA-256 of the sibling file")
    parser.add_argument("--target-start-byte", action="append", default=[], help="Start of the exported declaration in bytes")
    parser.add_argument("--json", action="count", default=0, help="Print the full structured evidence")
    args = parser.parse_args(argv)
    if len(args.source) != 1 or len(args.app) != 1 or len(args.target) > 1:
        parser.error("Select one source, one app and at most one target")
    target = args.target[0] if args.target else None
    if len(args.framework) > 1:
        parser.error("Select at most one framework")
    if len(args.via) > 1:
        parser.error("Supply --via at most once")
    if args.reexport_source or args.reexport_sha256:
        if not args.target_source or len(args.reexport_source) != 1 or len(args.reexport_sha256) != 1:
            parser.error("Supply --reexport-source and --reexport-sha256 once with a pinned Express import")
    package = (args.npm_reviewed_targets, args.catalog_sha256, args.target_index,
               args.component_ref, args.inventory_sha256, args.npm_archive_cache)
    if any(package):
        if (args.framework != ["express"] or args.target or args.target_source or args.target_sha256
                or args.target_start_byte or args.depends or args.provider or args.json > 1
                or any(not values or len(values) != 1 for values in (*package, args.handler, args.source_sha256))):
            parser.error("Select one Express handler, source hash, npm catalog and digest, target index, "
                         "component reference, inventory digest and offline archive cache only")
        return _express_package(parser, args)
    pins = (args.target_source, args.source_sha256, args.target_sha256, args.target_start_byte)
    if any(pins) or args.via:
        if (args.framework != ["express"] or len(args.handler) != 1 or target is None
                or args.depends or args.provider or args.json > 1 or any(len(values) != 1 for values in pins)):
            parser.error("Express import review requires --framework express, --handler, --target, "
                         "--target-source, --source-sha256, --target-sha256 and --target-start-byte once each")
        return _express_import(parser, args)
    if args.framework == ["express"]:
        if args.depends or args.provider or len(args.handler) > len(args.target):
            parser.error("Express accepts --target with an optional --handler and no injection flags")
        return _express(args, target)
    if args.handler or args.provider:
        if len(args.handler) != 1 or args.depends != 1 or len(args.provider) != len(args.target):
            parser.error("Use --handler with --depends and optionally one --provider with one --target")
        report = discover(args.root, args.source[0], args.app[0], handler=args.handler[0], depends=True,
                          provider=args.provider[0] if args.provider else None, target=target)
    else:
        if args.depends and (args.depends != 1 or target is None):
            parser.error("Use --depends once with a target or a selected handler")
        report = discover(args.root, args.source[0], args.app[0], target=target,
                          all_handlers=target is not None, depends=bool(args.depends))
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        _summary(report, target)

    if report["status"] != "candidates" or not report["entries"]:
        return 3
    injections = [report["injection_review"]] if args.handler else report.get("injection_reviews", [])
    if any(row["status"] not in {"providers_found", "none_found"} for row in injections):
        return 3
    if target is not None:
        if args.handler:
            reviews = [report["provider_path_review"]]
        else:
            reviews = report["handler_reviews"] + report.get("provider_path_reviews", [])
        if not reviews or any(row["status"] not in {"path_found", "no_path_found"} or row["reasons"]
                              for row in reviews):
            return 3
    return 0
