"""Discover FastAPI routes and optionally review paths to one local Python function offline."""
import argparse
import json
from pathlib import Path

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


def _injection_summary(report):
    review = report["injection_review"]
    handler = _text(review["handler"]) if review["handler"] else "Unsupported handler"
    print(f"Immediate Depends | {handler} | {review['status']}")
    for site in review["providers"]:
        origin = site["origin"]
        if site["parameter"] is not None:
            origin += " " + _text(site["parameter"])
        print(f"  {_text(site['function'])} (line {site['line']}) | {origin} | Depends line {site['depends_line']}")
    if review["reasons"]:
        print("Injection gaps | " + ", ".join(review["reasons"]))
    if "provider_path_review" in report:
        path = report["provider_path_review"]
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
        _injection_summary(report)
    elif target is None:
        for entry in entries:
            print(f"{entry['verb']} {_text(entry['route'])} | {_text(entry['function'])} (line {entry['line']})")
    else:
        print("Local target | " + _text(target))
        for review in report["handler_reviews"]:
            handler = _text(review["handler"]) if review["handler"] else "Unsupported handler"
            for route in review["routes"]:
                print(f"{route['verb']} {_text(route['route'])} | {handler} (line {route['line']})")
            _path_summary(review)
    print("Static evidence only. Runtime dispatch and exploitability are unverified.")


def main(argv=None):
    parser = _Parser(prog="depreach routes", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, metavar="ROOT")
    parser.add_argument("--source", action="append", required=True, help="Python file relative to ROOT")
    parser.add_argument("--app", action="append", required=True, help="Top-level FastAPI binding name")
    parser.add_argument("--handler", action="append", default=[], help="Qualified handler for --depends")
    parser.add_argument("--depends", action="count", default=0, help="List immediate Depends sites for --handler")
    parser.add_argument("--provider", action="append", default=[], help="Review one listed provider with --target")
    parser.add_argument("--target", action="append", default=[], help="Qualified local function, e.g. lib.parse")
    parser.add_argument("--json", action="store_true", help="Print the full structured evidence")
    args = parser.parse_args(argv)
    if len(args.source) != 1 or len(args.app) != 1 or len(args.target) > 1:
        parser.error("Select one source, one app and at most one target")
    target = args.target[0] if args.target else None
    if args.handler or args.depends or args.provider:
        if len(args.handler) != 1 or args.depends != 1 or len(args.provider) != len(args.target):
            parser.error("Use --handler with --depends and optionally one --provider with one --target")
        report = discover(args.root, args.source[0], args.app[0], handler=args.handler[0], depends=True,
                          provider=args.provider[0] if args.provider else None, target=target)
    else:
        report = discover(args.root, args.source[0], args.app[0], target=target, all_handlers=target is not None)
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        _summary(report, target)

    if report["status"] != "candidates" or not report["entries"]:
        return 3
    if args.depends and report["injection_review"]["status"] not in {"providers_found", "none_found"}:
        return 3
    if target is not None:
        reviews = [report["provider_path_review"]] if args.depends else report["handler_reviews"]
        if not reviews or any(row["status"] not in {"path_found", "no_path_found"} or row["reasons"]
                              for row in reviews):
            return 3
    return 0
