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


def _summary(report, target):
    entries = report["entries"]
    print(f"FastAPI discovery | {report['status']} | {len(entries)} routes")
    if report["reasons"]:
        print("Discovery gaps | " + ", ".join(report["reasons"]))
    if target is None:
        for entry in entries:
            print(f"{entry['verb']} {_text(entry['route'])} | {_text(entry['function'])} (line {entry['line']})")
    else:
        print("Local target | " + _text(target))
        for review in report["handler_reviews"]:
            handler = _text(review["handler"]) if review["handler"] else "Unsupported handler"
            for route in review["routes"]:
                print(f"{route['verb']} {_text(route['route'])} | {handler} (line {route['line']})")
            detail = [review["status"]]
            if review["path"]:
                detail.append(" -> ".join(map(_text, review["path"])))
            if review["reasons"]:
                detail.append("Gaps | " + ", ".join(review["reasons"]))
            print("  " + " | ".join(detail))
    print("Static evidence only. Runtime dispatch and exploitability are unverified.")


def main(argv=None):
    parser = _Parser(prog="depreach routes", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, metavar="ROOT")
    parser.add_argument("--source", action="append", required=True, help="Python file relative to ROOT")
    parser.add_argument("--app", action="append", required=True, help="Top-level FastAPI binding name")
    parser.add_argument("--target", action="append", default=[], help="Qualified local function, e.g. lib.parse")
    parser.add_argument("--json", action="store_true", help="Print the full structured evidence")
    args = parser.parse_args(argv)
    if len(args.source) != 1 or len(args.app) != 1 or len(args.target) > 1:
        parser.error("Select one source, one app and at most one target")
    target = args.target[0] if args.target else None
    report = discover(args.root, args.source[0], args.app[0], target=target, all_handlers=target is not None)
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        _summary(report, target)

    if report["status"] != "candidates" or not report["entries"]:
        return 3
    if target is not None:
        reviews = report["handler_reviews"]
        if not reviews or any(row["status"] not in {"path_found", "no_path_found"} or row["reasons"]
                              for row in reviews):
            return 3
    return 0
