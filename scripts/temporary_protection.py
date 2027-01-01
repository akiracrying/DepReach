"""Preview one host-reviewed bytes limit without importing or modifying the target."""
import argparse
import ast
from datetime import datetime, timezone
from difflib import unified_diff
from hashlib import sha256
import json
import keyword
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from scripts.discovery import _declaration_stream, check_path
from scripts.mitigations import _date
from scripts.polyglot import _invalid_constant, _unique
from scripts.reach_entrypoints import _DEVICE, _root


_FIELDS = {"source", "original_sha256", "function", "parameter", "module", "callee",
           "advisory", "owner", "review_by", "max_bytes", "fallback"}


def _require(condition):
    if not condition:
        raise ValueError("Preview withheld")


def _read(path, limit):
    check_path(path)
    info = path.lstat()
    with _declaration_stream(path, limit, expected_file=(info.st_dev, info.st_ino)) as (stream, size):
        raw = stream.read(size + 1)
    _require(len(raw) == size)
    return raw


def _local(path):
    path = Path(path)
    _require(not str(path).startswith(("\\\\", "//")) and ".." not in path.parts
             and not (path.drive and not path.is_absolute()))
    _require(all(part.isprintable() and ":" not in part and not part.endswith((" ", "."))
                 and not _DEVICE.fullmatch(part.split(".")[0])
                 for part in path.parts if part != path.anchor))
    return path.absolute()


def _rule(raw, source):
    rule = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    _require(type(rule) is dict and rule.keys() == _FIELDS and rule["source"] == source)
    _require(type(rule["max_bytes"]) is int and 1 <= rule["max_bytes"] <= 16 * 1024 * 1024
             and rule["fallback"] is None)
    _require(_date(rule["review_by"]) >= datetime.now(timezone.utc).date())
    for key in ("owner", "advisory"):
        _require(isinstance(rule[key], str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}", rule[key]))
    names = [rule[k] for k in ("function", "parameter", "callee")]
    _require(isinstance(rule["module"], str) and len(rule["module"]) <= 256)
    for name in names + rule["module"].split("."):
        _require(isinstance(name, str) and name.isascii() and len(name) <= 128 and name.isidentifier()
                 and not keyword.iskeyword(name) and not name.startswith("__"))
    _require(len(set(names)) == 3 and not {"len", "bytes"}.intersection(names))
    return rule


def _guard(rule, newline):
    return f"    if len({rule['parameter']}) > {rule['max_bytes']}:{newline}        return None{newline}"


def _candidate(text, rule):
    # Match the entire module, including the import. No other bindings or decorators.
    _require(text.isascii() and all(c.isprintable() or c in "\r\n" for c in text) and "#" not in text)
    newline = "\r\n" if "\r\n" in text else "\n"
    _require(text.endswith(newline) and not set("\r\n").intersection(text.replace(newline, "")))
    expected = ("from {module} import {callee}\n"
                "def {function}({parameter}: bytes):\n"
                "    return {callee}({parameter})\n").format(**rule)
    tree = ast.parse(text)
    _require(ast.dump(tree) == ast.dump(ast.parse(expected)))
    statement = tree.body[1].body[0]
    lines = text.splitlines(keepends=True)
    index = statement.lineno - 1
    _require(statement.col_offset == 4 and lines[index].startswith("    return ")
             and statement.end_lineno == statement.lineno)
    lines.insert(index, _guard(rule, newline))
    changed = "".join(lines)
    ast.parse(changed)
    return changed


def _export(root, destination, candidate, report, check_inputs):
    from scripts.temporary_protection_demo import Withheld, _publish

    destination = _local(destination)
    parent = _root(destination.parent)
    _require(not parent.resolve(strict=True).is_relative_to(root.resolve(strict=True)))
    _require(not os.path.lexists(destination))
    payload = (json.dumps(report, sort_keys=True) + "\n").encode()
    with TemporaryDirectory(prefix=".preview-", dir=parent) as work:
        staged = Path(work) / "export"
        staged.mkdir(mode=0o700)
        files = {"candidate.py": candidate, "review.json": payload}
        for name, data in files.items():
            with (staged / name).open("xb") as stream:
                stream.write(data)
        check_inputs()
        _require(set(item.name for item in staged.iterdir()) == set(files))
        _require(_read(staged / "review.json", len(payload)) == payload)
        saved = _read(staged / "candidate.py", len(candidate))
        _require(saved == candidate and sha256(saved).hexdigest() == report["candidate_sha256"])
        try:
            _publish(staged, destination)
        except Withheld as exc:
            raise ValueError("Exclusive publication unavailable") from exc


class UnknownFix(ValueError):
    """No explicit upstream no-fix evidence."""


def preview(root, source, rule_path, choice, *, inverse=False, candidate_dir=None,
            risk_report=None, risk_scope=None):
    """The sole suggestion is a literal selector. All other inputs come from the host."""
    _require(type(inverse) is bool and (risk_report is None) == (risk_scope is None))
    _require(risk_report is None or (not inverse and candidate_dir is None))
    _require(type(choice) is str and choice == "limit_bytes")
    _require(isinstance(source, str) and len(source) <= 512 and source.endswith(".py")
             and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part) for part in source.split("/")))
    root = _root(_local(root))
    path = _local(root / source)
    external = _local(rule_path)
    check_path(external)
    _require(external.suffix == ".json" and not external.resolve(strict=True).is_relative_to(root.resolve()))
    trusted = _read(external, 8192)
    rule = _rule(trusted, source)
    limit = 16384 + (len(_guard(rule, "\r\n")) if inverse else 0)
    raw = _read(path, limit)
    text = raw.decode("utf-8")
    original = text
    if inverse:
        guard = _guard(rule, "\r\n" if "\r\n" in text else "\n")
        _require(text.count(guard) == 1)
        original = text.replace(guard, "", 1)
    _require(len(original) <= 16384 and rule["original_sha256"] == sha256(original.encode()).hexdigest())
    protected = _candidate(original, rule)
    # A matching digest alone would allow the guard at the wrong position.
    if inverse:
        _require(protected.encode() == raw)
    candidate = original if inverse else protected
    patch = "".join(unified_diff(text.splitlines(True), candidate.splitlines(True),
                                 "a/" + source, "b/" + source))
    report = dict(original_sha256=sha256(raw).hexdigest(), candidate_sha256=sha256(candidate.encode()).hexdigest(),
                  diff=patch)

    def check_inputs():
        current = _read(path, limit)
        _require(current == raw and sha256(current).hexdigest() == report["original_sha256"])
        _require(_read(external, 8192) == trusted)

    if risk_report is not None:
        from scripts import protection_evidence
        try:
            protection_evidence.check(root, risk_report, risk_scope, rule, trusted)
        except protection_evidence.UnknownFix as exc:
            raise UnknownFix from exc
    if candidate_dir is None:
        check_inputs()
    else:
        _export(root, candidate_dir, candidate.encode(), report, check_inputs)
    return report


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error("Expected one root, --source, --rule and --choice limit_bytes")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root")
    parser.add_argument("--inverse", action="count", default=0,
                        help="Preview the exact inverse on an already protected file. No authorization or edits.")
    parser.add_argument("--candidate-dir", action="append", default=[], metavar="DIR",
                        help="Export candidate.py and review.json to a new directory outside the project")
    parser.add_argument("--risk-report", action="append", default=[], metavar="DIR",
                        help="Bind a forward preview to a trusted offline CI report")
    parser.add_argument("--risk-scope", action="append", default=[], metavar="FILE",
                        help="External host selection for one open risk")
    for option in ("--source", "--rule", "--choice"):
        parser.add_argument(option, required=True, action="append")
    args = parser.parse_args(argv)
    if (args.inverse > 1 or len(args.candidate_dir) > 1
            or any(len(values) != 1 for values in (args.source, args.rule, args.choice))):
        parser.error("Repeated selection")
    if args.risk_report or args.risk_scope:
        if len(args.risk_report) != 1 or len(args.risk_scope) != 1 or args.inverse or args.candidate_dir:
            parser.error("Use both risk flags once in forward preview mode")
    try:
        result = preview(args.root, args.source[0], args.rule[0], args.choice[0], inverse=bool(args.inverse),
                         candidate_dir=args.candidate_dir[0] if args.candidate_dir else None,
                         risk_report=args.risk_report[0] if args.risk_report else None,
                         risk_scope=args.risk_scope[0] if args.risk_scope else None)
    except UnknownFix:
        print("Preview withheld. Upstream fix status is unknown.", file=sys.stderr)
        return 1
    except (OSError, ValueError, SyntaxError, RecursionError, OverflowError, TypeError, RuntimeError):
        print("Preview withheld. Check the trusted rule, selection and source.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
