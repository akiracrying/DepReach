"""Read a bounded subset of Shards 0.20.0 metadata without resolving sources."""
import re

import yaml

from scripts.actions_yaml import valid_repository
from scripts.pnpm_lock import _LockLoader


_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,99}")
_PART = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_PART}\.{_PART}\.{_PART}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_LOCKED = re.compile(rf"({_VERSION.pattern})(?:\+git\.commit\.({_COMMIT.pattern}))?")
_TERM = re.compile(rf"(~>|>=|<=|!=|>|<|=)? *({_PART}(?:\.{_PART}){{0,2}})")
_REF = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.+/-]{0,254}")
_SCOPES = ("dependencies", "development_dependencies")
_TEXT = {"name", "version", "description", "crystal", "license"}
_LISTS = {"authors", "executables"}


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported Shards metadata")


class _Loader(_LockLoader):
    """Keep scalar spelling, reject aliases, duplicate keys and ambiguous YAML."""

    def compose_node(self, parent, index):
        _require(self.depth < 5 and self.node_count < 8192)
        node = super().compose_node(parent, index)
        if isinstance(node, yaml.ScalarNode):
            quote = node.style or ""
            start, end = node.start_mark, node.end_mark
            _require(quote in ("", "'", '"') and start.line == end.line and node.value.isprintable()
                     and start.buffer[start.index:end.index] == quote + node.value + quote)
        return node


def _document(raw, *, lock):
    _require(type(raw) is bytes and 0 < len(raw) <= (1 << 20 if lock else 128 << 10))
    try:
        text = raw.decode("utf-8-sig").replace("\r\n", "\n")
        _require(not re.search(r"[\r\x85\u2028\u2029\ufeff]|^%", text, re.M))
        # The writer records overrides in comments, which YAML loaders discard.
        _require(not lock or "#" not in text)
        data = yaml.load(text, Loader=_Loader)
    except (ValueError, yaml.YAMLError, RecursionError, OverflowError, TypeError, IndexError):
        raise ValueError("Invalid Shards YAML") from None
    _require(type(data) is dict)
    return data


def _terms(requirement):
    _require(type(requirement) is str and 0 < len(requirement) <= 256)
    if requirement == "*":
        return []
    parts = requirement.split(",")
    _require(len(parts) <= 16)
    terms = []
    for part in parts:
        match = _TERM.fullmatch(part.strip(" "))
        _require(match)
        op, number = match.groups()
        terms.append((op or "=", tuple(map(int, number.split(".")))))
    return terms


def matches(version: str, requirement: str) -> bool:
    """Compare stable numeric versions using Shards' comma conjunction and ~> prefix rules."""
    _require(type(version) is str and _VERSION.fullmatch(version))
    current = tuple(map(int, version.split(".")))
    for op, bound in _terms(requirement):
        # Missing trailing components compare equal to zero. For ~> the
        # original precision determines the required common prefix.
        target = bound + (0,) * (3 - len(bound))
        if op == "~>":
            prefix = bound[:-1] or bound
            if current < target or current[:len(prefix)] != prefix:
                return False
        elif not {"=": current == target, "!=": current != target, ">": current > target,
                  "<": current < target, ">=": current >= target, "<=": current <= target}[op]:
            return False
    return True


def validate(name: str, version: str, kind: str, value: str) -> None:
    """Validate syntax separately from whether the selected version satisfies each parent."""
    _require(type(name) is str and _NAME.fullmatch(name) and type(version) is str
             and _VERSION.fullmatch(version) and type(kind) is str and type(value) is str)
    if kind == "default":
        _require(value == "")
    elif kind == "version":
        _terms(value)
    elif kind == "commit":
        _require(_COMMIT.fullmatch(value) and value != "0" * 40)
    else:
        _require(kind in ("branch", "tag") and _REF.fullmatch(value) and ".." not in value
                 and all(part and not part.startswith(".") and not part.endswith((".", ".lock"))
                         for part in value.split("/")))


def _source(row):
    keys = row.keys() & {"github", "git", "path"}
    _require(len(keys) == 1)
    key, = keys
    value = row[key]
    _require(type(value) is str and 0 < len(value) <= 2048 and value == value.strip())
    if key == "github":
        _require(value.isascii() and valid_repository(value.lower()))
        value = "https://github.com/" + value.lower() + ".git"
    # Keep explicit Git origins byte-for-byte, even if Shards could rewrite
    # them. Only the build approval can establish a trusted public source.
    return {"git": None if key == "path" else value, "path": value if key == "path" else None}


def read(raw: bytes) -> dict:
    """Return exact lock entries. A flat selection alone supplies no graph edges."""
    data = _document(raw, lock=True)
    _require(list(data) == ["version", "shards"] and data["version"] == "2.0"
             and type(data["shards"]) is dict and len(data["shards"]) <= 512)
    locked = {}
    for name, row in data["shards"].items():
        _require(type(row) is dict and list(row) in (["git", "version"], ["path", "version"])
                 and type(row["version"]) is str)
        match = _LOCKED.fullmatch(row["version"])
        _require(match)
        version, commit = match.groups()
        _require(not commit or "git" in row)
        validate(name, version, "commit" if commit else "default", commit or "")
        locked[name] = {**_source(row), "version": version, "commit": commit}
    return locked


def _dependency(name, version, row):
    _require(type(row) is dict)
    source = _source(row)
    selectors = row.keys() - {"github", "git", "path"}
    _require(len(selectors) <= 1 and selectors <= {"tag", "branch", "commit", "version"})
    kind = next(iter(selectors), "default")
    value = row.get(kind, "")
    _require(source["path"] is None or kind in ("default", "version"))
    validate(name, version, kind, value)
    return {**source, "kind": kind, "value": value}


def manifest(raw: bytes) -> dict:
    """Keep root and development requirements separate. Never follow a local path."""
    data = _document(raw, lock=False)
    _require({"name", "version"} <= data.keys() <= _TEXT | _LISTS | {*_SCOPES, "targets", "libraries"})
    name, version = data["name"], data["version"]
    validate(name, version, "default", "")
    for key in data.keys() & _TEXT:
        _require(type(data[key]) is str)
    for key in data.keys() & _LISTS:
        _require(type(data[key]) is list and all(type(item) is str for item in data[key]))
    libraries, targets = data.get("libraries", {}), data.get("targets", {})
    _require(type(libraries) is dict and all(type(v) is str and v.strip() for v in libraries.values()))
    _require(type(targets) is dict and all(type(v) is dict and v.keys() == {"main"}
             and type(v["main"]) is str and v["main"] for v in targets.values()))
    result = {"name": name, "version": version}
    total = 0
    for key in _SCOPES:
        deps = data.get(key, {})
        _require(type(deps) is dict and total + len(deps) <= 512)
        total += len(deps)
        result[key] = {dep: _dependency(dep, version, row) for dep, row in deps.items()}
    _require(result["dependencies"].keys().isdisjoint(result["development_dependencies"]))
    return result
