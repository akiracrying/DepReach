"""Read the static CocoaPods lock projection without loading Podfiles or podspecs."""
import re

import yaml

from scripts.go_graph import _cyclic
from scripts.pnpm_lock import _LockLoader
from scripts.purl_catalog import REGISTRIES, _MUTABLE, _NAME, _SUBSPEC
from scripts.review_catalog import _text


_MAX_BYTES = 16 * 1024 * 1024
_MAX_SPECS = 10_000
_MAX_LINKS = 50_000
_FIELDS = {"PODS", "DEPENDENCIES", "SPEC REPOS", "SPEC CHECKSUMS", "PODFILE CHECKSUM",
           "EXTERNAL SOURCES", "CHECKOUT OPTIONS", "COCOAPODS"}
_VERSION = re.compile(r"[0-9]+(?:\.[0-9a-zA-Z]+(?:-[0-9a-zA-Z]+)*)*")
_TERM = re.compile(r"(>=|<=|!=|~>|=|>|<)? *([0-9a-zA-Z.-]+)")
_CHECKSUM = re.compile(r"[0-9a-f]{40}")
_NON_STRING = re.compile(
    r"true|false|yes|no|on|off|null|~|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}"
    r"|0x[0-9a-f_]+|0b[01_]+|[0-9][0-9_]*(?:\.[0-9]*(?:e[+-]?[0-9]+)?)?", re.I | re.ASCII)


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported Podfile.lock")


class _Loader(_LockLoader):
    """Reuse the bounded, non-constructing lock reader and reject ambiguous names."""

    def compose_node(self, parent, index):
        node = super().compose_node(parent, index)
        if not isinstance(node, yaml.ScalarNode):
            return node
        _require(node.style in (None, "'", '"') and node.start_mark.line == node.end_mark.line)
        # Psych can read plain scalar names as booleans, null, dates or numbers.
        # Ignore the type of opaque options such as :submodules: true.
        option = isinstance(index, yaml.ScalarNode) and index.value.startswith(":")
        if node.style is None and not option:
            _require(not _NON_STRING.fullmatch(node.value))
        return node


def valid_version(text):
    return _text(text, 256, _VERSION) and not _MUTABLE.search(text)


def _segments(version):
    numeric, pre = [], []
    for part in re.findall("[0-9]+|[a-zA-Z]+", version):
        if not pre and part.isdigit():
            numeric.append(int(part))
        else:
            pre.append((part.isalpha(), part if part.isalpha() else int(part)))
    release = numeric.copy()
    while numeric and numeric[-1] == 0:
        numeric.pop()
    return (numeric, not pre, pre), release


def _matches(version, op, bound):
    current, release = _segments(version)
    required, bump = _segments(bound)
    # CocoaPods Core 1.17 compares the original spelling only as a
    # tiebreaker for strict inequalities. In particular 1.0.0 == 1.0
    # and 1.0.0 > 1.0 can both be true.
    if op == "~>":
        if len(bump) > 1:
            bump.pop()
        bump[-1] += 1
        upper = ".".join(map(str, bump))
        if current[2] or "-" in version:
            version = ".".join(map(str, release))
        return current >= required and (current[0], version) < (bump, upper)
    if op == "<":
        return (current, version) < (required, bound)
    if op == ">":
        return (current, version) > (required, bound)
    return {"=": current == required, "!=": current != required,
            ">=": current >= required, "<=": current <= required}[op]


def _terms(requirement):
    _require(_text(requirement, 4096) and requirement.count(",") < 32)
    for term in requirement.split(","):
        match = _TERM.fullmatch(term.strip(" "))
        _require(match and valid_version(match[2]))
        yield match[1] or "=", match[2]


def satisfies(version, requirement):
    """Check all terms, including syntax after an unsatisfied term."""
    _require(valid_version(version))
    terms = list(_terms(requirement)) if requirement != "" else [(">=", "0")]
    return all(_matches(version, op, bound) for op, bound in terms)


def _name(name):
    root, slash, subspec = name.partition("/")
    _require(_text(root, 214, _NAME))
    if slash:
        _require(_text(subspec, 512) and all(_text(part, 128, _SUBSPEC) for part in subspec.split("/")))
    return root


def _split(row):
    _require(_text(row, 8192))
    name, separator, value = row.partition(" (")
    _name(name)
    if not separator:
        return name, ""
    _require(value.endswith(")") and len(value) > 1)
    return name, value[:-1]


def _declarations(rows, families, external, *, roots=False):
    names, seen = set(), set()
    for row in rows:
        name, constraint = _split(row)
        _require(row not in seen)
        seen.add(row)
        family = _name(name)
        if constraint.startswith("from "):
            _require(roots and len(constraint) > 5)
            external.add(family)
        elif family in families:
            # A family has one version even if only its subspecs appear.
            # Checking that version never adds a link to a sibling.
            _require(satisfies(families[family], constraint))
        elif constraint:
            # Keep dangling declarations, but never let them hide malformed terms.
            list(_terms(constraint))
        names.add(name)
    return names


def _sources(data, families, external):
    for section in ("EXTERNAL SOURCES", "CHECKOUT OPTIONS"):
        for name, options in data.get(section, {}).items():
            _require(name in families and type(options) is dict and options
                     and all(_text(k, 128) and _text(v, 8192) for k, v in options.items()))
            external.add(name)
    public, listed = set(), set()
    for repo, names in data.get("SPEC REPOS", {}).items():
        _require(_text(repo, 2048) and type(names) is list)
        destination = public if repo in ("trunk", REGISTRIES["cocoapods"]) else external
        for name in names:
            _require(type(name) is str and name in families and name not in listed)
            listed.add(name)
            destination.add(name)
    _require(public.isdisjoint(external))
    return public


def _project(data):
    _require(type(data) is dict and data.keys() <= _FIELDS)
    pods, requested = data.get("PODS"), data.get("DEPENDENCIES", [])
    _require(type(pods) is list and len(pods) <= _MAX_SPECS and type(requested) is list
             and len(requested) <= _MAX_LINKS)
    for field in ("SPEC REPOS", "SPEC CHECKSUMS", "EXTERNAL SOURCES", "CHECKOUT OPTIONS"):
        _require(type(data.get(field, {})) is dict)
    if "COCOAPODS" in data:
        _require(valid_version(data["COCOAPODS"]))
    if "PODFILE CHECKSUM" in data:
        _require(_text(data["PODFILE CHECKSUM"], 40, _CHECKSUM))

    versions, families, deps = {}, {}, {}
    remaining = _MAX_LINKS - len(requested)
    for row in pods:
        if type(row) is dict:
            _require(len(row) == 1)
            (row, children), = row.items()
        else:
            children = []
        name, version = _split(row)
        _require(valid_version(version) and name not in versions
                 and families.setdefault(_name(name), version) == version
                 and type(children) is list and len(children) <= remaining)
        versions[name] = version
        deps[name] = children
        remaining -= len(children)

    external = set()
    roots = _declarations(requested, families, external, roots=True)
    edges = {name: _declarations(rows, families, external) for name, rows in deps.items()}
    _require(not _cyclic({name: [dep for dep in children if dep in versions] for name, children in edges.items()}))
    public = _sources(data, families, external)
    checksums = data.get("SPEC CHECKSUMS", {})
    _require(all(name in families and _text(value, 40, _CHECKSUM) for name, value in checksums.items()))
    return {"versions": versions, "roots": roots, "edges": edges, "public": public,
            "external": external, "checksums": checksums, "unverified": 0}


def read_lock(text):
    """Retain exact spec names, declaration edges and disjoint source identities."""
    try:
        _require(type(text) is str and len(text) <= _MAX_BYTES and len(text.encode("utf-8")) <= _MAX_BYTES)
        return _project(yaml.load(text, Loader=_Loader))
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError, TypeError, IndexError):
        # YAML diagnostics can contain source URLs, credentials and local paths.
        raise ValueError("Invalid or unsupported Podfile.lock") from None
