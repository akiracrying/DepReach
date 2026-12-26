"""Bind reviewed Ruby definitions to an unambiguous pure-Ruby Bundler graph."""
from collections import Counter, defaultdict, deque
import re

from packageurl import PackageURL

from scripts.build_calls import require
from scripts.review_catalog import _ID, _SHA, _exact, _text


_MAX_FILES = 256
_MAX_FILE = 1 << 20
_MAX_TOTAL = 8 << 20
_MAX_TARGETS = 4096
_MAX_GEMS = 4096
_MAX_EDGES = 32768
_SECTIONS = {"GEM", "PLATFORMS", "DEPENDENCIES", "CHECKSUMS", "RUBY VERSION", "BUNDLED WITH"}
_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
_VERSION = r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}"
_SPEC = re.compile(rf"    ({_NAME}) \(({_VERSION})\)")
_DEPENDENCY = re.compile(rf"({_NAME})(?: \(([^()]+)\))?")
_TERM = re.compile(rf"(~>|!=|>=|<=|=|<|>)? *({_VERSION})")
_CHECKSUM = re.compile(rf"  ({_NAME}) \(({_VERSION})\) sha256=[0-9a-f]{{64}}")
_CONSTANT = re.compile(r"[A-Z][A-Za-z0-9_]{0,127}")
_METHOD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}[!?]?")


def _numeric(version):
    return tuple(int(part) for part in version.split("."))


def _matches(version, constraint):
    # RubyGems compares numeric releases after discarding trailing zeros.
    # Preserve the precision of the requirement for the pessimistic upper bound.
    actual = _numeric(version)
    for term in constraint.split(","):
        match = _TERM.fullmatch(term.strip())
        require(match)
        op, text = match.groups()
        wanted = _numeric(text)
        size = max(len(actual), len(wanted))
        left = actual + (0,) * (size - len(actual))
        right = wanted + (0,) * (size - len(wanted))
        if op == "~>":
            pivot = max(0, len(wanted) - 2)
            require(left >= right and left[:pivot + 1] == right[:pivot + 1])
        elif op in {None, "="}:
            require(left == right)
        elif op == "!=":
            require(left != right)
        elif op in {">", ">="}:
            require(left > right or op == ">=" and left == right)
        else:
            require(left < right or op == "<=" and left == right)


def _sections(raw):
    require(raw.count(b"\n") <= 65536)
    sections = {}
    current = None
    for line in raw.decode("utf-8-sig").replace("\r\n", "\n").split("\n"):
        if not line:
            continue
        require(len(line) <= 1024 and line.isascii() and line.isprintable())
        if line.startswith(" "):
            require(current is not None)
            current.append(line)
        else:
            require(line in _SECTIONS and line not in sections)
            current = sections[line] = []
    require(sections.get("PLATFORMS") == ["  ruby"] and sections.get("DEPENDENCIES"))
    if "BUNDLED WITH" in sections:
        rows = sections["BUNDLED WITH"]
        require(len(rows) == 1 and re.fullmatch(rf"   {_VERSION}", rows[0]))
    if "RUBY VERSION" in sections:
        rows = sections["RUBY VERSION"]
        require(len(rows) == 1 and re.fullmatch(rf"   ruby {_VERSION}(?:p[0-9]+)?", rows[0]))
    return sections


def _locked(raw):
    sections = _sections(raw)
    gems = sections.get("GEM", [])
    require(len(gems) >= 3 and gems[0] in {"  remote: https://rubygems.org", "  remote: https://rubygems.org/"}
            and gems[1] == "  specs:")
    versions, pending = {}, []
    parent = None
    for line in gems[2:]:
        if spec := _SPEC.fullmatch(line):
            parent, version = spec.groups()
            require(parent not in versions and len(versions) < _MAX_GEMS)
            versions[parent] = version
        else:
            require(parent and line.startswith("      "))
            pending.append((parent, line[6:]))
    for line in sections["DEPENDENCIES"]:
        require(line.startswith("  "))
        pending.append((None, line[2:]))
    require(len(pending) <= _MAX_EDGES)

    # Start at the declared roots only. A cycle or orphan cannot become a
    # supported source just because its version occurs among the specs.
    edges, incoming = defaultdict(set), Counter()
    for parent, declaration in pending:
        dep = _DEPENDENCY.fullmatch(declaration)
        require(dep)
        child, constraint = dep.groups()
        require(child in versions and child not in edges[parent])
        if constraint:
            _matches(versions[child], constraint)
        edges[parent].add(child)
        incoming[child] += 1
    queue = deque([None])
    reached = 0
    while queue:
        for child in edges.get(queue.popleft(), ()):
            incoming[child] -= 1
            if not incoming[child]:
                reached += 1
                queue.append(child)
    require(reached == len(versions))

    if "CHECKSUMS" in sections:
        # These are gem archive checksums, never source file digests.
        seen = set()
        for row in sections["CHECKSUMS"]:
            item = _CHECKSUM.fullmatch(row)
            require(item and item[1] not in seen and versions.get(item[1]) == item[2])
            seen.add(item[1])
        require(seen == versions.keys())
    return {PackageURL(type="gem", name=name, version=version).to_string() for name, version in versions.items()}


def _owner(name):
    require(_text(name, 512) and all(_CONSTANT.fullmatch(part) for part in name.split("::")))


def _symbol_owner(symbol):
    require(_text(symbol, 512))
    name, _, method = symbol.partition(".")
    _owner(name)
    require(_METHOD.fullmatch(method))
    return name


def _targets(items, files):
    require(isinstance(items, list) and 1 <= len(items) <= _MAX_TARGETS)
    targets, seen = defaultdict(list), set()
    for item in items:
        require(_exact(item, {"purl", "advisory", "symbol"}))
        purl, advisory, symbol = item["purl"], item["advisory"], item["symbol"]
        owner = _symbol_owner(symbol)
        require(owner in files and purl == files[owner]["purl"] and purl != "root"
                and _text(advisory, 192, _ID) and (advisory, symbol) not in seen)
        seen.add((advisory, symbol))
        targets[purl, advisory].append(symbol)
    return dict(targets)


def load(inputs, path, catalog, sources):
    """Read the fixed lock and reviewed content addresses without evaluating a Gemfile."""
    require(path.name == "Gemfile.lock")
    raw, lock_digest = inputs.capture(path, inventory=True)
    doc, digest = inputs.document(catalog, 1 << 20)
    require(_exact(doc, {"schema", "lock_sha256", "platform", "entry", "files", "targets"})
            and type(doc["schema"]) is int and doc["schema"] == 1
            and doc["lock_sha256"] == lock_digest and doc["platform"] == "ruby"
            and isinstance(doc["files"], list) and 2 <= len(doc["files"]) <= _MAX_FILES)
    allowed = _locked(raw) | {"root"}
    files = {}
    remaining = _MAX_TOTAL
    for item in doc["files"]:
        require(_exact(item, {"purl", "owner", "sha256"}))
        purl, owner, sha = item["purl"], item["owner"], item["sha256"]
        _owner(owner)
        require(owner not in files and _text(purl, 512) and purl in allowed and _text(sha, 64, _SHA))
        source, actual = inputs.capture(sources / (sha + ".rb"), min(remaining, _MAX_FILE))
        require(actual == sha and source and b"\x00" not in source)
        source.decode("utf-8")
        remaining -= len(source)
        files[owner] = {"purl": purl, "sha256": sha, "source": source}
    entry = _symbol_owner(doc["entry"])
    require(entry in files and files[entry]["purl"] == "root")
    targets = _targets(doc["targets"], files)
    inputs.confirm()
    return {"files": files, "entry": doc["entry"], "targets": targets,
            "review_sha256": digest, "lock_sha256": lock_digest, "platform": doc["platform"]}
