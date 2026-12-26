"""Prepare a single, offline Go module update from verified release receipts.

Restrict the graph to stable, explicitly selected versions and the directives
module, go and require. Never resolve a missing minimum or run the Go tool.
Accept ASCII, LF or CRLF per file, unquoted lowercase paths, numeric fields
of up to 16 digits and an exact indirect annotation. Require canonical,
ordered h1 sum lines, including any retained history. Preserve final newlines.
"""
import re
from dataclasses import dataclass

from scripts import go_graph, go_list, go_releases


_MAX_MODULES = 63  # One additional lookup for the candidate release.
_MAX_MOD = 256 * 1024
_MAX_SUM = 4 * 1024 * 1024
_MAX_LINES = 16_384
_NUMBER = r"(?:0|[1-9][0-9]{0,15})"
_STABLE = re.compile(rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_GO = re.compile(rf"1\.({_NUMBER})(?:\.({_NUMBER}))?")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?")


class Blocked(ValueError):
    """Only fixed, non-sensitive failure codes leave this contract."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _check(condition, reason):
    if not condition:
        raise Blocked(reason)


def _lines(raw, limit, reason):
    _check(type(raw) is bytes and raw, reason)
    _check(len(raw) <= limit and raw.count(b"\n") + int(not raw.endswith(b"\n")) <= _MAX_LINES,
           "go_file_limit")
    separator = b"\r\n" if b"\r" in raw else b"\n"
    body = raw.replace(separator, b"\n")
    _check(body.count(b"\n") == raw.count(separator)
           and not re.search(rb"[^\x20-\x7e\t\n]", body), reason)
    return body.decode("ascii").removesuffix("\n").split("\n"), separator


def _module(name, *, local=False):
    if (not go_list._path(name) or name != name.lower() or "+" in name or "~" in name
            or any(_DEVICE.fullmatch(part) for part in name.split("/"))):
        return False
    host, slash, _ = name.partition("/")
    if not local and not slash:
        return False
    if (not local or "." in host) and not go_list._HOST.fullmatch(host):
        return False
    if host == "gopkg.in":
        return bool(slash and re.search(rf"\.v{_NUMBER}$", name))
    last = name.rsplit("/", 1)[-1]
    return (not re.fullmatch(r"v[0-9.]+", last)
            or bool(re.fullmatch(r"v(?:[2-9]|[1-9][0-9]+)", last)))


def _valid(name, version):
    return (_module(name) and type(version) is str and _STABLE.fullmatch(version)
            and go_list._version(name, version))


def _order(version):
    return tuple(map(int, version[1:].split(".")))


def _language(value):
    match = _GO.fullmatch(value)
    _check(match and int(match[1]) >= 17, "go_language_unsupported")
    minor = int(match[1])
    # From Go 1.21 onwards the language version precedes the first release.
    patch = int(match[2]) if match[2] else (-1 if minor >= 21 else 0)
    return minor, patch


@dataclass
class _Manifest:
    name: str
    language: tuple[int, int]
    requires: dict[str, tuple[str, bool]]
    offsets: dict[str, int]


def _parse(raw, *, root=False):
    reason = "go_mod_invalid"
    lines, separator = _lines(raw, _MAX_MOD, reason)
    module = language = block_start = None
    requires, offsets = {}, {}
    offset = 0
    for line in lines:
        start = offset
        offset += len(line) + len(separator)
        code, delimiter, comment = line.partition("//")
        fields = code.split()
        if not fields:
            continue
        _check(not delimiter or code.endswith((" ", "\t")), reason)
        annotation = comment.strip()
        indirect = annotation == "indirect"
        _check(indirect or not annotation.lower().startswith("indirect"), reason)
        if block_start is not None:
            if fields == [")"]:
                _check(not indirect and len(requires) > block_start, reason)
                block_start = None
                continue
        elif fields == ["require", "("]:
            _check(not indirect, reason)
            block_start = len(requires)
            continue
        elif fields[0] == "module":
            _check(not indirect and module is None and len(fields) == 2
                   and _module(fields[1], local=root), reason)
            module = fields[1]
            continue
        elif fields[0] == "go":
            _check(not indirect and language is None and len(fields) == 2, reason)
            language = _language(fields[1])
            continue
        else:
            _check(fields[0] == "require", "go_directive_unsupported")
            fields = fields[1:]
        _check(len(fields) == 2 and _valid(*fields), reason)
        name, version = fields
        _check(name not in requires, "go_requirement_duplicate")
        _check(len(requires) < _MAX_MODULES, "go_module_limit")
        requires[name] = version, indirect
        # ASCII tokens and a uniform separator make this an exact byte offset.
        offsets[name] = start + len(code.rstrip()) - len(version)
    _check(module and language and block_start is None, reason)
    _check(module not in requires, "go_graph_cycle")
    return _Manifest(module, language, requires, offsets)


def _digest(value, reason):
    _check(type(value) is str, reason)
    try:
        go_releases._checksum(value)
    except ValueError:
        raise Blocked(reason) from None


def _sums(raw):
    reason = "go_sum_invalid"
    lines, separator = _lines(raw, _MAX_SUM, reason)
    rows = {}
    previous = None
    for line in lines:
        fields = line.split(" ")
        _check(len(fields) == 3, reason)
        name, version, digest = fields
        metadata = version.endswith("/go.mod")
        version = version.removesuffix("/go.mod")
        _check(_valid(name, version), reason)
        _digest(digest, reason)
        # Go sorts first by module, then by semantic version, then by suffix.
        key = name, _order(version), metadata
        _check(key not in rows, "go_sum_duplicate")
        _check(previous is None or previous < key, reason)
        rows[key] = digest, line
        previous = key
    return rows, separator


def _release(lookup, name, version, rows, *, candidate=False):
    # Artifact failures propagate to the caller with their own diagnostic codes.
    release = lookup(name, version)
    _check(release is not None, "go_release_unavailable")
    reason = "go_release_invalid"
    _check(type(release) is tuple and len(release) == 2, reason)
    raw, receipt = release
    _check(type(receipt) is dict and receipt.get("Path") == name and receipt.get("Version") == version,
           reason)
    for field, suffix in (("Sum", ""), ("GoModSum", "/go.mod")):
        digest = receipt.get(field)
        _digest(digest, reason)
        key = name, _order(version), bool(suffix)
        if key in rows:
            _check(rows[key][0] == digest, "go_sum_mismatch")
        else:
            _check(candidate, "go_sum_missing")
            rows[key] = digest, f"{name} {version}{suffix} {digest}"
    manifest = _parse(raw)
    _check(manifest.name == name, reason)
    return manifest


def _graph(root, modules, *, prior=None):
    """Check all declared minima, including indirect requirements of parents."""
    edges = {}
    for name, manifest in modules.items():
        _check(manifest.language <= root.language, "go_language_incompatible")
        edges[name] = set(manifest.requires)
        for child, (minimum, _) in manifest.requires.items():
            _check(child != root.name, "go_graph_cycle")
            _check(child in root.requires, "go_graph_incomplete")
            _check(minimum == root.requires[child][0] or (child, minimum) == prior, "go_graph_conflict")
    _check(not go_graph._cyclic(edges), "go_graph_cycle")
    direct = {name for name, (_, indirect) in root.requires.items() if not indirect}
    pending = list(direct)
    seen = set(direct)
    while pending:
        for child in edges[pending.pop()]:
            if child not in seen:
                pending.append(child)
                seen.add(child)
    _check(len(seen) == len(modules), "go_graph_disconnected")
    return len(direct), len(direct) + sum(map(len, edges.values()))


def prepare(mod: bytes, sums: bytes, name: str, version: str, *, lookup) -> tuple[bytes, bytes, dict]:
    """Return prospective bytes and aggregate evidence, without filesystem access.

    The caller supplies verified .mod bytes and matching receipts. Historical
    sums remain opaque except for syntax and uniqueness. Both active hashes
    must match for each selected release, including pre-existing candidate rows.
    """
    root = _parse(mod, root=True)
    _check(_valid(name, version) and name in root.requires, "go_target_invalid")
    current = root.requires[name][0]
    old, new = _order(current), _order(version)
    _check(new[0] == old[0] and new > old, "go_not_upgrade")
    rows, separator = _sums(sums)
    original_count = len(rows)
    modules = {path: _release(lookup, path, selected, rows)
               for path, (selected, _) in root.requires.items()}
    direct, edges = _graph(root, modules)

    candidate = _release(lookup, name, version, rows, candidate=True)
    _check(candidate.requires == modules[name].requires, "go_requirements_changed")
    modules[name] = candidate
    start = root.offsets[name]
    updated = mod[:start] + version.encode("ascii") + mod[start + len(current):]
    _graph(_parse(updated, root=True), modules, prior=(name, current))
    output = separator.join(rows[key][1].encode("ascii") for key in sorted(rows))
    if sums.endswith(separator):
        output += separator
    _check(len(output) <= _MAX_SUM and len(rows) <= _MAX_LINES, "go_file_limit")
    return updated, output, {
        "status": "verified", "modules": len(modules), "direct": direct,
        "indirect": len(modules) - direct, "edges": edges,
        "releases": len(modules) + 1, "sums_added": len(rows) - original_count,
    }
