"""Project public packages and independently approved edges from an opam switch."""
import re

from packageurl import PackageURL

from scripts.go_graph import _cyclic
from scripts.opam_version import key, valid_name


_ROOT = "depreach:root"
_GROUPS = ("installed", "compiler", "roots", "pinned")
_TOKEN = re.compile(r'[ \t\n]+|\r\n|#[^\r\n]*|[a-z-]+|[:\[\]]|"[A-Za-z0-9._+~-]{1,357}"')
_SHA = re.compile("[0-9a-f]{64}")
REASONS = frozenset({"opam_installation_unverified", "opam_parentage_incomplete", "opam_registry_unapproved",
                     "opam_unverified_package", "opam_pinned_package", "opam_missing_root",
                     "opam_unverified_compiler"})


def _require(ok):
    if not ok:
        raise ValueError("Invalid opam selection, approval or parser limit exceeded")


def _tokens(text):
    """Scan only flat selection fields. Reject escapes, overlays and unknown syntax."""
    _require(type(text) is str and len(text) <= 16 * 1024 * 1024)
    pos = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        _require(match)
        if text[pos] not in " \t\r\n#":
            yield match[0]
        pos = match.end()


def _selection(text):
    tokens = _tokens(text)
    _require(next(tokens, None) == "opam-version" and next(tokens, None) == ":"
             and next(tokens, None) in ('"2.0"', '"2.1"'))
    groups, spellings = {}, {}
    for field in tokens:
        _require(field in _GROUPS and field not in groups and next(tokens, None) == ":")
        group = groups[field] = {}
        token = next(tokens, None)
        multiple = token == "["
        if multiple:
            token = next(tokens, None)
        while not multiple or token != "]":
            _require(token and token.startswith('"') and len(group) < 10_000)
            name, _, version = token[1:-1].partition(".")
            _require(valid_name(name) and name not in group and spellings.setdefault(name.lower(), name) == name)
            key(version)
            group[name] = version
            if not multiple:
                break
            token = next(tokens, None)
    # Empty switches can omit empty fields. Root and compiler names alone
    # cannot describe a nonempty installation.
    _require("installed" in groups or not (groups.get("roots") or groups.get("compiler")))
    return {field: groups.get(field, {}) for field in _GROUPS}


def _approved(groups, packages, edges):
    installed = groups["installed"]
    _require(type(packages) is list and 0 < len(packages) <= len(installed))
    selected, identities = {}, {}
    for row in packages:
        _require(type(row) is dict and row.keys() == {"name", "version", "opam_sha256"})
        name, version, digest = row["name"], row["version"], row["opam_sha256"]
        # A pin overrides the entire name, even if its version has changed.
        _require(valid_name(name) and name not in selected and name not in groups["pinned"]
                 and name in installed and installed[name] == version
                 and type(digest) is str and _SHA.fullmatch(digest))
        selected[name] = digest
        identities[f"{name}.{version}"] = name
    _require(type(edges) is list and len(edges) <= 50_000)
    links = {name: set() for name in selected}
    for edge in edges:
        _require(type(edge) is dict and edge.keys() == {"from", "to"}
                 and all(type(value) is str and value in identities for value in edge.values()))
        parent, child = identities[edge["from"]], identities[edge["to"]]
        _require(child not in links[parent])
        links[parent].add(child)
    _require(not _cyclic(links))
    return selected, links


def read_opam(inv, text, *, packages=None, edges=None):
    """Keep anonymous counts until a separate review identifies exact public releases."""
    groups = _selection(text)
    counts = {field: len(group) for field, group in groups.items()}
    counts.update(approved=0, approved_roots=0, approved_compiler=0, edges=0)
    if packages is None:
        _require(edges is None)
        inv.reasons.add("opam_registry_unapproved")
    else:
        selected, links = _approved(groups, packages, [] if edges is None else edges)
        counts["approved"] = len(selected)
        refs = {}
        for name in sorted(selected):
            version = groups["installed"][name]
            root = groups["roots"].get(name) == version
            compiler = groups["compiler"].get(name) == version
            pkg = PackageURL(type="opam", name=name, version=version)
            refs[name] = inv.add(pkg, opam_sha256=selected[name], switch_root=str(root).lower(),
                                 compiler=str(compiler).lower())
            counts["approved_compiler"] += compiler
            if root:
                inv.link(_ROOT, [refs[name]])
                counts["approved_roots"] += 1
        for parent, children in links.items():
            counts["edges"] += len(children)
            for child in children:
                inv.link(refs[parent], [refs[child]])
    counts["other"] = counts["installed"] - counts["approved"]
    inv.reasons.update(("opam_installation_unverified", "opam_parentage_incomplete"))
    if counts["other"]:
        inv.reasons.add("opam_unverified_package")
    if counts["pinned"]:
        inv.reasons.add("opam_pinned_package")
    if counts["roots"] > counts["approved_roots"]:
        inv.reasons.add("opam_missing_root")
    if counts["compiler"] > counts["approved_compiler"]:
        inv.reasons.add("opam_unverified_compiler")
    return counts
