"""Prepare one exact net8.0 package pin from a verified local release lookup."""
import json
import re
from codecs import BOM_UTF8
from dataclasses import dataclass

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from scripts.nuget_packages import valid_name, valid_sha512, valid_spec, valid_version


_LIMIT = 63  # Leave a lookup for the candidate release.
_PROJECT = "nuget_project_invalid"
_LOCK = "nuget_lock_invalid"
_DEPENDENCIES = "nuget_dependency_mismatch"
_RELEASE = "nuget_release_invalid"
_PROPERTIES = {
    "TargetFramework": {"net8.0"},
    "RestorePackagesWithLockFile": {"true"},
    "Nullable": {"enable", "disable"},
    "ImplicitUsings": {"enable", "disable"},
    "OutputType": {"Exe", "Library"},
}
_FEED_ERRORS = {
    "nuget_package_missing", "nuget_invalid_identity", "nuget_package_hash_mismatch",
    "nuget_invalid_manifest", "nuget_unsafe_feed", "nuget_feed_changed",
    "nuget_invalid_package", "nuget_invalid_nuspec", "nuget_package_limit",
}


def _check(condition, reason):
    if not condition:
        raise ValueError(reason)


def _text(raw, limit, reason):
    _check(type(raw) is bytes and 0 < len(raw) <= limit, reason)
    try:
        return raw.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError(reason) from None


@dataclass
class _Project:
    text: str
    requests: dict[str, str]
    offsets: dict[str, tuple[int, int]]
    last: re.Match


def _project(raw):
    text = _text(raw, 256 * 1024, _PROJECT)
    try:
        root = ElementTree.fromstring(text, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ElementTree.ParseError, DefusedXmlException, LookupError, ValueError):
        raise ValueError(_PROJECT) from None
    # Work in character offsets in the original UTF-8 document. Mask comments
    # so example references and version strings in them never become edits.
    code = re.sub(r"<!--.*?-->", lambda m: " " * len(m[0]), text, flags=re.DOTALL)
    body = re.sub(r"""^<\?xml\s+version=['"]1\.0['"](?:\s+encoding=['"]utf-8['"])?\s*\?>""",
                  "", code, flags=re.IGNORECASE)
    _check(not any(marker in body for marker in ("<?", "<!", "&", "\ufeff"))
           and not re.search(r"\sxmlns[:\s=]", body), _PROJECT)
    _check(root.tag == "Project" and root.attrib == {"Sdk": "Microsoft.NET.Sdk"} and len(root) == 2
           and {group.tag for group in root} == {"PropertyGroup", "ItemGroup"}, _PROJECT)
    for group in (root, *root):
        _check((group is root or not group.attrib) and not (group.text or "").strip(), _PROJECT)
        _check(all(not (child.tail or "").strip() for child in group), _PROJECT)
    properties = root.find("PropertyGroup")
    keys = {item.tag for item in properties}
    _check("TargetFramework" in keys and len(keys) == len(properties), _PROJECT)
    for item in properties:
        _check(not item.attrib and not len(item) and item.text in _PROPERTIES.get(item.tag, ()), _PROJECT)

    items = root.find("ItemGroup")
    _check(0 < len(items) <= _LIMIT, "nuget_package_limit")
    tags = list(re.finditer(r"<PackageReference\s[^<>]*/>", code))
    _check(len(tags) == len(items), _PROJECT)
    requests, offsets = {}, {}
    for item, tag in zip(items, tags):
        _check(item.tag == "PackageReference" and not len(item) and item.text is None
               and set(item.attrib) == {"Include", "Version"}, _PROJECT)
        name, spec = item.attrib["Include"], item.attrib["Version"]
        _check(valid_name(name) and name.lower() not in requests, _PROJECT)
        exact = spec.startswith("[") and spec.endswith("]")
        version = spec[1:-1] if exact else spec
        _check(valid_version(version), _PROJECT)
        requests[name.lower()] = f"[{version}, {version}]" if exact else f"[{version}, )"
        token = re.search(r"""\sVersion\s*=\s*['"]([^'"]+)['"]""", tag[0])
        _check(token and token[1] == spec, _PROJECT)
        offsets[name.lower()] = tag.start() + token.start(1), tag.start() + token.end(1)
    return _Project(text, requests, offsets, tags[-1])


def _pin(raw, project, name, version):
    text = project.text
    if name.lower() in project.offsets:
        start, end = project.offsets[name.lower()]
        replacement = f"[{version}]"
    else:
        start = end = project.last.end()
        indent = re.search(r"(?:\r\n|\n|\r)[ \t]*\Z", text[:project.last.start()])
        prefix = indent[0] if indent else ""
        replacement = prefix + f'<PackageReference Include="{name}" Version="[{version}]" />'
    return (text[:start] + replacement + text[end:]).encode("utf-8-sig" if raw.startswith(BOM_UTF8) else "utf-8")


def _order(version):
    return tuple(map(int, version.split(".")))


def _range(value):
    """Canonicalize NuGet minima, exact pins and finite or single-sided intervals."""
    _check(valid_spec(value), _DEPENDENCIES)
    if valid_version(value):
        return "[", _order(value), None, ")"
    low, comma, high = value[1:-1].partition(",")
    if not comma:
        high = low
    low, high = low.strip(" "), high.strip(" ")
    return value[0], _order(low) if low else None, _order(high) if high else None, value[-1]


def _accepts(bounds, version):
    left, low, high, right = bounds
    current = _order(version)
    return ((low is None or current > low or current == low and left == "[")
            and (high is None or current < high or current == high and right == "]"))


def _dependencies(value):
    _check(type(value) is dict and len(value) <= _LIMIT, _DEPENDENCIES)
    dependencies = {}
    for name, spec in value.items():
        _check(valid_name(name) and name.lower() not in dependencies, _DEPENDENCIES)
        dependencies[name.lower()] = _range(spec)
    return dependencies


def _unique(items):
    result = dict(items)
    _check(len(items) == len(result), _LOCK)
    return result


def _number(token):
    # The sole number in this lock format is the file version.
    _check(token == "1", _LOCK)
    return 1


def _lock(raw, requests):
    text = _text(raw, 1024 * 1024, _LOCK)
    try:
        doc = json.loads(text, object_pairs_hook=_unique, parse_int=_number,
                         parse_float=_number, parse_constant=_number)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError(_LOCK) from None
    _check(type(doc) is dict and set(doc) == {"version", "dependencies"}
           and type(doc["version"]) is int and doc["version"] == 1, _LOCK)
    targets = doc["dependencies"]
    _check(type(targets) is dict and set(targets) == {"net8.0"}, _LOCK)
    rows = targets["net8.0"]
    _check(type(rows) is dict and rows, _LOCK)
    _check(len(rows) <= _LIMIT, "nuget_package_limit")
    packages, edges, direct = {}, {}, {}
    for name, row in rows.items():
        _check(valid_name(name) and name.lower() not in packages and type(row) is dict, _LOCK)
        key = name.lower()
        _check(row.get("type") in ("Direct", "Transitive") and valid_version(row.get("resolved"))
               and valid_sha512(row.get("contentHash")), _LOCK)
        fields = {"type", "resolved", "contentHash", "dependencies"}
        if row["type"] == "Direct":
            fields.add("requested")
            direct[key] = row.get("requested")
        _check(set(row) <= fields, _LOCK)
        packages[key] = name, row
        edges[key] = _dependencies(row.get("dependencies", {}))
    _check(direct == requests, "nuget_declaration_mismatch")
    for key, spec in direct.items():
        _check(_accepts(_range(spec), packages[key][1]["resolved"]), "nuget_declaration_mismatch")
    return doc, packages, edges


def _graph(packages, edges, roots):
    # With at most 63 packages a depth-first traversal stays bounded.
    active, visited = set(), set()

    def visit(key):
        _check(key not in active, "nuget_graph_cycle")
        if key in visited:
            return
        active.add(key)
        for child, bounds in edges[key].items():
            _check(child in packages, "nuget_graph_incomplete")
            _check(_accepts(bounds, packages[child][1]["resolved"]), "nuget_dependency_conflict")
            visit(child)
        active.remove(key)
        visited.add(key)

    for key in roots:
        visit(key)
    _check(len(visited) == len(packages), "nuget_graph_disconnected")


def _release(lookup, name, version, dependencies):
    try:
        row = lookup(name, version)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) else ""
        raise ValueError(reason if reason in _FEED_ERRORS else "nuget_lookup_failed") from None
    _check(type(row) is dict and set(row) == {"id", "version", "sha512", "dependencies"}
           and valid_name(row["id"]) and row["id"].lower() == name.lower()
           and row["version"] == version and valid_sha512(row["sha512"]), _RELEASE)
    _check(_dependencies(row["dependencies"]) == dependencies, _DEPENDENCIES)
    return row["sha512"]


def _members(text, offset):
    """Locate member spans after strict JSON validation, skipping entire sibling values."""
    decode = json.JSONDecoder().raw_decode
    space = re.compile(r"[ \t\r\n]*").match
    while True:
        key_start = space(text, offset + 1).end()  # after the opening brace or a comma
        if text[key_start] == "}":
            return
        key, key_end = decode(text, key_start)
        colon = space(text, key_end).end()
        start = space(text, colon + 1).end()
        _, end = decode(text, start)
        yield key, (key_start, key_end, start, end)
        offset = space(text, end).end()
        if text[offset] == "}":
            return


def _pin_lock(raw, name, fields):
    text = raw.decode("utf-8-sig")
    offset = len(text) - len(text.lstrip())
    for label in ("dependencies", "net8.0", name):
        offset = dict(_members(text, offset))[label][2]
    spans = dict(_members(text, offset))
    edits = []
    for key, (_, key_end, start, end) in spans.items():
        if key not in fields:
            continue
        token = json.dumps(fields[key])
        if key == "type" and "requested" not in spans:
            # A transitive entry gains one member. Match its sibling punctuation
            # and indentation, even if "type" was the final field in the object.
            first, second, *_ = spans.values()
            separator = text[first[3]:second[0]]
            token += separator + '"requested"' + text[key_end:start] + json.dumps(fields["requested"])
        edits.append((start, end, token))
    for start, end, token in reversed(edits):
        text = text[:start] + token + text[end:]
    return text.encode("utf-8-sig" if raw.startswith(BOM_UTF8) else "utf-8")


def prepare(project: bytes, lock: bytes, name: str, version: str, *, lookup) -> tuple[bytes, bytes, dict]:
    """Validate a closed restore graph and propose a patch pin without resolving new edges."""
    parsed = _project(project)
    requests = parsed.requests
    doc, packages, edges = _lock(lock, requests)
    _check(valid_name(name) and name.lower() in packages and valid_version(version), "nuget_target_invalid")
    key = name.lower()
    package, prior = packages[key]
    old, new = _order(prior["resolved"]), _order(version)
    _check(old[:2] == new[:2] and old < new, "nuget_not_patch_upgrade")
    _graph(packages, edges, requests)
    incoming = [children[key] for children in edges.values() if key in children]
    _check(all(_accepts(spec, version) for spec in incoming), "nuget_dependency_conflict")
    for package_id, (label, row) in packages.items():
        digest = _release(lookup, label, row["resolved"], edges[package_id])
        _check(digest == row["contentHash"], "nuget_content_hash_mismatch")
    digest = _release(lookup, package, version, edges[key])
    _check(digest != prior["contentHash"], _RELEASE)

    updated = _pin(project, parsed, package, version)
    requested = f"[{version}, {version}]"
    fields = {"type": "Direct", "requested": requested, "resolved": version, "contentHash": digest}
    encoded = _pin_lock(lock, package, fields)
    expected = {**requests, key: requested}
    doc["dependencies"]["net8.0"][package] = {**prior, **fields}
    _check(_project(updated).requests == expected, _PROJECT)
    _check(_lock(encoded, expected)[0] == doc, _LOCK)
    return updated, encoded, {
        "strategy": "nuget_direct_pin" if key in requests else "nuget_transitive_pin",
        "affected_id": package, "previous_version": prior["resolved"],
        "incoming_requirements": len(incoming), "packages_checked": len(packages),
    }
