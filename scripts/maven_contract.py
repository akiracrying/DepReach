"""Resolve a closed tree of literal Maven JAR dependencies without running Maven.

The only supported mediation is one explicit root management entry for one
transitive dependency. Shared artifacts and competing requests are rejected
even at identical versions, so a dependency tree never needs deduplication.
"""
from dataclasses import dataclass, field
from xml.parsers import expat

from scripts.maven_packages import LOOKUP_REASONS, valid_artifact, valid_group, valid_version


_MAX_POM = 256 * 1024
_MAX_PACKAGES = 63
_MAX_DEPTH = 24
_GAV = ("groupId", "artifactId", "version")
_DEFAULTS = {"type": "jar", "scope": "compile", "optional": "false"}
_SCALARS = {*_GAV, *_DEFAULTS, "modelVersion", "packaging"}
_NAMESPACES = {"http://maven.apache.org/POM/4.0.0", "https://maven.apache.org/POM/4.0.0"}
_SCHEMAS = {"http://maven.apache.org/xsd/maven-4.0.0.xsd", "https://maven.apache.org/xsd/maven-4.0.0.xsd"}
_POM = "maven_invalid_pom"


def _check(condition, reason=_POM):
    if not condition:
        raise ValueError(reason)


def _attributes(attrs):
    if not attrs:
        return
    namespace = attrs.get("xmlns")
    _check(namespace in _NAMESPACES and attrs.keys() <= {"xmlns", "xmlns:xsi", "xsi:schemaLocation"})
    if "xmlns:xsi" in attrs:
        _check(attrs["xmlns:xsi"] == "http://www.w3.org/2001/XMLSchema-instance")
    if "xsi:schemaLocation" in attrs:
        fields = attrs["xsi:schemaLocation"].split()
        _check("xmlns:xsi" in attrs and len(fields) == 2 and fields[0] == namespace and fields[1] in _SCHEMAS)


@dataclass
class _Tag:
    name: str
    start: int
    end: int = 0
    children: list = field(default_factory=list)


def _xml(raw):
    """Keep Expat byte offsets rather than searching for values in source or comments."""
    _check(type(raw) is bytes and raw)
    _check(len(raw) <= _MAX_POM, "maven_pom_limit")
    _check(b"\0" not in raw)
    if b"\r" in raw:
        rest = raw.replace(b"\r\n", b"")
        _check(b"\r" not in rest and b"\n" not in rest)
    parser = expat.ParserCreate("UTF-8")
    document = _Tag("", 0)
    stack, count = [document], 0

    def forbidden(*args):
        raise ValueError(_POM)

    def declaration(version, encoding, standalone):
        _check(version == "1.0" and (encoding is None or encoding.lower() == "utf-8"))

    def start(name, attrs):
        nonlocal count
        count += 1
        _check(count <= 512 and len(stack) <= 5, "maven_pom_limit")
        if len(stack) == 1:
            _check(name == "project")
            _attributes(attrs)
        else:
            _check(not attrs)
        node = _Tag(name, parser.CurrentByteIndex)
        stack[-1].children.append(node)
        stack.append(node)

    def end(name):
        stack.pop().end = parser.CurrentByteIndex

    def text(value):
        _check(stack[-1].name in _SCALARS or not value.strip(" \n\r\t"))

    parser.XmlDeclHandler = declaration
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = forbidden
    parser.ExternalEntityRefHandler = parser.ProcessingInstructionHandler = forbidden
    parser.StartCdataSectionHandler = forbidden
    try:
        raw.decode("utf-8-sig")
        parser.Parse(raw, True)
    except (expat.ExpatError, UnicodeError, LookupError, OverflowError):
        raise ValueError(_POM) from None
    _check(len(document.children) == 1)
    return document.children[0]


def _fields(node, required, optional=()):
    values = {item.name: item for item in node.children}
    _check(len(values) == len(node.children) and set(required) <= values.keys() <= {*required, *optional})
    return values


def _token(raw, node):
    _check(not node.children)
    chunk = raw[node.start:node.end].partition(b">")[2]
    value = chunk.strip()
    _check(value and value.isascii() and len(value) <= 255)
    start = node.end - len(chunk.lstrip())
    return value.decode("ascii"), (start, start + len(value))


def _coordinate(raw, fields):
    group, _ = _token(raw, fields["groupId"])
    artifact, _ = _token(raw, fields["artifactId"])
    version, span = _token(raw, fields["version"])
    _check(valid_group(group) and valid_artifact(artifact) and valid_version(version), "maven_invalid_identity")
    return (group, artifact, version), span


def _dependencies(raw, container):
    requests, spans = {}, {}
    _check(len(container.children) <= _MAX_PACKAGES, "maven_package_limit")
    for node in container.children:
        _check(node.name == "dependency")
        fields = _fields(node, _GAV, _DEFAULTS)
        for key, default in _DEFAULTS.items():
            _check(key not in fields or _token(raw, fields[key])[0] == default, "maven_unsupported_dependency")
        (group, artifact, version), span = _coordinate(raw, fields)
        key = group, artifact
        _check(key not in requests, "maven_duplicate_dependency")
        requests[key] = version
        spans[key] = span
    return requests, spans


@dataclass
class _Pom:
    gav: tuple
    requires: dict
    spans: dict
    managed: dict
    container: _Tag | None


def _parse(raw, *, project=False):
    optional = {"packaging", "dependencies"}
    if project:
        optional.add("dependencyManagement")
    fields = _fields(_xml(raw), ("modelVersion", *_GAV), optional)
    _check(_token(raw, fields["modelVersion"])[0] == "4.0.0")
    _check("packaging" not in fields or _token(raw, fields["packaging"])[0] == "jar")
    gav, _ = _coordinate(raw, fields)
    container = fields.get("dependencies")
    requests, spans = _dependencies(raw, container) if container else ({}, {})
    _check(not project or requests, "maven_no_dependencies")
    managed = {}
    if "dependencyManagement" in fields:
        entry = _fields(fields["dependencyManagement"], ("dependencies",))
        managed, tokens = _dependencies(raw, entry["dependencies"])
        _check(len(managed) == 1 and not managed.keys() & requests.keys(), "maven_invalid_management")
        spans.update(tokens)
    return _Pom(gav, requests, spans, managed, container)


def _release(lookup, key, version):
    try:
        raw = lookup(*key, version)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) else ""
        raise ValueError(reason if reason in LOOKUP_REASONS else "maven_lookup_failed") from None
    _check(raw is not None, "maven_package_missing")
    model = _parse(raw)
    _check(model.gav == (*key, version), "maven_identity_mismatch")
    return model


def _patch(old, new):
    major, minor, patch = old.split(".")
    first, second, target = new.split(".")
    return (major, minor) == (first, second) and int(target) > int(patch)


def _graph(project, lookup):
    root = _parse(project, project=True)
    selected, active = {}, {root.gav[:2]}

    def visit(model, depth):
        children = []
        for key, requested in model.requires.items():
            _check(key not in active, "maven_graph_cycle")
            if key in selected:
                raise ValueError("maven_duplicate_dependency" if selected[key].gav[2] == requested
                                 else "maven_dependency_conflict")
            _check(depth < _MAX_DEPTH and len(selected) < _MAX_PACKAGES, "maven_package_limit")
            version = root.managed.get(key, requested)
            _check(version == requested or _patch(requested, version), "maven_invalid_management")
            selected[key] = _release(lookup, key, version)
            active.add(key)
            children.append(visit(selected[key], depth + 1))
            active.remove(key)
        return {**dict(zip(_GAV, model.gav)), "type": "jar", "classifier": "", "optional": False,
                "scope": "compile" if depth else "", "children": children}

    tree = visit(root, 0)
    _check(root.managed.keys() <= selected.keys(), "maven_invalid_management")
    return root, selected, tree


def resolve(project: bytes, *, lookup) -> dict:
    """Project only a fully verified, unambiguous dependency tree."""
    return _graph(project, lookup)[2]


def _insert(raw, container, key, version):
    """Insert a single management block before the existing direct dependencies."""
    group, artifact = key
    lines = [(0, "<dependencyManagement>"), (1, "<dependencies>"), (2, "<dependency>"),
             (3, f"<groupId>{group}</groupId>"), (3, f"<artifactId>{artifact}</artifactId>"),
             (3, f"<version>{version}</version>"), (2, "</dependency>"),
             (1, "</dependencies>"), (0, "</dependencyManagement>")]
    offset = container.start
    prefix, newline, base = raw[:offset].rpartition(b"\n")
    if newline and not base.strip():
        newline = b"\r\n" if prefix.endswith(b"\r") else newline
        child = raw[offset:container.children[0].start].rpartition(b"\n")[2]
        unit = child[len(base):] if child.startswith(base) and not child.strip() else b""
        unit = unit or base or b"  "
        separator = newline + base
    else:
        separator = unit = b""
    added = len(lines) * len(separator) + sum(level * len(unit) + len(text) for level, text in lines)
    _check(len(raw) + added <= _MAX_POM, "maven_pom_limit")
    block = separator.join(unit * level + text.encode("ascii") for level, text in lines)
    return raw[:offset] + block + separator + raw[offset:]


def prepare(project: bytes, group: str, artifact: str, version: str, *, lookup) -> tuple[bytes, dict]:
    """Pin one direct release or manage one transitive release in the root POM."""
    key = group, artifact
    _check(valid_group(group) and valid_artifact(artifact) and valid_version(version), "maven_target_invalid")
    root, selected, _ = _graph(project, lookup)
    direct = key in root.requires
    _check(key in selected and (direct or not root.managed or key in root.managed), "maven_target_invalid")
    current = selected[key]
    prior = current.gav[2]
    _check(_patch(prior, version), "maven_not_patch_upgrade")
    candidate = _release(lookup, key, version)
    _check(list(candidate.requires.items()) == list(current.requires.items()), "maven_requirements_changed")

    if key in root.spans:
        start, end = root.spans[key]
        updated = project[:start] + version.encode("ascii") + project[end:]
    else:
        updated = _insert(project, root.container, key, version)
    checked = _parse(updated, project=True)
    expected = root.requires.copy()
    if direct:
        expected[key] = version
    _check(checked.gav == root.gav and checked.requires == expected
           and checked.managed == (root.managed if direct else {key: version}), "maven_edit_mismatch")
    # Every selected coordinate has exactly one incoming declaration by construction.
    return updated, {"strategy": "maven_direct_pin" if direct else "maven_transitive_management",
                     "previous_version": prior, "packages_checked": len(selected) + 1,
                     "incoming_requirements": 1}
