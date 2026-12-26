"""Bounded declaration-only Maven and NuGet inventory, with no build-system evaluation."""
import io
import re
import stat
from pathlib import Path

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from packageurl import PackageURL

from scripts.polyglot import _Inventory, _ROOT


_MAX_BYTES = 4 * 1024 * 1024
_MAX_ELEMENTS = 50000
_MAX_DEPTH = 48
_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_MAVEN_VERSION = re.compile(r"[0-9][A-Za-z0-9]*(?:[._+-][A-Za-z0-9]+)*")
_NUGET_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){0,3}(?:-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?"
                            r"(?:\+[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?")
_PROPERTY = re.compile(r"\$\{([A-Za-z0-9_][A-Za-z0-9_.-]*)\}")
_MAVEN_NS = {"", "http://maven.apache.org/POM/4.0.0", "https://maven.apache.org/POM/4.0.0"}
_MSBUILD_NS = {"", "http://schemas.microsoft.com/developer/msbuild/2003"}


def _read(path):
    for location in (*reversed(path.absolute().parents), path.absolute()):
        info = location.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Linked XML inputs are unsupported")
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
        raise ValueError("Expected a regular XML input within the size limit")
    with path.open("rb") as stream:
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("XML input exceeds size limit")
    return raw


def _parse(raw, name, namespaces):
    depth = count = 0
    try:
        reader = ElementTree.iterparse(io.BytesIO(raw), events=("start", "end"),
                                       forbid_dtd=True, forbid_entities=True, forbid_external=True)
        for event, node in reader:
            if event == "start":
                depth += 1
                count += 1
                if count > _MAX_ELEMENTS or depth > _MAX_DEPTH:
                    raise ValueError("XML node or depth limit exceeded")
                if len(node.attrib) > 128 or any(len(v) > 8192 for v in node.attrib.values()):
                    raise ValueError("XML attribute limit exceeded")
                prefix, _, tag = node.tag.rpartition("}")
                if count == 1:
                    namespace = prefix
                    if tag != name or prefix.removeprefix("{") not in namespaces:
                        raise ValueError("Unexpected XML document root or namespace")
                if prefix != namespace:
                    raise ValueError("Mixed XML namespaces are unsupported")
            else:
                depth -= 1
                node.tag = node.tag.rpartition("}")[2]
                if len(node.text or "") > 8192 or len(node.tail or "") > 8192:
                    raise ValueError("XML text limit exceeded")
    except (DefusedXmlException, ElementTree.ParseError, UnicodeError, LookupError):
        raise ValueError("Malformed or unsafe XML inventory") from None
    return reader.root


def _child(node, name):
    values = node.findall(name)
    if len(values) > 1:
        raise ValueError("Duplicate XML declaration field")
    return values[0] if values else None


def _text(node, name, default=""):
    value = _child(node, name)
    if value is None:
        return default
    if len(value):
        raise ValueError("Expected scalar XML declaration field")
    return (value.text or "").strip()


def _store(inv, rows, key, value):
    if key in rows:
        inv.reasons.add("duplicate_or_conflicting_declarations")
        rows[key] = None
    else:
        rows[key] = value


def _resolve(value, properties):
    # Resolve a bounded chain of single property names only. Do not interpolate
    # strings, evaluate expressions, consult the environment or walk a parent.
    for _ in range(8):
        ref = _PROPERTY.fullmatch(value)
        if not ref:
            return value
        value = properties.get(ref[1], "")
    return ""


def _maven_properties(project):
    properties = {}
    section = _child(project, "properties")
    if section is not None:
        for prop in section:
            if prop.tag in properties:
                raise ValueError("Duplicate Maven property")
            if not prop.tag.startswith(("env.", "settings.", "project.", "pom.", "java.", "user.")):
                properties[prop.tag] = (prop.text or "").strip() if not len(prop) else ""
    for field in ("groupId", "artifactId", "version"):
        properties["project." + field] = _text(project, field)
    return properties


def _maven_key(inv, row, properties):
    group = _resolve(_text(row, "groupId"), properties)
    artifact = _resolve(_text(row, "artifactId"), properties)
    kind = _resolve(_text(row, "type", "jar"), properties)
    if _text(row, "scope") == "import":
        inv.reasons.add("maven_bom_import_not_resolved")
    elif kind != "jar" or _child(row, "classifier") is not None:
        inv.reasons.add("maven_variant_unmodeled")
    elif not _ID.fullmatch(group) or not _ID.fullmatch(artifact):
        inv.reasons.add("maven_coordinate_unresolved")
    else:
        return group, artifact
    return None


def _maven(inv, project):
    inv.reasons.discard("dev_scope_not_distinguishable")
    for name in ("parent", "profiles", "build", "modules", "repositories"):
        if _child(project, name) is not None:
            inv.reasons.add(f"maven_{name}_not_evaluated")
    props = _maven_properties(project)
    managed, declarations = {}, {}
    management = _child(project, "dependencyManagement")
    if management is not None:
        for row in management.findall("dependencies/dependency"):
            key = _maven_key(inv, row, props)
            if key:
                _store(inv, managed, key, row)
    for row in project.findall("dependencies/dependency"):
        key = _maven_key(inv, row, props)
        if key:
            _store(inv, declarations, key, row)
    for key, row in declarations.items():
        if row is None or (key in managed and managed[key] is None):
            continue
        defaults = managed.get(key)
        inherited = defaults is not None and _child(row, "version") is None
        scope = _text(defaults, "scope", "compile") if defaults is not None else "compile"
        scope = _resolve(_text(row, "scope", scope), props)
        if scope == "test" and not inv.include_dev:
            continue
        if scope not in ("compile", "runtime", "provided", "test") or _child(row, "systemPath") is not None:
            inv.reasons.add("maven_scope_unmodeled")
            continue
        version = _resolve(_text(defaults if inherited else row, "version"), props)
        exact = version.startswith("[") and version.endswith("]")
        if exact:
            version = version[1:-1]
        if (not _MAVEN_VERSION.fullmatch(version) or version.upper().endswith("-SNAPSHOT")
                or re.search(r"\.[xX](?:\.|$)", version)):
            inv.reasons.add("maven_version_unresolved")
            continue
        if not exact:
            inv.reasons.add("maven_version_mediation_unknown")
        ref = inv.add(PackageURL(type="maven", namespace=key[0], name=key[1], version=version),
                      scope=scope, version_source="dependencyManagement" if inherited else "direct",
                      requirement="exact" if exact else "preferred")
        inv.link(_ROOT, [ref])


def _packages_config(inv, packages):
    # packages.config is a flat list of installed-package declarations. A row
    # can be transitive and allowedVersions constrains updates, not this pin.
    inv.reasons.discard("dev_scope_not_distinguishable")
    inv.reasons.add("nuget_packages_config_graph_unknown")
    declarations = {}
    for row in packages:
        name, version = row.get("id", ""), row.get("version", "")
        framework = row.get("targetFramework", "")
        dev = row.get("developmentDependency", "false").lower()
        if (row.tag != "package" or not _ID.fullmatch(name) or not _NUGET_VERSION.fullmatch(version)
                or (framework and not _ID.fullmatch(framework)) or dev not in ("true", "false")):
            inv.reasons.add("nuget_package_unmodeled")
            continue
        _store(inv, declarations, (name.lower(), framework.lower()), (name, version, framework, dev))
    for value in declarations.values():
        if value is None:
            continue
        name, version, framework, dev = value
        if dev == "true" and not inv.include_dev:
            continue
        inv.add(PackageURL(type="nuget", name=name, version=version),
                framework=framework or "unspecified", development_dependency=dev)


def _project(inv, project):
    inv.reasons.add("msbuild_not_evaluated")
    declarations = {}
    groups = set(project.findall("ItemGroup"))
    for parent in project.iter():
        if parent.tag in ("Import", "ProjectReference", "GlobalPackageReference", "Choose", "Target"):
            inv.reasons.add("msbuild_external_or_dynamic_input")
        for row in parent.findall("PackageReference"):
            name = row.get("Include", "")
            # Only direct unconditional ItemGroups qualify. No MSBuild property
            # evaluation, SDK resolution, central package lookup or file access.
            if (parent not in groups or "Condition" in parent.attrib
                    or {"Condition", "Update", "Remove", "VersionOverride"} & row.attrib.keys()
                    or _child(row, "VersionOverride") is not None or not _ID.fullmatch(name)):
                inv.reasons.add("nuget_package_reference_unmodeled")
                for key in ("Include", "Update", "Remove"):
                    if row.get(key):
                        declarations[row.get(key).lower()] = None
                continue
            node = _child(row, "Version")
            if node is not None and (node.attrib or "Version" in row.attrib):
                inv.reasons.add("nuget_version_ambiguous")
                declarations[name.lower()] = None
                continue
            version = row.get("Version", _text(row, "Version")).strip()
            if not (version.startswith("[") and version.endswith("]") and _NUGET_VERSION.fullmatch(version[1:-1])):
                inv.reasons.add("nuget_minimum_version_only" if _NUGET_VERSION.fullmatch(version)
                                else "nuget_version_unresolved")
                declarations[name.lower()] = None
                continue
            _store(inv, declarations, name.lower(), (name, version[1:-1]))
    for item in declarations.values():
        if item:
            name, version = item
            ref = inv.add(PackageURL(type="nuget", name=name, version=version), requirement="exact")
            inv.link(_ROOT, [ref])


def read_xml_inventory(path, *, include_dev=True):
    """Return a CycloneDX projection of declarations with explicit limits."""
    path = Path(path)
    if path.name == "pom.xml":
        kind, root, namespaces, adapter = "pom", "project", _MAVEN_NS, _maven
    elif path.name == "packages.config":
        kind, root, namespaces, adapter = "packages.config", "packages", {""}, _packages_config
    elif path.suffix.lower() in (".csproj", ".fsproj", ".vbproj"):
        kind, root, namespaces, adapter = "PackageReference", "Project", _MSBUILD_NS, _project
    else:
        raise ValueError("Unsupported XML inventory filename")
    raw = _read(path)
    inv = _Inventory("maven" if kind == "pom" else "nuget-xml", include_dev)
    inv.reasons.add("transitive_closure_not_established")
    adapter(inv, _parse(raw, root, namespaces))
    result = inv.export(raw)
    result["depreach"].update(evidence="declaration", manifest_kind=kind)
    return result
