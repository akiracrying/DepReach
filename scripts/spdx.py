"""Project local SPDX 2.2/2.3 package identities and explicit dependencies.

Never resolve document references, copy foreign identifiers, or use download
locations, checksums, comments or filenames to infer registry coordinates.
"""
import re


_LOCAL = re.compile(r"SPDXRef-[A-Za-z0-9.-]{1,512}")
_DOCUMENT = "SPDXRef-DOCUMENT"
_MAX_PACKAGES = 50_000
_MAX_RELATIONSHIPS = 100_000
_MAX_REFS = 128
_TYPES = {"cargo", "composer", "gem", "golang", "hex", "maven", "npm", "nuget", "pypi", "pub", "swift"}
_PREFIXES = {"golang": "go", "gem": "rubygems", "cargo": "crates.io", "composer": "packagist"}


def _local(value):
    return isinstance(value, str) and _LOCAL.fullmatch(value) is not None


def _array(data, key, limit):
    values = data.get(key, [])
    if not isinstance(values, list) or len(values) > limit:
        raise ValueError("Invalid or oversized SPDX list")
    return values


def _coordinate(row, locator):
    from scripts.polyglot import _cdx_package, _SEMVER, _VERSION

    if (not isinstance(locator, str) or len(locator) > 2048 or not locator.startswith("pkg:")
            or not locator.isascii() or not locator.isprintable()
            or re.search(r"[\s?#\\]|%(?!40|2[bB]|21)", locator)
            or any(part in ("", ".", "..") for part in locator.split("/"))):
        return None
    try:
        # A version must be present in the PURL itself. SPDX versionInfo
        # only corroborates the coordinate, never supplies missing data.
        package = _cdx_package({"purl": locator})
        if not package or package.type not in _TYPES or package.qualifiers or package.subpath:
            return None
        kind, namespace = package.type, package.namespace
        if kind == "golang" and not _SEMVER.fullmatch(package.version.removeprefix("v")):
            return None
        if kind in {"gem", "maven", "composer", "nuget"} and not _VERSION.fullmatch(
                package.version.removeprefix("v")):
            return None
        if namespace and kind not in {"golang", "npm", "maven", "composer", "swift"}:
            return None
        if namespace and kind not in {"golang", "swift"} and "/" in namespace:
            return None
        if namespace and (("@" in namespace) != (kind == "npm")):
            return None
        name = row.get("name", package.name)
        if not isinstance(name, str) or len(name) > 1024:
            return None
        # GitHub exports may prefix the declared name with its ecosystem.
        prefix, _, suffix = name.partition(":")
        if suffix and prefix in (kind, _PREFIXES.get(kind)):
            name = suffix
        if kind == "maven" and name == f"{namespace}:{package.name}":
            name = f"{namespace}/{package.name}"
        version = row.get("versionInfo", package.version)
        if not isinstance(version, str) or len(version) > 512:
            return None
        if kind == "golang" and version.removeprefix("v") == package.version.removeprefix("v"):
            version = package.version
        return _cdx_package({"name": name, "version": version, "purl": locator})
    except (ValueError, TypeError, UnicodeError):
        return None


def _package(row):
    refs = row.get("externalRefs", [])
    if not isinstance(refs, list) or len(refs) > _MAX_REFS:
        return None
    package = None
    for ref in refs:
        if not isinstance(ref, dict):
            return None
        if ref.get("referenceType") != "purl":
            continue
        if ref.get("referenceCategory") != "PACKAGE-MANAGER":
            return None
        candidate = _coordinate(row, ref.get("referenceLocator"))
        if candidate is None or (package and candidate != package):
            return None
        package = candidate
    return package


def _metadata_root(row):
    """A project may lack an ecosystem PURL, e.g. GitHub's repository element."""
    refs = row.get("externalRefs", [])
    if not isinstance(refs, list) or len(refs) > _MAX_REFS:
        return False
    for ref in refs:
        if not isinstance(ref, dict):
            return False
        if ref.get("referenceType") == "purl":
            locator = ref.get("referenceLocator")
            if not isinstance(locator, str) or not locator.startswith(("pkg:github/", "pkg:github.com/")):
                return False
    return True


def _relationships(inv, data):
    roots, edges = set(), []

    def local(value):
        if isinstance(value, str) and value.startswith("DocumentRef-"):
            inv.reasons.add("spdx_external_reference")
        return value if _local(value) else None

    for key in _array(data, "documentDescribes", _MAX_PACKAGES):
        roots.add(local(key))
    for row in _array(data, "relationships", _MAX_RELATIONSHIPS):
        if not isinstance(row, dict):
            raise ValueError("Invalid SPDX relationship")
        left, right = local(row.get("spdxElementId")), local(row.get("relatedSpdxElement"))
        kind = row.get("relationshipType")
        if kind == "DESCRIBES" and left == _DOCUMENT:
            roots.add(right)
        elif kind == "DESCRIBED_BY" and right == _DOCUMENT:
            roots.add(left)
        elif kind == "DEPENDS_ON":
            edges.append((left, right))
        elif kind == "DEPENDENCY_OF":
            edges.append((right, left))
        else:
            # Containment, build tooling and file relationships do not
            # establish a package dependency or an application root.
            inv.reasons.add("spdx_relationship_unmodeled")
    return roots, edges


def read_spdx(inventory, data) -> None:
    """Consume bounded JSON supplied by polyglot.read_lock, including GitHub's wrapper."""
    from scripts.polyglot import _ROOT

    if isinstance(data, dict) and "sbom" in data:
        if data.keys() & {"spdxVersion", "SPDXID", "packages", "relationships", "documentDescribes", "bomFormat"}:
            raise ValueError("Ambiguous SPDX document")
        data = data["sbom"]
    if (not isinstance(data, dict) or data.get("spdxVersion") not in ("SPDX-2.2", "SPDX-2.3")
            or data.get("SPDXID", _DOCUMENT) != _DOCUMENT or "bomFormat" in data or "sbom" in data):
        raise ValueError("Expected an SPDX 2.2 or 2.3 JSON document")
    inventory.reasons.add("sbom_coverage_not_verified")
    if data.get("externalDocumentRefs"):
        inventory.reasons.add("spdx_external_reference")
    roots, edges = _relationships(inventory, data)
    seen = {_DOCUMENT}
    refs = {}
    for field in ("files", "snippets", "packages"):
        for row in _array(data, field, _MAX_PACKAGES if field == "packages" else _MAX_RELATIONSHIPS):
            if not isinstance(row, dict):
                raise ValueError("Invalid SPDX element")
            key = row.get("SPDXID")
            if isinstance(key, str) and key.startswith("DocumentRef-"):
                inventory.reasons.add("spdx_external_reference")
                continue
            if _local(key):
                if key in seen:
                    raise ValueError("Duplicate SPDX element identifier")
                seen.add(key)
            else:
                key = None
            if field != "packages":
                continue
            package = _package(row)
            ref = inventory.add(package) if package else None
            if key:
                refs[key] = ref
            else:
                inventory.reasons.add("sbom_component_ref_missing")
            if ref is None and (not key or roots != {key} or not _metadata_root(row)):
                inventory.reasons.add("sbom_component_identity_unmodeled")

    root = next(iter(roots)) if len(roots) == 1 else None
    if root not in refs:
        root = None
        inventory.reasons.add("sbom_root_unknown")
    # The described package may itself have a scannable PURL. Keep it as
    # a component without inventing a dependency from DESCRIBES.
    for owner, target in edges:
        parent = _ROOT if root and owner == root else refs.get(owner)
        if not parent:
            inventory.reasons.add("sbom_dependency_source_unknown")
        elif owner == target:
            inventory.reasons.add("self_dependency")
        else:
            inventory.link(parent, [refs[target]] if target in refs else [])

    reachable, pending = {_ROOT}, [_ROOT]
    while pending:
        for target in inventory.edges.get(pending.pop(), ()):
            if target not in reachable:
                reachable.add(target)
                pending.append(target)
    if (not edges or any(key != root and ref not in reachable for key, ref in refs.items())
            or not root or inventory.reasons & {"sbom_dependency_source_unknown", "missing_dependency",
                                               "unmodeled_dependency", "self_dependency",
                                               "sbom_component_ref_missing"}):
        inventory.reasons.add("sbom_dependency_graph_incomplete")
