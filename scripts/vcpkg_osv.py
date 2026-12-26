"""Scope OSV version evidence to the installed vcpkg port before alias grouping."""
import re

from packageurl import PackageURL

from scripts.vcpkg_status import valid_name, valid_triplet, valid_version


def _revision(value):
    return bool(re.fullmatch(r"0|[1-9][0-9]{0,9}", value)) and int(value) <= 2_147_483_647


def coordinate(pkg, raw):
    """Only explicit approved installation coordinates can produce a query."""
    return (pkg.type == "vcpkg" and not pkg.namespace and not pkg.subpath
            and set(pkg.qualifiers) == {"triplet", "port_version"}
            and valid_name(pkg.name) and valid_version(pkg.version)
            and valid_triplet(pkg.qualifiers["triplet"]) and _revision(pkg.qualifiers["port_version"])
            and raw == pkg.to_string())


def _scope(identity, installed):
    # A name and upstream version list alone apply across installations. An
    # explicit package URL can restrict the affected port, revision or triplet.
    if "purl" not in identity:
        return True
    raw = identity["purl"]
    if not isinstance(raw, str) or not 1 <= len(raw) <= 1024:
        return None
    try:
        pkg = PackageURL.from_string(raw)
    except (ValueError, TypeError, UnicodeError):
        return None
    flags = pkg.qualifiers
    if (pkg.type != "vcpkg" or pkg.name != installed.name or pkg.namespace or pkg.subpath
            or raw != pkg.to_string() or set(flags) - {"port_version", "triplet"}
            or pkg.version is not None and not valid_version(pkg.version)
            or "triplet" in flags and not valid_triplet(flags["triplet"])
            or not _revision(flags.get("port_version", "0"))):
        return None
    return (pkg.version in (None, installed.version)
            and flags.get("port_version", "0") == installed.qualifiers["port_version"]
            and flags.get("triplet", installed.qualifiers["triplet"]) == installed.qualifiers["triplet"])


def scoped(records, installed, issues):
    result = []
    for record, rows in records:
        applicable = []
        for row in rows:
            applies = _scope(row["package"], installed)
            if applies is None:
                issues.add("osv_vcpkg_scope_unresolved")
            elif applies:
                applicable.append(row)
        if applicable:
            result.append((record, applicable))
    return result
