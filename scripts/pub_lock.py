"""Read Dart and Flutter pubspec.lock without consulting pub, the SDK or a host.

The lock gives a resolved version and a dependency classification, but not
the edges between packages. A default server can be overridden by the user,
so only an explicit public hosted description identifies a pub.dev package.
"""
import re

import yaml
from packageurl import PackageURL
from semver import Version


_MAX_BYTES = 16 * 1024 * 1024
_MAX_PACKAGES = 10_000
_NAME = re.compile(r"[a-z_][a-z0-9_]{0,255}")
_RESERVED = frozenset(
    "assert break case catch class const continue default do else enum extends false final finally "
    "for if in is new null rethrow return super switch this throw true try var void while with".split()
)
_PUBLIC = re.compile(r"https://pub\.(?:dev|dartlang\.org)(?::443)?/?", re.I | re.ASCII)
_SCOPES = {"direct main": "main", "direct dev": "dev", "transitive": "transitive",
           "direct overridden": "overridden"}
_OTHER = {"sdk": "pub_sdk_source", "git": "pub_git_source", "path": "pub_path_source"}


def _parse(text):
    from scripts.pnpm_lock import _LockLoader

    try:
        if not isinstance(text, str) or len(text) > _MAX_BYTES or len(text.encode("utf-8")) > _MAX_BYTES:
            raise ValueError
        # This shared BaseLoader checks duplicate keys, aliases, anchors, tags,
        # merge keys, depth, scalar lengths and node count before construction.
        data = yaml.load(text, Loader=_LockLoader)
        if (not isinstance(data, dict) or not isinstance(data.get("packages"), dict)
                or len(data["packages"]) > _MAX_PACKAGES
                or not all(isinstance(row, dict) for row in data["packages"].values())):
            raise ValueError
        return data
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError, TypeError, IndexError):
        # PyYAML's diagnostics can include source lines with private URLs.
        raise ValueError("Invalid pubspec.lock or parser limit exceeded") from None


def _coordinate(inv, name, row):
    source = row.get("source")
    if source != "hosted":
        known = _OTHER.get(source) if isinstance(source, str) else None
        inv.reasons.add(known or "pub_unknown_source")
        return None
    description = row.get("description")
    if not isinstance(description, dict) or not isinstance(description.get("url"), str) or not description["url"]:
        inv.reasons.add("pub_registry_unknown")
        return None
    if not _PUBLIC.fullmatch(description["url"]):
        inv.reasons.add("pub_non_public_registry")
        return None
    version = row.get("version")
    if (not _NAME.fullmatch(name) or name in _RESERVED or description.get("name") != name
            or not isinstance(version, str) or len(version) > 256 or not version.isascii()
            or not version.isprintable() or not Version.is_valid(version)):
        inv.reasons.add("pub_package_identity_unmodeled")
        return None
    if "sha256" in description:
        digest = description["sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            inv.reasons.add("pub_invalid_content_hash")
            return None
    if description.keys() - {"name", "url", "sha256"}:
        inv.reasons.add("pub_hosted_description_unmodeled")
        return None
    return PackageURL(type="pub", name=name, version=version)


def read_pub(inv, text: str) -> None:
    """Keep transitive packages in runtime-only scans, explicitly marking uncertain scope."""
    from scripts.polyglot import _ROOT

    data = _parse(text)
    if data.keys() - {"packages", "sdk", "sdks"}:
        inv.reasons.add("pub_lock_fields_unmodeled")
    if "sdks" in data or "sdk" in data:
        inv.reasons.add("pub_sdk_constraints_not_verified")
    # Direct dev packages can be excluded exactly. The lock cannot tell which
    # remaining packages were introduced solely by a development dependency.
    for name, row in data["packages"].items():
        kind = row.get("dependency")
        scope = _SCOPES.get(kind, "unknown") if isinstance(kind, str) else "unknown"
        if scope == "dev" and not inv.include_dev:
            continue
        package = _coordinate(inv, name, row)
        if package is None:
            continue
        ref = inv.add(package, scope=scope)
        if scope in ("main", "dev"):
            inv.link(_ROOT, [ref])
        elif scope == "transitive":
            inv.reasons.add("pub_transitive_paths_unknown")
            if not inv.include_dev:
                inv.reasons.add("pub_transitive_dev_scope_unknown")
        elif scope == "overridden":
            inv.reasons.add("pub_override_scope_unknown")
        else:
            inv.reasons.add("pub_dependency_scope_unknown")
        if row.keys() - {"dependency", "description", "source", "version"}:
            inv.reasons.add("pub_lock_fields_unmodeled")
