"""Capture comparable npm lock declarations without reading or fetching artifacts.

The origin is the host named in the lock, not the effective npm configuration.
Only fixed diagnostics, validated package identities and hashes leave this module.
"""
import base64
import binascii
import hashlib
import ipaddress
import re
from urllib.parse import unquote_to_bytes

from packageurl import PackageURL

from scripts.npm_inventory import NAME, VERSION


_MAX_INSTANCES = 20_000
_MAX_FIELD = 4096
_MAX_TOKENS = 16
_MAX_TEXT = 32 * 1024 * 1024
_DIGEST_BYTES = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}
_ORIGIN = re.compile(r"(\[[A-Za-z0-9:.]+\]|[A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PATH = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,=:@/-]|%[0-9a-fA-F]{2})+")
_SEGMENT = re.compile(r"@?[A-Za-z0-9_~-][A-Za-z0-9_~.-]{0,213}")


def _sha(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _package(name):
    return (type(name) is str and 0 < len(name) <= 214 and NAME.fullmatch(name)
            and all(_SEGMENT.fullmatch(part) and not part.endswith(".") for part in name.split("/")))


def _location(location):
    # A workspace may have real remote dependencies under its own node_modules.
    if type(location) is not str or not 0 < len(location) <= 2048:
        return False
    parts = location.split("/")
    if ("node_modules" not in parts or len(parts) > 128
            or any(not _SEGMENT.fullmatch(part) or part.endswith(".") for part in parts)):
        return False
    cursor = parts.index("node_modules")
    while cursor < len(parts):
        if parts[cursor] != "node_modules" or cursor + 1 == len(parts):
            return False
        end = cursor + (3 if parts[cursor + 1].startswith("@") else 2)
        if end > len(parts) or not _package("/".join(parts[cursor + 1:end])):
            return False
        cursor = end
    return True


def _identity(row):
    name, version, purl = row.get("name"), row.get("version"), row.get("purl")
    if (not _package(name) or type(version) is not str or len(version) > 256 or not VERSION.fullmatch(version)
            or type(purl) is not str or len(purl) > 512):
        return False
    scope, _, short = name.rpartition("/")
    # The physical installation name may be an alias. Match the exact PURL
    # against the real name in the inventory, never against the directory.
    return purl == PackageURL(type="npm", namespace=scope or None, name=short, version=version).to_string()


def _integrity(value, gaps):
    digests = {}
    if value is None or (type(value) is str and not value):
        gaps.add("npm_integrity_missing")
    elif type(value) is not str:
        gaps.add("npm_integrity_invalid")
    elif len(value) > _MAX_FIELD:
        gaps.add("npm_supply_limit")
    elif not value.strip(" \t\r\n\f"):
        gaps.add("npm_integrity_missing")
    else:
        tokens = re.split(r"[ \t\r\n\f]+", value.strip(" \t\r\n\f"))
        if len(tokens) > _MAX_TOKENS:
            gaps.add("npm_supply_limit")
        else:
            for token in tokens:
                algorithm, _, encoded = token.partition("-")
                try:
                    digest = base64.b64decode(encoded, validate=True)
                except (ValueError, binascii.Error):
                    gaps.add("npm_integrity_invalid")
                    continue
                if (_DIGEST_BYTES.get(algorithm) != len(digest)
                        or base64.b64encode(digest).decode("ascii") != encoded):
                    gaps.add("npm_integrity_invalid")
                    continue
                digests.setdefault(algorithm, set()).add(digest.hex())
    if not digests.keys() - {"sha1"}:
        gaps.add("npm_strong_integrity_missing")
    return {algorithm: sorted(digests[algorithm]) for algorithm in sorted(digests)}


def _host(host):
    host = host.lower()
    if host.startswith("["):
        return f"[{ipaddress.IPv6Address(host[1:-1]).compressed}]"
    if re.fullmatch(r"[0-9.]+", host):
        return str(ipaddress.IPv4Address(host))
    if not all(_LABEL.fullmatch(label) for label in host.split(".")):
        raise ValueError
    return host


def _source(row, gaps):
    value = row.get("resolved")
    if value is None or (type(value) is str and not value):
        gaps.add("npm_source_missing")
        return None, None
    if type(value) is not str:
        gaps.add("npm_source_invalid")
        return None, None
    if len(value) > _MAX_FIELD:
        gaps.add("npm_supply_limit")
        return None, None
    if not value.isascii() or not value.isprintable() or " " in value or "\\" in value:
        gaps.add("npm_source_invalid")
        return None, None
    # Exclude userinfo, query and fragment even from the hash input. Explicitly
    # flag the incomplete comparison instead of comparing expiring credentials.
    clean = value.partition("#")[0].partition("?")[0]
    scheme, sep, remainder = clean.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in ("http", "https"):
        gaps.add("npm_source_unsupported")
        return None, None
    authority, _, path = remainder.partition("/")
    if clean != value or "@" in authority:
        gaps.add("npm_source_redacted")
    if scheme == "http":
        gaps.add("npm_source_insecure")
    match = _ORIGIN.fullmatch(authority.rpartition("@")[2])
    try:
        if not match or authority.count("@") > 1:
            raise ValueError
        host = _host(match[1])
        default = 443 if scheme == "https" else 80
        port = int(match[2]) if match[2] else default
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        gaps.add("npm_source_invalid")
        return None, None
    origin = f"{scheme}://{host}" + (f":{port}" if port != default else "")
    source = _sha(origin)
    if not _PATH.fullmatch(path):
        gaps.add("npm_source_invalid")
        return source, None
    decoded = unquote_to_bytes(path)
    if (any(part in (b"", b".", b"..") for part in decoded.split(b"/"))
            or b"\\" in decoded or any(c < 32 or c == 127 for c in decoded)):
        gaps.add("npm_source_invalid")
        return source, None
    if host == "registry.npmjs.org":
        name, version = row["name"], row["version"]
        expected = f"{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
        if decoded != expected.encode("ascii"):
            gaps.add("npm_registry_path_mismatch")
    return source, _sha(origin + "/" + path)


def capture(inv) -> tuple[list[dict], list[str]]:
    """Project active lock instances, retaining independent facts despite gaps."""
    if (type(inv) is not dict or type(inv.get("instances")) is not list
            or type(inv.get("ecosystem", "npm")) is not str or inv.get("ecosystem", "npm") != "npm"):
        return [], ["npm_inventory_invalid"]
    if len(inv["instances"]) > _MAX_INSTANCES:
        return [], ["npm_supply_limit"]
    records, seen, gaps = {}, set(), set()
    size = 0
    for row in inv["instances"]:
        if type(row) is not dict:
            gaps.add("npm_instance_invalid")
            continue
        location, kind = row.get("location"), row.get("source_kind", "other_or_unspecified")
        if type(location) is str and 0 < len(location) <= 2048:
            if location in seen:
                records.pop(location, None)
                gaps.add("npm_location_duplicate")
                continue
            seen.add(location)
        if (type(kind) is not str or type(row.get("link", False)) is not bool
                or type(row.get("in_bundle", False)) is not bool):
            gaps.add("npm_instance_invalid")
            continue
        if row.get("link") or kind == "workspace":
            gaps.add("npm_non_remote_source")
            continue
        if row.get("in_bundle") or kind == "bundled":
            gaps.add("npm_bundled_source")
            continue
        if not _location(location):
            gaps.add("npm_location_invalid")
            continue
        if (kind not in ("registry_tarball", "other_or_unspecified")
                or type(row.get("source_location", location)) is not str or row.get("source_location", location) != location
                or type(row.get("has_install_script")) is not bool):
            gaps.add("npm_instance_invalid")
            continue
        if not _identity(row):
            gaps.add("npm_identity_invalid")
            continue
        resolved = row.get("resolved")
        if type(resolved) is str and resolved[:10].lower().startswith(("file:", "link:", "workspace:", "portal:")):
            gaps.add("npm_non_remote_source")
            continue
        size += len(location) + len(row["purl"])
        size += sum(len(v) for v in (resolved, row.get("integrity")) if type(v) is str and len(v) <= _MAX_FIELD)
        if size > _MAX_TEXT:
            return [], ["npm_supply_limit"]
        source, tarball = _source(row, gaps)
        records[location] = {
            "location": location, "purl": row["purl"], "has_install_script": row["has_install_script"],
            "integrity": _integrity(row.get("integrity"), gaps),
            "source_sha256": source, "tarball_sha256": tarball,
        }
    return [records[path] for path in sorted(records)], sorted(gaps)
