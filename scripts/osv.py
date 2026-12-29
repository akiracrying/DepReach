"""Match versioned PURLs against OSV data without executing package managers."""
from collections import defaultdict
from datetime import datetime
import re

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError
from packageurl import PackageURL
from packaging.utils import canonicalize_name
from packaging.version import Version
from semver import Version as SemVer

from scripts import wordpress_version

ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io",
              "pub": "Pub", "swift": "SwiftURL", "hex": "Hex", "conan": "ConanCenter",
              "vcpkg": "vcpkg", "cran": "CRAN", "julia": "Julia", "hackage": "Hackage",
              "opam": "opam", "github": "GitHub Actions",
              "composer": "Packagist", "nuget": "NuGet", "gem": "RubyGems", "maven": "Maven"}
LEVELS = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_REGISTRY_TYPES = frozenset({"cran", "julia", "hackage", "opam", "deb", "apk", "generic"})


def _plain_semver(pkg):
    return (not pkg.qualifiers and not pkg.subpath and isinstance(pkg.version, str)
            and len(pkg.version) <= 256 and pkg.version.isascii() and pkg.version.isprintable()
            and SemVer.is_valid(pkg.version))


def hex_coordinate(pkg):
    """A namespace identifies a private Hex organization. Never project it onto hex.pm."""
    return (pkg.type == "hex" and not pkg.namespace and _plain_semver(pkg)
            and bool(re.fullmatch(r"[a-z][a-z0-9_]{0,99}", pkg.name)))


def conan_coordinate(pkg):
    """Only unscoped name/version identities are eligible for ConanCenter matching."""
    return (pkg.type == "conan" and not pkg.namespace and not pkg.qualifiers and not pkg.subpath
            and isinstance(pkg.version, str) and bool(re.fullmatch(r"[0-9][A-Za-z0-9_.+-]{0,99}", pkg.version))
            and bool(re.fullmatch(r"[a-z0-9][a-z0-9_+.-]{0,99}", pkg.name))
            and all(".." not in field and not field.endswith(".") for field in (pkg.name, pkg.version)))


def public_conan_purl(pkg, purl):
    """Do not collapse a user, channel, revision or other annotations into a public lookup."""
    return (conan_coordinate(pkg)
            and purl.replace("%2B", "+").replace("%2b", "+") == f"pkg:conan/{pkg.name}@{pkg.version}")


def mobile_coordinate(pkg):
    """Only public Pub coordinates and two-segment GitHub Swift identities."""
    if not _plain_semver(pkg):
        return False
    if pkg.type == "pub":
        return not pkg.namespace and bool(re.fullmatch(r"[a-z_][a-z0-9_]{0,255}", pkg.name))
    return bool(pkg.type == "swift" and pkg.namespace
                and re.fullmatch(r"github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}", pkg.namespace)
                and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", pkg.name)
                and not pkg.name.lower().endswith(".git"))


def public_hex_purl(pkg, purl, *, component_version=False):
    """Reject source annotations and path segments erased by PURL normalization."""
    if not hex_coordinate(pkg):
        return False
    base = f"pkg:hex/{pkg.name}"
    if component_version and purl == base:
        return True
    return purl.replace("%2B", "+").replace("%2b", "+") == f"{base}@{pkg.version}"


def cran_coordinate(pkg):
    """Keep the original CRAN package name and version spelling for the query."""
    from scripts.renv_version import key, valid_name

    if pkg.type != "cran" or pkg.namespace or pkg.qualifiers or pkg.subpath or not valid_name(pkg.name):
        return False
    try:
        key(pkg.version)
    except ValueError:
        return False
    return True


def public_cran_purl(pkg, purl, *, component_version=False):
    """Reject registry overrides and paths even if parsing erased them."""
    base = f"pkg:cran/{pkg.name}"
    return cran_coordinate(pkg) and (purl == f"{base}@{pkg.version}" or (component_version and purl == base))


def public_julia_purl(pkg, purl):
    """Keep the approved General UUID, rejecting any normalized-away source hints."""
    from scripts.julia_version import key, valid_name, valid_uuid

    if (pkg.type != "julia" or pkg.namespace or pkg.subpath or not valid_name(pkg.name)
            or pkg.qualifiers.keys() != {"uuid"} or not valid_uuid(pkg.qualifiers["uuid"])):
        return False
    try:
        key(pkg.version)
    except ValueError:
        return False
    return purl == pkg.to_string()


def _public_release_purl(pkg, purl, kind, valid_name, key):
    """Keep exact public names and reject private sources or rewritten paths."""
    if pkg.type != kind or pkg.namespace or pkg.qualifiers or pkg.subpath or not valid_name(pkg.name):
        return False
    try:
        key(pkg.version)
    except ValueError:
        return False
    return purl == pkg.to_string()


def public_hackage_purl(pkg, purl):
    from scripts.cabal_version import key, valid_name
    return _public_release_purl(pkg, purl, "hackage", valid_name, key)


def public_opam_purl(pkg, purl):
    from scripts.opam_version import key, valid_name
    return _public_release_purl(pkg, purl, "opam", valid_name, key)


def public_deb_purl(pkg, purl):
    """Only a release-scoped Debian source identity can be queried by name."""
    from scripts.debian_version import key, valid_name, valid_release

    if (pkg.type != "deb" or pkg.namespace != "debian" or pkg.subpath or not valid_name(pkg.name)
            or pkg.qualifiers.keys() != {"arch", "distro"} or pkg.qualifiers["arch"] != "source"
            or not valid_release(pkg.qualifiers["distro"])):
        return False
    try:
        key(pkg.version)
    except ValueError:
        return False
    return purl == pkg.to_string()


def public_apk_purl(pkg, purl):
    """Only Alpine origins scoped to an approved stable release can be queried."""
    from scripts.alpine_version import key, valid_name, valid_release

    if (pkg.type != "apk" or pkg.namespace != "alpine" or pkg.subpath or not valid_name(pkg.name)
            or pkg.qualifiers.keys() != {"arch", "distro"} or pkg.qualifiers["arch"] != "source"):
        return False
    distro = pkg.qualifiers["distro"]
    if not distro.startswith("alpine-") or not valid_release(distro.removeprefix("alpine-")):
        return False
    try:
        key(pkg.version)
    except ValueError:
        return False
    return purl == pkg.to_string()


def valid_github_version(value):
    """Only approved stable releases have a comparable Actions version."""
    return (type(value) is str
            and re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", value) is not None)


def _github_version(raw):
    """Advisories can spell the same release with a leading v."""
    value = raw.removeprefix("v") if isinstance(raw, str) and len(raw) <= 30 else None
    if not valid_github_version(value):
        raise ValueError("Unsupported GitHub Actions release")
    return tuple(map(int, value.split(".")))


def public_github_purl(pkg, purl):
    """Reject normalized paths, private origins, subpaths and unapproved ref syntax."""
    from scripts.actions_yaml import valid_repository

    return (pkg.type == "github" and pkg.namespace is not None and not pkg.qualifiers and not pkg.subpath
            and valid_repository(f"{pkg.namespace}/{pkg.name}") and valid_github_version(pkg.version)
            and purl == f"pkg:github/{pkg.namespace}/{pkg.name}@{pkg.version}")


def _scope_gap(package):
    profile = package.namespace if package.type == "generic" else package.type
    return f"osv_{profile}_scope_unresolved"


def _registry_records(records, package, issues):
    """A conflicting affected PURL must not supply a match, alias or fix."""
    base = package._replace(version=None).to_string()
    full = package.to_string()
    accepted = (base, full)
    key = None
    if package.type in {"deb", "apk"}:
        # The OSV ecosystem already binds the distro. The source architecture
        # remains mandatory on any PURL supplied by an advisory.
        source = package._replace(qualifiers={"arch": "source"})
        accepted += (source._replace(version=None).to_string(), source.to_string())
    if package.type == "deb":
        from scripts.debian_version import SERIES
        if series := SERIES.get(package.qualifiers["distro"]):
            named = package._replace(qualifiers={"arch": "source", "distro": series})
            accepted += (named._replace(version=None).to_string(), named.to_string())
    elif package.type == "cran":
        from scripts.renv_version import key
    elif package.type == "composer":
        key = _composer_version
    elif package.type == "gem":
        key = _gem_version
    elif package.type == "github":
        key = _github_version
    for record, rows in records:
        kept = []
        for row in rows:
            raw = row["package"].get("purl", base)
            if (package.type == "github" and isinstance(raw, str) and len(raw) <= 256
                    and raw.startswith("pkg:github/") and raw.isascii()):
                # Only the repository is case insensitive.
                repo, separator, version = raw.partition("@")
                raw = repo.lower() + separator + version
            if raw in accepted:
                kept.append(row)
                continue
            if (key is not None and isinstance(raw, str)
                    and len(raw) <= 1024 and raw.startswith(base + "@")):
                try:
                    if key(raw[len(base) + 1:]) == key(package.version):
                        kept.append(row)
                        continue
                except ValueError:
                    pass
            issues.add(_scope_gap(package))
        if kept:
            yield record, kept


def supported_coordinate(pkg, purl):
    """Use one eligibility check for snapshot, single, batch and local database lookups."""
    if pkg.type == "gem":
        # Preserve the exact case of the RubyGems name, including in an SBOM.
        return bool(not pkg.namespace and not pkg.qualifiers and not pkg.subpath
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", pkg.name)
                    and pkg.version and len(pkg.version) <= 256 and pkg.version.isascii()
                    and pkg.version.isprintable() and pkg.to_string() == purl)
    if pkg.type == "generic":
        from scripts.bioconductor import public_purl
        return public_purl(pkg, purl) or wordpress_version.public_purl(pkg, purl)
    if pkg.type == "github":
        return public_github_purl(pkg, purl)
    if pkg.type == "cran":
        return public_cran_purl(pkg, purl)
    if pkg.type == "julia":
        return public_julia_purl(pkg, purl)
    if pkg.type == "hackage":
        return public_hackage_purl(pkg, purl)
    if pkg.type == "opam":
        return public_opam_purl(pkg, purl)
    if pkg.type == "deb":
        return public_deb_purl(pkg, purl)
    if pkg.type == "apk":
        return public_apk_purl(pkg, purl)
    if pkg.type == "vcpkg":
        from scripts.vcpkg_osv import coordinate
        return coordinate(pkg, purl)
    if pkg.type == "conan":
        return public_conan_purl(pkg, purl)
    if pkg.type == "hex":
        return public_hex_purl(pkg, purl)
    if pkg.type in {"pub", "swift"}:
        return mobile_coordinate(pkg)
    return pkg.type in ECOSYSTEMS and bool(pkg.version)


def _key(ecosystem, name):
    if not isinstance(ecosystem, str) or not isinstance(name, str) or not name:
        raise ValueError("Invalid OSV package")
    if ecosystem == "PyPI":
        name = canonicalize_name(name)
    if ecosystem in {"NuGet", "Packagist"} or (ecosystem == "GitHub Actions" and name.isascii()):
        name = name.lower()
    if ecosystem == "SwiftURL" and name.startswith("https://github.com/"):
        name = name.removesuffix("/").removesuffix(".git")
    return ecosystem, name


def package_key(package):
    if package.type == "apk":
        if not public_apk_purl(package, package.to_string()):
            raise ValueError("Unsupported Alpine origin")
        return _key("Alpine:v" + package.qualifiers["distro"].removeprefix("alpine-"), package.name)
    if package.type == "deb":
        if not public_deb_purl(package, package.to_string()):
            raise ValueError("Unsupported Debian source package")
        return _key("Debian:" + package.qualifiers["distro"], package.name)
    if package.type == "generic":
        # A generic PURL by itself cannot identify an OSV ecosystem.
        if not supported_coordinate(package, package.to_string()):
            raise ValueError("Unsupported generic package")
        if package.namespace == "wordpress":
            return _key(wordpress_version.ECOSYSTEMS[package.qualifiers["extension"]], package.name)
        return _key("Bioconductor", package.name)
    sep = ":" if package.type == "maven" else "/"
    name = sep.join(filter(None, (package.namespace, package.name)))
    if package.type == "swift":
        name = "https://" + name
    return _key(ECOSYSTEMS[package.type], name)


def _severity(record, affected):
    levels = ["UNKNOWN"]
    scores = []
    for row in (record, *affected):
        level = str(row.get("database_specific", {}).get("severity", "")).upper()
        level = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}.get(level, level)
        if level in LEVELS:
            levels.append(level)
        for vector in row.get("severity", []):
            cls = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}.get(vector.get("type"))
            if not cls or not isinstance(vector.get("score"), str):
                continue
            try:
                vector = cls(vector["score"])
                scores.append(float(vector.scores()[0]))
                level = vector.severities()[0].upper()
                if level in LEVELS:
                    levels.append(level)
            except (CVSSError, ValueError, TypeError):
                continue
    return max(levels, key=LEVELS.index), max(scores, default=None)


def _hex_version(raw):
    """Stay within Elixir 1.20 Version.compare limits for ECOSYSTEM events."""
    if not isinstance(raw, str) or len(raw) > 256 or not raw.isascii() or not raw.isprintable():
        raise ValueError("Invalid Hex version")
    parsed = SemVer.parse(raw)
    if (max(parsed.major, parsed.minor, parsed.patch) >= 10**14
            or any(part.isdigit() and len(part) > 14 for part in (parsed.prerelease or "").split("."))):
        raise ValueError("Hex version outside supported numeric bounds")
    return parsed


def _composer_version(value):
    """Compare only stable numeric Composer releases, including equivalent v tags."""
    if type(value) is not str or not re.fullmatch(r"v?(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,8})){0,3}", value):
        raise ValueError("Unsupported Composer release")
    numbers = tuple(map(int, value.removeprefix("v").split(".")))
    return numbers + (0,) * (4 - len(numbers))


def _gem_version(value):
    """Compare bounded numeric RubyGems releases, including 1.2 == 1.2.0."""
    if type(value) is not str or not re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}", value):
        raise ValueError("Unsupported RubyGems release")
    numbers = tuple(map(int, value.split(".")))
    return numbers + (0,) * (8 - len(numbers))


_NUMERIC_ORDER = {"Packagist": _composer_version, "RubyGems": _gem_version}


def _scoped_reference(raw, ecosystem):
    """Keep the identity visible even if a PURL qualifier is malformed."""
    if not isinstance(raw, str) or not re.match(
            r"pkg:/*(?:composer|gem|github|cran|deb|apk|generic/(?:bioconductor|wordpress))/", raw,
            re.IGNORECASE | re.ASCII):
        return None
    try:
        base = re.split(r"[@?#]", raw, maxsplit=1)[0]
        package = PackageURL.from_string(base)
        if package.type == "apk":
            from scripts.alpine_version import valid_release
            if package.namespace != "alpine" or len(raw) > 1024:
                return None
            distro = PackageURL.from_string(raw).qualifiers.get("distro", "")
            release = distro.removeprefix("alpine-")
            if distro.startswith("alpine-") and valid_release(release):
                return _key("Alpine:v" + release, package.name)
            return _key(ecosystem, package.name) if ecosystem.startswith("Alpine:v") else None
        if package.type == "deb":
            from scripts.debian_version import RELEASES, valid_release
            # Warn the source named by a contradictory PURL, too. Never use
            # this fallback to infer the release of an affected row.
            if package.namespace != "debian" or len(raw) > 1024:
                return None
            release = PackageURL.from_string(raw).qualifiers.get("distro")
            release = RELEASES.get(release, release)
            if valid_release(release):
                return _key("Debian:" + release, package.name)
            return _key(ecosystem, package.name) if ecosystem.startswith("Debian:") else None
        if package.type == "generic":
            # Only a warning. A match still requires the approved release and channel.
            if package.namespace == "bioconductor":
                return _key("Bioconductor", package.name)
            if package.namespace == "wordpress" and len(raw) <= 1024:
                kind = PackageURL.from_string(raw).qualifiers.get("extension")
                if kind in wordpress_version.ECOSYSTEMS:
                    return _key(wordpress_version.ECOSYSTEMS[kind], package.name)
                if ecosystem in wordpress_version.ECOSYSTEMS.values():
                    return _key(ecosystem, package.name)
            return None
        return package_key(package)
    except ValueError:
        return None


def _numeric_semver(interval, version, parse):
    """A parsed SemVer interval may still use non-portable suffixes."""
    try:
        parse(version)
        for event in interval["events"]:
            op, value = next(iter(event.items()))
            if (op, value) not in (("introduced", "0"), ("limit", "*")):
                parse(value)
    except ValueError:
        return False
    return True


def _registry_order(ecosystem):
    """Use one version parser for explicit releases and ECOSYSTEM events."""
    if ecosystem == "GitHub Actions":
        return _github_version
    if ecosystem in wordpress_version.ECOSYSTEMS.values():
        return wordpress_version.key
    if ecosystem in ("CRAN", "Bioconductor"):
        from scripts.renv_version import key
    elif ecosystem == "Julia":
        from scripts.julia_version import key
    elif ecosystem == "Hackage":
        from scripts.cabal_version import key
    elif ecosystem == "opam":
        from scripts.opam_version import key
    elif ecosystem.startswith("Debian:"):
        from scripts.debian_version import key, valid_release
        if not valid_release(ecosystem.removeprefix("Debian:")):
            return None
    elif ecosystem.startswith("Alpine:v"):
        from scripts.alpine_version import key, valid_release
        if not valid_release(ecosystem.removeprefix("Alpine:v")):
            return None
    else:
        return None
    return key


def _range(interval, ecosystem, version):
    """Return membership and the upper fix for this specific interval, if any."""
    kind = interval.get("type")
    if ecosystem.startswith("Debian:") and kind != "ECOSYSTEM":
        raise ValueError("Debian versions require ECOSYSTEM ranges")
    if ecosystem.startswith("Alpine:") and kind != "ECOSYSTEM":
        raise ValueError("Alpine versions require ECOSYSTEM ranges")
    if kind == "ECOSYSTEM" and ecosystem == "PyPI":
        parse = Version
    elif kind == "ECOSYSTEM" and ecosystem == "Maven":
        from scripts.maven_version import key as parse
    elif kind == "ECOSYSTEM" and ecosystem == "NuGet":
        from scripts.nuget_version import key as parse
    elif kind == "ECOSYSTEM" and ecosystem in _NUMERIC_ORDER:
        parse = _NUMERIC_ORDER[ecosystem]
    elif kind == "ECOSYSTEM" and ecosystem == "Hex":
        parse = _hex_version
    elif kind == "SEMVER" and ecosystem == "GitHub Actions":
        parse = _github_version
    elif kind == "ECOSYSTEM" and (registry_order := _registry_order(ecosystem)):
        parse = registry_order
    elif kind == "SEMVER" or (kind == "ECOSYSTEM" and ecosystem in {"npm", "crates.io", "Go", "SwiftURL"}):
        parse = SemVer.parse
    else:
        raise ValueError("Unsupported range ordering")
    def key(raw):
        if ecosystem in _NUMERIC_ORDER and len(raw) > 256:
            raise ValueError("Version outside supported bounds")
        if ecosystem == "ConanCenter" and len(raw) > 100:
            raise ValueError("Conan version outside supported bounds")
        if ecosystem in ("CRAN", "Bioconductor") and kind == "SEMVER":
            # A hyphen is a numeric separator in R and a prerelease marker in SemVer.
            from scripts.renv_version import key as r_key
            r_key(raw)
            if "-" in raw:
                raise ValueError("Ambiguous R version in SemVer range")
        if ecosystem == "Julia" and kind == "SEMVER":
            # Julia orders builds separately. SemVer drops that distinction.
            from scripts.julia_version import key as julia_key
            julia_key(raw)
            if "+" in raw:
                raise ValueError("Ambiguous Julia build in SemVer range")
        if ecosystem == "Hackage" and kind == "SEMVER":
            # Only canonical numeric triples have the same ordering in both systems.
            from scripts.cabal_version import key as cabal_key
            if len(cabal_key(raw)) != 3:
                raise ValueError("Ambiguous Cabal version in SemVer range")
        if ecosystem in wordpress_version.ECOSYSTEMS.values() and kind == "SEMVER":
            # Only numeric triples have a common order in SemVer and this PHP subset.
            if len(wordpress_version.key(raw)) != 3:
                raise ValueError("Ambiguous WordPress version in SemVer range")
        if ecosystem == "opam" and kind == "SEMVER":
            # opam orders revisions and build suffixes differently from SemVer.
            if len(raw) > 256 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", raw):
                raise ValueError("Ambiguous opam version in SemVer range")
        return parse(raw.removeprefix("v") if ecosystem == "Go" else raw)

    target = key(version)
    events, limits = [], []
    for item in interval.get("events", []):
        if not isinstance(item, dict) or len(item) != 1:
            raise ValueError("Malformed OSV event")
        op, raw = next(iter(item.items()))
        if op not in {"introduced", "fixed", "limit", "last_affected"} or not isinstance(raw, str):
            raise ValueError("Unknown range event")
        if op == "limit":
            limits.append(raw == "*" or target < key(raw))
            continue
        start = op == "introduced" and raw == "0"
        events.append(((0,) if start else (1, key(raw)), op, raw))
    if not events:
        raise ValueError("Missing range events")
    inside = matched = False
    fixes = []
    for boundary, op, raw in sorted(events):
        if op == "introduced":
            if inside:
                raise ValueError("Ambiguous range")
            inside = True
            applicable = boundary <= (1, target)
        else:
            if not inside:
                raise ValueError("Missing start")
            inside = False
            if applicable and ((1, target) < boundary or (op == "last_affected" and (1, target) == boundary)):
                matched = True
                if op == "fixed":
                    fixes.append(raw)
    # A limit constrains membership only after the event structure has been checked.
    if limits and not any(limits):
        return False, []
    return matched or (inside and applicable), fixes


def _match_rows(rows, package):
    ecosystem, _ = package_key(package)
    version = package.version
    version_key = _registry_order(ecosystem)
    if version_key is not None:
        target = version_key(version)
    matching, gaps, fixes = [], set(), set()
    for row in rows:
        match = False
        versions = row.get("versions", [])
        ranges = row.get("ranges", [])
        if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions) or not isinstance(ranges, list):
            raise ValueError("Invalid OSV versions or ranges")
        if not versions and not ranges:
            gaps.add("osv_affected_versions_missing")
        for value in versions:
            if ecosystem in _NUMERIC_ORDER:
                ordered = _NUMERIC_ORDER[ecosystem]
                try:
                    match |= ordered(version) == ordered(value)
                except ValueError:
                    match |= value == version
                    gaps.add("osv_invalid_version")
            elif value == version:
                match = True
            elif ecosystem == "PyPI":
                try:
                    match |= Version(version) == Version(value)
                except ValueError:
                    gaps.add("osv_invalid_version")
            elif ecosystem == "Go":
                match |= value.removeprefix("v") == version.removeprefix("v")
            elif version_key is not None:
                try:
                    match |= target == version_key(value)
                except ValueError:
                    gaps.add("osv_invalid_version")
            elif ecosystem == "NuGet":
                from scripts.nuget_version import key as nuget_key
                try:
                    match |= nuget_key(version) == nuget_key(value)
                except ValueError:
                    gaps.add("osv_invalid_version")
        for interval in ranges:
            if not isinstance(interval, dict):
                raise ValueError("Invalid range")
            try:
                applies, candidates = _range(interval, ecosystem, version)
            except (ValueError, TypeError):
                # OSV can include release versions alongside a commit range.
                if (interval.get("type") != "GIT" or not versions or ecosystem in _NUMERIC_ORDER
                        or ecosystem == "GitHub Actions" or ecosystem in wordpress_version.ECOSYSTEMS.values()):
                    gaps.add("osv_range_unresolved")
                continue
            match |= applies
            if (ecosystem in _NUMERIC_ORDER and interval.get("type") == "SEMVER"
                    and not _numeric_semver(interval, version, _NUMERIC_ORDER[ecosystem])):
                # Native suffix ordering can differ. Keep a reported hit but
                # never clear a patch using an unverified comparison.
                gaps.add("osv_range_unresolved")
                continue
            fixes.update(candidates)
        if match:
            matching.append(row)
    return matching, gaps, fixes


def _match(rows, package):
    matching, gaps, fixes = _match_rows(rows, package)
    return bool(matching), gaps, fixes


def _groups(records):
    """Merge alias chains only for one package at one installed version."""
    by_id = {}
    groups = []
    for record, rows in records:
        ids = {record["id"], *record.get("aliases", [])}
        found = {by_id[item] for item in ids if item in by_id}
        if found:
            n = min(found)
            for other in found - {n}:
                groups[n].extend(groups[other])
                for old, _ in groups[other]:
                    for value in (old["id"], *old.get("aliases", [])):
                        by_id[value] = n
                groups[other] = []
        else:
            n = len(groups)
            groups.append([])
        groups[n].append((record, rows))
        for value in ids:
            by_id[value] = n
    return [group for group in groups if group]


def _validate_metadata(record):
    if not isinstance(record.get("database_specific", {}), dict):
        raise ValueError("Invalid OSV metadata")
    for field in ("severity", "references"):
        items = record.get(field, [])
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise ValueError("Invalid OSV metadata list")
    for field in ("summary", "details"):
        if not isinstance(record.get(field, ""), str):
            raise ValueError("Invalid OSV description")


def _project_fixes(result, purl, primary, group, hits):
    """Keep local typed provenance per matched record, never in the public finding."""
    from scripts.review_catalog import _ID, _reference, _text

    if len({r["id"] for r, _ in group}) != len(group):
        return
    selected = {}
    for record, _ in hits:
        aliases = record.get("aliases", [])
        references = record.get("references", [])
        if len(aliases) > 128 or len(references) > 128:
            return
        ids = frozenset((record["id"], *aliases))
        if not all(_text(label, 192, _ID) for label in ids):
            return
        urls = set()
        for ref in references:
            if ref.get("type") == "FIX":
                if not _reference(ref.get("url")):
                    return
                urls.add(ref["url"])
                if len(urls) > 8:
                    return
        if urls:
            selected[purl, primary, record["id"]] = ids, tuple(sorted(urls))
    result.update(selected)


def matched_fix(finding, bindings):
    """Return one exact FIX and the IDs that directly name its matched source records."""
    if finding.get("source") != "osv":
        return None
    records = finding.get("source_records")
    if not isinstance(records, list) or not 1 <= len(records) <= 128:
        return None
    seen, ids, urls = set(), set(), set()
    for record in records:
        source = record["id"]
        if record["matched"] is not True or source in seen:
            return None
        seen.add(source)
        item = bindings.get((finding["purl"], finding["cve"], source))
        if item is not None:
            labels, links = item
            if source not in labels:
                return None
            ids.update(labels)
            urls.update(links)
    if len(urls) != 1 or not ids.issubset({finding["cve"], *finding["aliases"]}):
        return None
    url, = urls
    return (ids, url) if url in finding["references"] else None


class OsvIndex:
    def __init__(self, records):
        self.by_package = defaultdict(list)
        self._scope_conflicts = set()
        self.withdrawn = 0
        if not isinstance(records, list):
            raise ValueError("Expected OSV records")
        for record in records:
            if (not isinstance(record, dict) or not isinstance(record.get("id"), str)
                    or not record["id"] or not isinstance(record.get("aliases", []), list)
                    or not all(isinstance(v, str) and v for v in record.get("aliases", []))):
                raise ValueError("Malformed OSV identity")
            _validate_metadata(record)
            if "withdrawn" in record:
                withdrawn = record["withdrawn"]
                if (not isinstance(withdrawn, str)
                        or datetime.fromisoformat(withdrawn.replace("Z", "+00:00")).tzinfo is None):
                    raise ValueError("Invalid OSV withdrawal timestamp")
                self.withdrawn += 1
                continue
            per_package = defaultdict(list)
            if not isinstance(record.get("affected"), list) or not record["affected"]:
                raise ValueError("Missing OSV affected packages")
            for affected in record["affected"]:
                if not isinstance(affected, dict) or not isinstance(affected.get("package"), dict):
                    raise ValueError("Missing OSV package")
                _validate_metadata(affected)
                pkg = affected.get("package", {})
                key = _key(pkg.get("ecosystem"), pkg.get("name"))
                per_package[key].append(affected)
                if key[0] == "WordPress":
                    # A slug alone is ambiguous even if only one kind was installed.
                    self._scope_conflicts.update((scope, key[1]) for scope in wordpress_version.ECOSYSTEMS.values())
                # Also warn the package named only by a conflicting affected
                # PURL. The normal index follows the OSV ecosystem and name.
                other = _scoped_reference(pkg.get("purl"), key[0])
                if other is not None and other != key:
                    self._scope_conflicts.add(other)
            for key, rows in per_package.items():
                self.by_package[key].append((record, rows))

    def lookup(self, purl, *, server_matched=False):
        return self._lookup(purl, server_matched=server_matched)

    def lookup_with_fixes(self, purl):
        """Return the ordinary local lookup plus a fresh, bounded map of typed FIX links."""
        bindings = {}
        findings, issues = self._lookup(purl, server_matched=False, bindings=bindings)
        return findings, issues, bindings

    def _lookup(self, purl, *, server_matched, bindings=None):
        package = PackageURL.from_string(purl)
        if not supported_coordinate(package, purl):
            return [], ["osv_unsupported_package"]
        key = package_key(package)
        records = self.by_package.get(key, [])
        findings, issues = [], set()
        if key in self._scope_conflicts:
            issues.add(_scope_gap(package))
        imports = None
        if package.type == "golang" and records:
            from scripts.go_osv import ImportScopes
            imports = ImportScopes(package, key[1], _match, server_matched=server_matched)
        if server_matched and not records:
            issues.add("osv_package_mismatch")
        if package.type == "vcpkg":
            from scripts.vcpkg_osv import scoped
            records = scoped(records, package, issues)
        local_order = package.type in _REGISTRY_TYPES
        registry_scoped = local_order or package.type in ("composer", "gem", "github")
        if registry_scoped:
            records = _registry_records(records, package, issues)
        for group in _groups(records):
            hits = []
            all_ids, fixes, evidence = set(), set(), []
            for record, rows in group:
                all_ids.update([record["id"], *record.get("aliases", [])])
                matching, gaps, hints = _match_rows(rows, package)
                applies = bool(matching)
                # Recheck queries that omit installation scope or need
                # ecosystem-specific ordering against the scoped details.
                if server_matched and package.type != "vcpkg" and not local_order:
                    if package.type in ("conan", "composer", "gem", "hex", "github", "npm"):
                        # Keep the server finding and disclose unverified ordering.
                        issues.update(gaps)
                    if not applies and not gaps:
                        issues.add("osv_server_disagreement")
                    applies = True
                else:
                    issues.update(gaps)
                    if server_matched and not applies and not gaps:
                        issues.add("osv_server_disagreement")
                evidence.append({"id": record["id"], "modified": record.get("modified"),
                                 "matched": applies, "ranges": [r for row in rows for r in row.get("ranges", [])],
                                 "versions": [v for row in rows for v in row.get("versions", [])]})
                if applies:
                    # Preserve all scoped evidence above but exclude severity
                    # from nonmatching versions in registry-specific comparisons.
                    hits.append((record, matching if registry_scoped else rows))
                    fixes.update(hints)
            if not hits:
                continue
            if len(hits) != len(group):
                issues.add("osv_alias_disagreement")
            primary, *aliases = sorted(all_ids, key=lambda x: (not x.startswith("CVE-"), x))
            if bindings is not None and package.type in ("pypi", "npm") and len(records) <= 128:
                _project_fixes(bindings, purl, primary, group, hits)
            severity = [_severity(record, rows) for record, rows in hits]
            findings.append({
                "package": key[1], "installed_version": package.version,
                "purl": purl, "source": "osv", "cve": primary, "aliases": aliases,
                "source_records": evidence, "osv_fix_versions": sorted(fixes),
                "severity": max((s for s, _ in severity), key=LEVELS.index),
                "score": max((s for _, s in severity if s is not None), default=None),
                "description": hits[0][0].get("summary") or hits[0][0].get("details", "")[:1500],
                "references": sorted({r["url"] for record, _ in hits for r in record.get("references", [])
                                      if isinstance(r.get("url"), str) and r["url"].startswith("https://")}),
            })
            if imports is not None:
                scope = imports.project(group)
                if scope is not None:
                    findings[-1]["go_import_scope"] = scope
        return sorted(findings, key=lambda f: f["cve"]), sorted(issues)


def approved_fix_targets(report, *, snapshot, directory, manifest_sha256):
    """Project a trusted, freshly verified CI run onto 1-based finding, installation and target positions.

    The caller supplies the approved manifest digest independently. This local projection
    does not authenticate a report, re-scan the checkout or change any scanner decision.
    """
    from scripts import node_reviewed, python_reviewed, reach_explain, review_provenance, shadow_build
    from scripts.ci_data import Advisories
    from scripts.reach_explain import _check

    try:
        for path in (report, snapshot, directory):
            _check(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
        receipt, _ = review_provenance._read(directory.absolute(), {}, manifest_sha256)
        summary, rows, _, boms = reach_explain._packets(report.absolute(), 1, return_records=True)
        reach_explain._same(summary["evidence_provenance"], review_provenance._summary(receipt, manifest_sha256))
        target = review_provenance._target(receipt["ecosystem"], receipt["target"])
        reach_explain._same(target, {key: summary[key] for key in target})
        shadow_build.validate_policy(summary, rows)
        project, = summary["projects"]
        _check(not summary["skipped"] and not summary["errors"] and "/" not in project["manifest"])
        npm = receipt["ecosystem"] == "npm"
        _check(project["provider"] == {"npm": "npm", "pypi": "pinned_requirements"}[receipt["ecosystem"]])
        adapter = node_reviewed if npm else python_reviewed
        path = directory.absolute() / "reviewed.json"
        catalog = adapter.load_reviewed(path) if npm else adapter.load_catalog(path)
        _check_fix_inventory(report, summary, project, boms[project["manifest"]], receipt, catalog)
        provider = Advisories(snapshot=snapshot, offline=True)
        reach_explain._same(provider.info, summary["advisories"])
        return _select_approved(rows, provider.index, adapter, catalog)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError):
        raise ValueError("invalid_fix_evidence") from None


def _check_fix_inventory(report, summary, project, bom, receipt, catalog):
    """Compare the saved installation set with the canonical inputs used by the sealing job."""
    from scripts import review_provenance as provenance
    from scripts.reach_explain import _check, _same
    from scripts.review_catalog import read_catalog

    def digest(value):
        return provenance._digest(provenance._encode(value))

    review = project["static_evidence"]
    _check(summary["include_dev"] is True and project["artifacts"] == "project-0001")
    _check(project["input_sha256"] == receipt["inventory_sha256"])
    _check(catalog.sha256 == receipt["catalog_sha256"] == review["catalog_sha256"])
    _same(receipt["targets"], len(catalog.targets))
    _same(receipt["coverage"], "test_evidence" in project)
    _same(project["entrypoint_discovery"], {"mode": "automatic", "count": len(review["entries"])})
    _check(digest(review["entries"]) == receipt["entry_sha256"])
    instances = sorted((item["bom-ref"], item["purl"]) for item in bom["components"])
    _same(project["instances"], len(instances))
    _same(receipt["instances"], len(instances))
    _check(digest(instances) == receipt["instances_sha256"])
    inventory, _ = read_catalog(report / "project-0001" / "inventory.json", max_bytes=16 << 20)
    _check(inventory["include_dev"] is True and inventory["provider"] == project["provider"]
           and inventory["input_sha256"] == receipt["inventory_sha256"])
    if receipt["ecosystem"] == "npm":
        _same(inventory["selection"], dict(receipt["target"], omit_dev=False, omit_optional=False))
        environment = receipt["target"]
    else:
        environment = inventory["environment"]
    _check(digest(environment) == receipt["environment_sha256"])


def _select_approved(rows, index, adapter, catalog):
    from scripts.reach_explain import _same

    selected, lookups = [], {}
    for number, row in enumerate(rows, 1):
        review = row.get("reviewed_static_evidence")
        if not review or not review["witnesses"]:
            continue
        purl = row["purl"]
        if purl not in lookups:
            lookups[purl] = index.lookup_with_fixes(purl)
        findings, issues, bindings = lookups[purl]
        if issues or not bindings:
            continue
        source, = (item for item in findings if item["cve"] == row["cve"])
        for key in ("source_records", "references", "aliases", "installed_version"):
            _same(source[key], row[key])
        witnessed = {w["component_ref"] for w in review["witnesses"]}
        for instance, ref in enumerate(row["component_refs"], 1):
            if ref in witnessed:
                target = adapter.select_fix_target(row, catalog, bindings, ref)
                if target is not None:
                    selected.append((number, instance, target))
    return tuple(selected)
