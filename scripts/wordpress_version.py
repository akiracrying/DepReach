"""Identify approved WordPress.org extensions and compare numeric PHP releases."""
import re

from packageurl import PackageURL


ECOSYSTEMS = {"plugin": "WordPress:Plugin", "theme": "WordPress:Theme"}
_PART = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(_PART + r"(?:\." + _PART + r"){0,7}")


def valid_slug(value):
    return (type(value) is str and 1 <= len(value) <= 128
            and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value) is not None)


def key(version):
    """Keep trailing segments. PHP compares 1.0 before 1.0.0."""
    if type(version) is not str or not _VERSION.fullmatch(version):
        raise ValueError("Unsupported WordPress extension version")
    return tuple(map(int, version.split(".")))


def package(kind, slug, version):
    if type(kind) is not str or kind not in ECOSYSTEMS or not valid_slug(slug):
        raise ValueError("Unsupported WordPress extension")
    key(version)
    return PackageURL(type="generic", namespace="wordpress", name=slug, version=version,
                      qualifiers={"extension": kind, "registry": "wordpress.org"})


def public_purl(pkg, purl):
    """Require the original spelling, including both kind and public origin."""
    if pkg.type != "generic" or pkg.namespace != "wordpress":
        return False
    try:
        expected = package(pkg.qualifiers.get("extension"), pkg.name, pkg.version)
    except ValueError:
        return False
    return pkg == expected and purl == expected.to_string()
