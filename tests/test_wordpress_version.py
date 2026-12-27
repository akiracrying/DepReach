"""Canonical public extension coordinates and bounded numeric releases."""
import pytest
from packageurl import PackageURL

from scripts.wordpress_version import key, package, public_purl, valid_slug


@pytest.mark.parametrize("slug", ["a", "2026", "a-1", "3rd-party", "theme-v1-0", "x" * 128])
@pytest.mark.parametrize("kind", ["plugin", "theme"])
def test_canonical_identity_includes_kind_and_registry(slug, kind):
    purl = f"pkg:generic/wordpress/{slug}@2.0?extension={kind}&registry=wordpress.org"
    assert valid_slug(slug)
    pkg = package(kind, slug, "2.0")
    assert pkg.to_string() == purl and public_purl(PackageURL.from_string(purl), purl)
    assert not public_purl(pkg, purl.replace("wordpress.org", "private.invalid"))


@pytest.mark.parametrize("slug", [
    None, False, [], "", " ", "logo/", "x--y", "-x", "x-", "X", "x_y", "x.y", "x\n", "a/b",
    "x" * 129, "café", "%63odec", "１２", "a\u200db", "codec@1", "x?kind=y",
])
def test_private_or_ambiguous_names_have_no_public_coordinate(slug):
    assert not valid_slug(slug)
    with pytest.raises(ValueError):
        package("plugin", slug, "2.0")


@pytest.mark.parametrize("kind", ["core", "WordPress", "Theme", "Plugin", "extension", "", False, [], None])
def test_only_canonical_kinds_are_public(kind):
    with pytest.raises(ValueError):
        package(kind, "demo", "2.0")


@pytest.mark.parametrize("version", [
    None, True, 1, [], "", "v1.0", "1.0.0-rc", "1+build", "1..0", ".1", "1.", "1.0\n", " 1", "1.0 ",
    "000", "1.00", "01.2", "1.0.09", "1_2", "1,2", "१", "0.４", "1000000000", "1.2.3.4.5.6.7.8.9",
])
def test_unsupported_version_cannot_be_approved(version):
    with pytest.raises(ValueError):
        key(version)
    with pytest.raises(ValueError):
        package("theme", "demo", version)


def test_numeric_components_preserve_trailing_zeroes():
    versions = ["0", "0.0", "1", "1.0", "1.0.0", "1.0.0.1", "1.2", "1.9", "1.10", "10",
                "999999999.0.0.0.0.0.0.999999999"]
    assert sorted(reversed(versions), key=key) == versions
    assert key(versions[-1]) == (999999999, 0, 0, 0, 0, 0, 0, 999999999)
