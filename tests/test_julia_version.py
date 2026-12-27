"""Julia package coordinates and precedence must preserve build revisions."""
from itertools import product

import pytest

from scripts.julia_version import key, valid_name, valid_uuid


@pytest.mark.parametrize("name", ["A", "A2", "Codec_jll", "Acme__", "a" * 100])
def test_supported_names(name):
    assert valid_name(name) is True


@pytest.mark.parametrize("name", [
    None, 1, False, [], {}, "", "1first", "_private", "Bad-Name", "Codec.jl", "Foo/bar",
    "A\n", "a\x00", "Aé", "A１", "a" * 101,
])
def test_unsupported_names(name):
    assert valid_name(name) is False


@pytest.mark.parametrize("uuid", [
    "11111111-2222-3333-4444-555555555555", "00000000-0000-0000-0000-000000000001",
    "23338594-aafe-5451-b93e-139f81909106",
])
def test_supported_uuids(uuid):
    assert valid_uuid(uuid) is True


@pytest.mark.parametrize("uuid", [
    None, 0, False, [], {}, "", "00000000-0000-0000-0000-000000000000",
    "23338594-AAFE-5451-B93E-139F81909106", "23338594aafe5451b93e139f81909106",
    "g3338594-aafe-5451-b93e-139f81909106", "23338594-aafe-5451-b93e-139f81909106\n",
    "23338594-aafe-5451-b93e-139f8190910", "23338594-aafe-5451-b93e-139f819091060",
])
def test_invalid_or_noncanonical_uuids(uuid):
    assert valid_uuid(uuid) is False


@pytest.mark.parametrize("version", [
    None, 1, False, [], {}, "", "v1.0.0", "1.0", "1", "1.2.3.4", "1.2.3rc1",
    "1.2.3-", "1.2.3+", "1.2.3-+", "1.2.3-a.", "1.2.3-a..b", "1.2.3++2",
    "1.2.3+1+2", "0.0.0+build_", "01.2.3", "1.02.3", "1.2.03", "1.2.3-01", "1.2.3+00.9",
    "１.0.0", "1.0.0+ß", " 1.0.0", "1.0.0\n", "1.0.0\x00", "1.2.3+" + "a" * 251,
    "4294967296.0.0", "0.4294967296.0", "0.0.4294967296", "0.0.0-18446744073709551616",
    "0.0.0+18446744073709551616", "1.0.0-" + "0" * 250,
])
def test_abstain_on_unsupported_versions(version):
    with pytest.raises(ValueError, match="^Invalid or unsupported Julia package version$"):
        key(version)


def test_length_limit():
    assert key("1.2.3+" + "a" * 250) > key("1.2.3")


def test_version_number_precedence():
    ordered = [
        "0.0.0", "1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0-18446744073709551615",
        "1.0.0-A", "1.0.0-a", "1.0.0-a+1", "1.0.0-a.2", "1.0.0-a.10", "1.0.0-a.rc",
        "1.0.0", "1.0.0+0", "1.0.0+1", "1.0.0+2", "1.0.0+2.10", "1.0.0+10",
        "1.0.0+18446744073709551615", "1.0.0+build-1", "1.0.1-rc.2", "1.9.9", "1.10.0",
        "4294967295.4294967295.4294967295",
    ]
    for (i, a), (j, b) in product(enumerate(map(key, ordered)), repeat=2):
        assert (a == b) == (i == j)
        assert (a < b) == (i < j)
