"""Cabal coordinates keep exact case and every numeric version component."""
import pytest

from scripts.cabal_version import key, valid_name


@pytest.mark.parametrize("name", [
    "a", "Cabal", "Cabal-syntax", "AC-HalfInteger", "3d-graphics-examples", "a50", "HTTP",
    "a-2b-3c", "a1b2", "1a-2b3", "a" * 100,
])
def test_case_sensitive_hackage_names(name):
    assert valid_name(name) is True


@pytest.mark.parametrize("name", [
    None, True, 0, [], {}, "", "2", "123", "12-codec", "codec-42", "codec-42-extra", "-codec",
    "codec-", "a--b", "a_b", "a.b", "a/b", "café", "a２", "a\x00", " codec", "codec\n", "a" * 101,
])
def test_reject_ambiguous_package_names(name):
    assert valid_name(name) is False


@pytest.mark.parametrize("version", [
    None, False, 1, 0.1, [], {}, "", ".1", "1.", "1..0", "00", "01", "0.01", "1.00", "1.0.000",
    "1.2-rc", "1.2-3", "v1.0", "1.2+3", "-1", "+0", "1 0", "١.٠", "1.２", "2\x00", "1.2\n",
    " 1", "1.2 ", "1000000000", "1.1000000000", "1." * 128 + "1", "9" * 5000,
])
def test_unsupported_versions_leave_gaps(version):
    with pytest.raises(ValueError, match="Invalid or unsupported Cabal package version"):
        key(version)


def test_numeric_bounds_and_exact_length():
    assert key("0.999999999") == (0, 999999999)
    assert key("1." * 127 + "10") == (1,) * 127 + (10,)


def test_extra_numeric_segments_change_version_identity():
    ordered = (
        "0", "0.0", "0.0.0", "0.0.0.1", "0.0.1", "0.1", "1", "1.0", "1.0.0", "1.0.0.0",
        "1.0.0.0.0", "1.0.0.0.1", "1.0.0.1", "1.0.0.10", "1.0.1", "1.9", "1.10", "2", "10",
    )
    for left, right in zip(ordered, ordered[1:]):
        assert key(left) < key(right)
