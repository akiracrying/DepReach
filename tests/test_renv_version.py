"""The version comparator never rewrites an installation coordinate."""
from itertools import product

import pytest

from scripts.renv_version import key, valid_name


@pytest.mark.parametrize("name", ["A", "rJava", "Rcpp", "a..b", "A3", "data.table", "A" * 100])
def test_public_package_names(name):
    assert valid_name(name) is True


@pytest.mark.parametrize("name", [
    None, 1, False, [], {}, "R", "", ".dots", "trailing.", "1first", "a-b", "a_b",
    "é", "R３", "r Java", "a\n", "a\x00", "pkg/child", "A" * 101,
])
def test_invalid_or_runtime_names(name):
    assert valid_name(name) is False


@pytest.mark.parametrize("version", [
    None, 1, False, [], {}, 1.0, "", "1", "1.", "1-", ".1", "1-.2", "1..2", "1--2",
    "0.0 ", " 1-0", "1.0\n", "1.0\x00", "v1.0", "1.0+build", "1.0-rc1", "1.0e2",
    "1.2/3", "1.2_3", "١.٠", "1.２", "2147483648.0", "1.0002147483648",
    "1.0.0002147483648", "1." + "9" * 254, "1." + "0" * 255,
])
def test_abstain_on_non_package_versions_and_integer_overflow(version):
    with pytest.raises(ValueError, match="^Invalid or unsupported R package version$"):
        key(version)


def test_valid_bounds():
    assert key("1." + "0" * 254) == key("1.0")
    assert key("2147483647.0002147483647-0") == (2147483647, 2147483647)


def test_integer_order_separator_equivalence_and_zero_padding():
    groups = [
        ("0.0", "0-0-0", "00.000"),
        ("0.0.0-1", "0-0.0.01"),
        ("1.0", "1-0-0-0", "01.0000"),
        ("1.0-1", "1.0.1", "1-00.001-0"),
        ("1.0.1.0.1",),
        ("1.0-2",),
        ("1.0.10", "1-0-10"),
        ("1.1",),
        ("1.9", "1.9-0"),
        ("1.10",),
        ("10.0",),
    ]
    samples = [(i, key(version)) for i, group in enumerate(groups) for version in group]
    for (i, a), (j, b) in product(samples, repeat=2):
        assert (a == b) == (i == j)
        assert (a < b) == (i < j)
