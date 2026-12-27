"""Synthetic Alpine version tokens and bounded public origin identities."""
import pytest

from scripts.alpine_version import key, valid_name, valid_release


def test_public_origin_and_release():
    assert all(map(valid_name, ["a", "foo-1.0", "lib_c++", "a" * 128]))
    assert not any(map(valid_name, [None, 42, "_a", ".deps", "ALP", "a/", "a\n", "α", "a" * 129]))
    assert all(map(valid_release, ["3.0", "3.1", "3.23", "3.99"]))
    assert not any(map(valid_release, ["edge", "v3.24", "3.024", "3.24.0", "3.24\n", "3.100", "3.０", 3, None]))


@pytest.mark.parametrize("versions", [
    ["1_alpha", "1_beta", "1_pre", "1_rc", "1", "1_cvs", "1_svn", "1_git", "1_hg", "1_p"],
    ["1_rc1-r999", "1_rc2", "1_rc10", "1", "1-r0", "1-r1", "1-r10", "1~a", "1_p", "1a", "1z", "1.0"],
    ["1_alpha_pre", "1_alpha", "1_alpha-r1", "1_alpha~a", "1_alpha0", "1_alpha1", "1_alpha_p"],
    ["1_rc1_alpha", "1_rc1", "1_rc1_p", "1_rc2", "1-r0", "1_git20260101", "1a_rc1-r0", "1a"],
    ["1.0", "1.00", "1.01", "1.010", "1.02", "1.09", "1.1", "1.2", "1.10"],
    ["0", "0001", "2", "10", "9" * 18],
    ["1~0", "1~00", "1~1", "1~10", "1~2", "1~a", "1~a-r1", "1~af", "1~b"],
    ["2.0.0a_alpha1", "2.0.0a_alpha1-r1", "2.0.0a_beta2", "2.0.0a", "2.0.0b", "2.0.0.0"],
    ["1.0_git1~ff-r1", "1.0_git1~ff-r2", "1.0_git2", "1.0_p"],
])
def test_precedence(versions):
    keys = list(map(key, versions))
    assert keys == sorted(set(keys))


@pytest.mark.parametrize("left,right", [
    ("01", "1"), ("000.0", "0.0"), ("1-r000", "1-r0"), ("1.02a_rc001-r02", "1.02a_rc1-r2"),
    ("00_git000123~00ab-r01", "0_git123~00ab-r1"),
])
def test_equivalent_comparisons(left, right):
    assert key(left) == key(right)


@pytest.mark.parametrize("value", [
    "", None, 1, True, [], "1\n", "β", "１", "v1", "1:2", "+2", "1.2+3", "1.0-rc", "1.0-r", "1-r2-r3",
    "1.", "1a2", "1..2", "1a.1", "1ab", "1A", "1_", "1_rca", "1_x", "1_p2a", "1_rc2.3",
    "1-r1~a", "1~", "1~DEAD", "1~gg", "1~a_p", "1~a~b", "1_α", "1~" + "0" * 255,
    "1" * 19, "1." + "2" * 19, "1_rc" + "0" * 19, "1-r" + "0" * 19,
])
def test_invalid_or_unbounded_versions(value):
    with pytest.raises(ValueError):
        key(value)


def test_length_limit_includes_hash():
    assert key("1~" + "f" * 254) > key("1-r0")
