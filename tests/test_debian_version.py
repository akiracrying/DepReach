"""Synthetic Debian identities, numeric runs, punctuation and revisions."""
import pytest

from scripts.debian_version import key, valid_name, valid_release


def test_source_and_release_identities_are_strict():
    assert all(map(valid_name, ["aa", "7z", "codec-1.0++", "a" * 128]))
    assert not any(map(valid_name, [None, 42, "a", "+a", "Code", "a_b", "ab\n", "αβ", "a" * 129]))
    assert all(map(valid_release, ["1", "13", "99"]))
    assert not any(map(valid_release, ["01", "0", "100", "sid", "13.1", "１３", "13\n", 13, None]))


@pytest.mark.parametrize("versions", [
    ["1~~", "1~~a", "1~", "1", "1A", "1Z", "1a", "1z", "1+", "1-1-0", "1."],
    ["1a0~", "1a", "1a1", "1a9", "1a010", "1ab", "1a+"],
    ["1.0~rc1-10", "1.0~rc2", "1.0-0~test", "1.0", "1.0-1", "1.0-1+b1", "1.0-1+b2", "1.0-10"],
    ["1.0-2", "1.0-10", "1.0-1-1", "1.0-1-2", "1.0-1-10", "1.0-2-1"],
    ["9999", "1:0~", "1:0", "1:2.1-9", "2:0", "10:0", "2147483647:0"],
    ["9" * 255, "1" + "0" * 255, "9" * 256],
])
def test_order(versions):
    keys = list(map(key, versions))
    assert keys == sorted(set(keys))


@pytest.mark.parametrize("left,right", [
    ("1", "0:1-0"), ("1a", "01a00"), ("01:1.0-01", "1:01.00-1"),
    ("0", "0" * 256), ("1-1a", "1-01a0"), ("1~rc01+b02", "1~rc1+b2"),
])
def test_comparison_equivalence(left, right):
    assert key(left) == key(right)


@pytest.mark.parametrize("value", [
    "", None, 1, True, [], "1" * 257, "1\n", "v1", "1-β", "１", "1_2", "1/2", "1-", "-1",
    ":1", "1:", "2147483648:1", "a:1", "1:2:3", "1:2-3:4", "1-:2", "+1:1", "1:1-1-",
])
def test_unsupported_versions_never_compare(value):
    with pytest.raises(ValueError):
        key(value)
