"""Maven range ordering without a JVM, a repository or a project build."""
import pytest

from scripts.maven_version import key


@pytest.mark.parametrize("aliases", [
    ("0", "00.0", "000000000.000.0.Final"),
    ("01", "1.0", "1.0.0", "1-ga", "1.Final", "1.0.RELEASE", "1Ga"),
    ("1.2.3", "1.002.003.0.0", "1.2.3.0-final"),
    ("1-alpha", "1.0-alpha0", "1.0.0.Alpha", "1a0"),
    ("1.0-a1", "1alpha1", "1.0-alpha-1", "1.0.alpha01", "1.A001"),
    ("1.0-B2", "1beta2", "1.0-beta-2", "1.0.BETA02"),
    ("1.M1", "1.0-Milestone1", "1.0-milestone-01", "1.0m1"),
    ("1.0-RC1", "1.0.cr01", "1.0-rc-1", "1RC1", "1.0.0-CR-1"),
    ("1-SNAPSHOT", "1.0.snapshot", "1.0.0Snapshot"),
    ("1.0.SP1", "1.0-sp-1", "1SP01"),
])
def test_equivalent_forms(aliases):
    assert len({key(value) for value in aliases}) == 1


def test_qualifier_and_numeric_order_across_release_boundaries():
    versions = [
        "0-alpha", "0-beta", "0", "0-sp1", "0.0.1-alpha", "0.0.1", "0.1", "0.99",
        "1-alpha", "1a1", "1.0-alpha-10", "1-beta", "1.0-B2", "1.0.B10",
        "1.0-milestone", "1.M1", "1-M2", "1.0.RC", "1.0-RC1", "1-CR2", "1.0-RC10",
        "1.0-SNAPSHOT", "1.0", "1-sp", "1.0.SP1", "1-SP2", "1-sp10",
        "1.0.0.1-alpha", "1.0.1-rc", "1.0.1", "1.0.9", "1.0.10", "1.1", "1.10",
        "2.0.0", "10.0.0", "100.0.0", "999999999.1",
    ]
    keys = [key(value) for value in versions]
    assert all(isinstance(item, tuple) for item in keys)
    assert all(left < right for left, right in zip(keys, keys[1:]))


def test_bounded_numeric_tokens_and_internal_zeroes():
    core = ".".join(["999999999"] * 16)
    assert key(core + "-milestone-999999999") < key(core + "-rc1")
    assert key("1.0.0.2") < key("1.0.1") < key("1.1.0.1")
    assert key("1.0.999999999") < key("1.1")


@pytest.mark.parametrize("raw", [
    None, 1, False, [], {"version": "1"}, b"1", "", " 1", "1 ", "1\n", "1\t", "v1.0", "V1",
    "١.٠", "1.０", "1-ſp", "1.0-private-label", "1.0-dev", "1.0-preview1", "1.0-jre",
    "1.0.Final-redhat-1", "1.0-android", "1.0.RELEASE.1", "1.0-rc1-SNAPSHOT",
    "1-a", "1.B", "1.0-M", "1.0-a-1", "1-M-2", "1.0-SNAPSHOT1", "1.0-final1", "1ga0",
    "1.0-release-2", "1.0-RC.1", "1.0.RC-1", "1.0-rc-", "1.0--rc", "1.0-rc--1",
    "1.0-1", "1.0-20250101.123456-1", "1.0+build", "1.0_final", "1.0_01", "1.0.1+1",
    "LATEST", "RELEASE", "[1.0,2.0)", "1.+", "1.x", "1.*", "*", "1..0", ".1", "1.", "-1",
    "1" * 10, "0" * 10, "1-rc1234567890", ".".join(["1"] * 17), "1." * 5000,
])
def test_unknown_orders_are_not_replaced_by_string_sorting(raw):
    with pytest.raises(ValueError, match="^Unsupported Maven version$"):
        key(raw)
