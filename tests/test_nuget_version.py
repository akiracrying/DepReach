"""VersionRelease ordering and intentional boundaries for untrusted OSV strings."""
import pytest

from scripts.nuget_version import key


@pytest.mark.parametrize("aliases", [
    ["0", "00", "0.0.0.0", "0.0.0+build"],
    ["1", "1.0", "1.0.0", "1.0.0.0", "01.00.00.0", "1+build.03"],
    ["1.02.3.4", "1.2.3.04", "1.2.3.4+abc-2.00"],
    ["1-Rc.2", "1.0-RC.2+12345", "1.0.0.0-rc.2+001.abc"],
    ["01.1-Preview-1.00A", "1.01.0.0-preview-1.00a"],
    ["0" * 246 + "2147483647", "2147483647.0.0"],
    ["1+" + "a" * 254, "1.0"],
])
def test_equivalent_spellings_and_metadata(aliases):
    assert len({key(value) for value in aliases}) == 1


def test_revision_precedes_release_and_numeric_labels_precede_text():
    ordered = [
        "0.9.9.999", "1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0-2147483647", "1.0.0-00alpha",
        "1-alpha", "1-ALPHA.0", "1-alpha.1", "1-alpha.beta", "1-alpha-1", "1-alpha10",
        "1-alpha2", "1-beta", "1-rc.2", "1-RC.10", "1-rc.A", "1.0.0",
        "1.0.0.1-alpha", "1.0.0.1", "1.0.0.2147483647", "1.0.1", "1.10", "2", "10",
    ]
    keys = [key(value) for value in ordered]
    assert all(isinstance(value, tuple) for value in keys)
    assert all(a < b for a, b in zip(keys, keys[1:]))
    assert sorted(reversed(ordered), key=key) == ordered


@pytest.mark.parametrize("value", [
    None, True, 1, 1.0, b"1.0", [], {}, "", " 1", "1 ", "1.\t2", "1.2.3\n", "１.0", "1-ßeta",
    "v1.0", "-1", "+1", ".1", "1.", "1..0", "1.2.3.4.5", "[1.0]", "1.*", "1.x", "1.2.*-*",
    "2147483648", "0002147483648", "1.2147483648", "1.0.2147483648", "1.0.0.2147483648",
    "1-", "1-01", "1.0.0-01", "1-rc.00", "1--1", "1-alpha.-2", "1-2147483648", "1-rc.99999999999",
    "1-.rc", "1-rc..2", "1-rc.", "1-rc_a", "1+", "1-rc+", "1-+build", "1+build+2", "1+build..3",
    "1+build.", "1+.build", "1+build_info", "1+private-token/secret", "1+" + "0" * 255,
    "0" * 257, "1-" + "9" * 254, "1." + "9" * 10000,
])
def test_rejects_malformed_and_unsupported_versions_without_echoing_them(value):
    with pytest.raises(ValueError, match="^Invalid or unsupported NuGet version$"):
        key(value)
