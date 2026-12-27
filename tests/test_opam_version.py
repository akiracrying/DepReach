"""Use opam version and name rules independently of URL encoding."""
import pytest

from scripts.opam_version import key, valid_name


@pytest.mark.parametrize("name", [
    "a", "OCaml", "ocaml-base-compiler", "Z3", "7zip", "a_b", "gtk+", "a" * 100,
])
def test_valid_names(name):
    assert valid_name(name) is True


@pytest.mark.parametrize("name", [
    None, False, 2, [], {}, "", "012", "+-_9", "name.version", "foo/", "a b", "a@b", "a☃", "é",
    "hello\n", "a" * 101,
])
def test_unsupported_names(name):
    assert valid_name(name) is False


@pytest.mark.parametrize("version", [
    None, False, 1, [], {}, "", "1:2.0", "é", "a２", "1.0\n", " 1", "1 rc1", "1.0\0", "2/1", "1@2",
    "a" * 257, "1" * 5000,
])
def test_unsupported_versions_leave_gaps(version):
    with pytest.raises(ValueError, match="Invalid or unsupported opam package version"):
        key(version)


@pytest.mark.parametrize("a,b", [
    ("1.0", "01.000"), ("1.2", "1.02-0"), ("1.0-01", "1.0-1"), ("a0", "a"),
    ("v1.0b000", "v01.0b"), ("1.0~rc002", "1.0~rc2"), ("1.", "1.0"), ("1-", "1"),
    ("0" * 256, "0"), ("1-alpha-000", "1-alpha-0"),
])
def test_leading_zeros_and_missing_final_numeric_runs(a, b):
    assert key(a) == key(b)
    assert key(a) >= key(b) and key(a) <= key(b)


@pytest.mark.parametrize("before,after", [
    ("1.0~rc1", "1.0"), ("1.0~~", "1.0~"), ("1.0~rc9", "1.0~rc10"),
    ("1.2", "1.10"), ("1.2", "1.2.0"), ("2", "10"), ("1.0-2", "1.0-10"),
    ("1.0-~", "1.0"), ("1.0", "1.0-a"), ("1.0-z", "1.0-+"),
    ("1.0-999", "1.0+1"), ("1.0-999", "1.0-a-1"), ("1.0-a-2", "1.0-a-11"),
    ("2.0~beta", "2.0-~beta"), ("a~", "a0~"), ("a0~", "a"), ("a", "a0a"),
    ("a0a", "aa"), ("a", "a1"), ("a999", "aA"), ("AZ", "Aa"), ("z", "+"),
    ("1+", "1."), ("1.", "1_"), ("1.0+flambda2", "1.0+flambda10"),
    ("9" * 255, "1" + "0" * 255),
])
def test_opam_order(before, after):
    assert key(before) < key(after)
    assert key(after) > key(before)
