"""Carton 1.0 parser, exact release identities and numeric module requirements."""
import pytest

from scripts import carton_lock as lock


_HEADER = "# carton snapshot format: version 1.0\nDISTRIBUTIONS\n"
_DIST = "Example-Codec-1.02"
_FILE = _DIST + ".tar.gz"
_PATH = "D/DE/DEMO/" + _FILE
_PURL = "pkg:cpan/Example-Codec@1.02?author=DEMO"
_ENTRY = f"""  {_DIST}
    pathname: {_PATH}
    provides:
      Example::Codec 2.003
      Example::Alias undef
    requirements:
      Example::Other >= 1.01, != 1.021, < 2
      perl 5.010001
"""
_TEXT = _HEADER + _ENTRY


@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
@pytest.mark.parametrize("terminate", [True, False])
def test_exact_distribution_and_module_versions_survive(line_end, terminate):
    text = _TEXT if terminate else _TEXT.rstrip("\n")
    assert lock.read_lock(text.replace("\n", line_end)) == {
        _DIST: {"pathname": _PATH, "purl": _PURL,
                "provides": {"Example::Codec": "2.003", "Example::Alias": "undef"},
                "requirements": {"Example::Other": ">= 1.01, != 1.021, < 2", "perl": "5.010001"}}}
    assert lock.read_lock(_HEADER.replace("\n", line_end)) == {}


def test_empty_lists_do_not_supply_a_root_or_implicit_module():
    text = _HEADER + f"  {_DIST}\n    pathname: {_PATH}\n    provides:\n    requirements:\n"
    assert lock.read_lock(text)[_DIST] == {"pathname": _PATH, "purl": _PURL, "provides": {}, "requirements": {}}


def test_keep_multiple_providers_and_unknown_requirements_for_selection():
    text = _TEXT + _ENTRY.replace("1.02", "1.03").replace("D/DE/DEMO", "O/OT/OTHER")
    entries = lock.read_lock(text)
    assert list(entries) == [_DIST, "Example-Codec-1.03"]
    left, right = entries.values()
    assert left["provides"] == right["provides"]
    assert left["purl"] == _PURL and right["purl"] == "pkg:cpan/Example-Codec@1.03?author=OTHER"
    assert "Example::Other" in left["requirements"] and "Example::Other" not in right["provides"]


@pytest.mark.parametrize("suffix", [".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".zip"])
def test_accept_supported_archive_names(suffix):
    path = _PATH.removesuffix(".tar.gz") + suffix
    assert lock.pathname(path) == _PURL
    assert lock.read_lock(_TEXT.replace(_PATH, path))[_DIST]["purl"] == _PURL


@pytest.mark.parametrize("prefix", ["", "private/", "private/releases/"])
def test_no_registry_identity_in_relative_paths(prefix):
    path = prefix + _FILE
    assert lock.pathname(path) is None
    item = lock.read_lock(_TEXT.replace(_PATH, path))[_DIST]
    assert item["purl"] is None and item["pathname"] == path and item["provides"]["Example::Alias"] == "undef"


@pytest.mark.parametrize("path", [
    "https://private.invalid/" + _FILE, "//private/" + _FILE, "../" + _FILE, "./" + _FILE,
    "D/DE/DEMO/../" + _FILE, "D//DEMO/" + _FILE, "D/DE/demo/" + _FILE, "D/DO/DEMO/" + _FILE,
    "X/DE/DEMO/" + _FILE, "D/DE/DE/" + _FILE + ".sig", "D/DE/" + "D" * 65 + "/" + _FILE,
    "D/DE/DEMO/" + _FILE + "?author=SECRET", "D/DE/DEMO/%2Fprivate.tar.gz", "private\\" + _FILE,
    _PATH.replace("Codec", "::Codec"), _PATH.replace("Codec", "Co..dec"), _PATH.replace("1.02", "undef"),
    _PATH.replace("1.02", "latest"), _PATH.replace("1.02", "0+1"), _PATH.replace("1.02", "1.02 "),
    _PATH + "\x00", _PATH + "\n", None, 1, {}, [],
])
def test_invalid_or_mismatched_paths_do_not_leak(path):
    with pytest.raises(ValueError) as error:
        lock.pathname(path)
    assert "private" not in str(error.value) and _DIST not in str(error.value)


@pytest.mark.parametrize("before,after", [
    ("version 1.0", "version 1.01"), ("DISTRIBUTIONS", "distributions"), ("    pathname:", "   pathname:"),
    ("    pathname:", "    source:"), (_PATH, _PATH.replace("Codec", "Gateway")),
    (_PATH, _PATH.replace("1.02", "1.2")), (_PATH, _PATH.replace("1.02", "1.020")),
    ("    provides:", "   provides:"), ("    provides:", "    requirements:"),
    ("    provides:", "    provides:\n    provides:"), ("    requirements:", "    unknown:"),
    ("    requirements:", "    requirements:\n    requirements:"),
    ("    provides:", "    pathname: " + _PATH + "\n    provides:"),
    ("      Example::Codec 2.003", "      Example::Codec 2.003\n      Example::Codec 2.003"),
    ("      perl 5.010001", "      perl 5.010001\n      perl 5.010002"),
    ("Example::Alias", "perl"), ("Example::Alias", "Example::::Alias"), ("Example::Alias", "Example:Alias"),
    ("Example::Alias", "Example::Álias"), ("Example::Codec", "Example::Codec "), ("undef", "undef1"),
    ("5.010001", ""), ("5.010001", "undef"), ("5.010001", ">= 2, <= 1"), ("5.010001", "0 # comment"),
    ("2.003", "= 2.003"), ("      Example::Codec", "\tExample::Codec"),
    ("  " + _DIST, "    " + _DIST), ("\n", "\r"), ("\n", "\n\n"),
])
def test_bad_structure_or_invalid_module_data(before, after):
    assert before in _TEXT
    with pytest.raises(ValueError):
        lock.read_lock(_TEXT.replace(before, after))


@pytest.mark.parametrize("value", [None, {}, "", " ", 0, "\ufeff" + _TEXT, _HEADER + _DIST,
                                   _TEXT + "__EOF__\n", _TEXT + _ENTRY, _TEXT + "\n", _TEXT + "other\n"])
def test_unexpected_or_duplicate_input(value):
    with pytest.raises(ValueError):
        lock.read_lock(value)


@pytest.mark.parametrize("module,expected", [("Example", True), ("Acme::Test_2", True), ("strict", True),
                                             ("perl", True), ("A" * 256, True), ("A" * 257, False),
                                             ("Acme::", False), ("::Acme", False), ("A::B!", False),
                                             ("Foo:Bar", False), ("1", False), (None, False), ([], False)])
def test_modules(module, expected):
    assert lock.valid_module(module) is expected


@pytest.mark.parametrize("version,normalized", [
    ("1.02", "v1.20.0"), ("1.002003", "v1.2.3"), ("1.2", "v1.200.0"), ("1.23", "v1.230.0"),
    ("0.00001", "v0.0.10"), ("0", "v0.0.0"), ("1.2.3", "v1.2.3"), ("v1.2", "v1.2.0"),
    ("1.02_01", "v1.20.100"), ("1.021_03", "v1.21.30"), ("v1.2.3_4", "v1.2.34"),
    ("01.002.003", "v1.2.3"), ("1.234567890123456", "v1.234.567.890.123.456"),
    ("2147483647", "v2147483647.0.0"),
])
def test_perl_decimal_and_dotted_versions(version, normalized):
    assert lock.valid_version(version)
    assert lock.satisfies(version, "== " + normalized)
    assert lock.satisfies(normalized, ">= " + version + ", <= " + version)
    assert not lock.satisfies(version, "!= " + normalized)


@pytest.mark.parametrize("version,requirement,accepted", [
    ("1.02", "1.2", False), ("1.02", "1.002", True), ("1.002003", "== 1.2.3", True),
    ("1.002003", "!= 1.2.3", False), ("2.000", "< 2", False), ("2", "<=2", True),
    ("1.0", "> 1.00", False), ("1.002", "> 1.001", True), ("v1.2.3", ">=1.002, < 1.003", True),
    ("1.25", ">=1, != 1.25, <= 2", False), ("1.2", "> 0, <= 1.1, >= 1", False),
    ("1.2", "1, 1.3", False), ("undef", "0", True), ("undef", ">= 0", False), ("undef", "1", False),
])
def test_meet_each_requirement(version, requirement, accepted):
    assert lock.satisfies(version, requirement) is accepted


@pytest.mark.parametrize("version", ["undef", "", " 1", "1_", "1_2", "1._12", "1.2_3.4", "2..2", "1.",
                                     "1.0-rc", "v", "V1.0", "2147483648", "v1.2147483648.1",
                                     "1." + "0" * 255, "0.有", False, 2, {}, None])
def test_unsupported_version(version):
    assert lock.valid_version(version) is False
    if version != "undef":
        with pytest.raises(ValueError):
            lock.satisfies(version, "0")


@pytest.mark.parametrize("requirement", ["", "1,", ", 1", ">=1,,<2", " = 1", "= 1", "~> 1", "^2.0", "0 || 2",
                                         ">= 2, < 1", ">= 2, < 2", "> 2, <= 2", "== 1.0, == 2",
                                         "== 1.2, != v1.200", ">= 1, <= 1, != 1", "> 4, reject",
                                         ">= 1, <= 1, != v1", "1, " * 32 + "1", ">=" + " " * 4096 + "1",
                                         ">= 2147483648", "1\n", False, 0, [], None])
def test_invalid_intersections_even_if_an_earlier_term_would_fail(requirement):
    with pytest.raises(ValueError):
        lock.satisfies("0", requirement)


def test_distribution_and_input_limits(monkeypatch):
    monkeypatch.setattr(lock, "_MAX_DISTS", 1)
    monkeypatch.setattr(lock, "_MAX_BYTES", len(_TEXT))
    assert len(lock.read_lock(_TEXT)) == 1
    with pytest.raises(ValueError):
        lock.read_lock(_TEXT + " ")
    monkeypatch.setattr(lock, "_MAX_BYTES", 16 * 1024 * 1024)
    with pytest.raises(ValueError):
        lock.read_lock(_TEXT + _ENTRY.replace("Codec", "More"))


@pytest.mark.parametrize("extra", ["      Example::Extra 2\n", "      Extra 0\n"])
def test_independent_aggregate_module_budgets(monkeypatch, extra):
    monkeypatch.setattr(lock, "_MAX_MODULES", 2)
    assert len(lock.read_lock(_TEXT)) == 1
    text = _TEXT.replace("    requirements:", extra + "    requirements:") if "::" in extra else _TEXT + extra
    with pytest.raises(ValueError):
        lock.read_lock(text)
