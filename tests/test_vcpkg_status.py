"""Authored completed and inconsistent vcpkg status snapshots."""
import pytest

from scripts import vcpkg_status as status


_ABI = "dc" * 32


def _paragraph(name="codec", triplet="x64-linux", *, version="1.2.3", feature=None, extra=()):
    kind = f"Feature: {feature}" if feature is not None else f"Version: {version}"
    return "\n".join((f"Package: {name}", kind, *extra, f"Architecture: {triplet}", "Multi-Arch: same",
                      "Status: install ok installed")) + "\n\n"


def _reject(text):
    with pytest.raises(ValueError) as error:
        status.parse(text)
    assert str(error.value) == "Invalid vcpkg status or parser limit exceeded"


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_installations_merge_only_matching_features_and_preserve_missing_targets(newline):
    text = (
        _paragraph(feature="rapid", extra=("Depends: codec, codec:arm64-osx, backend, tool:x64-windows",))
        + _paragraph("tool", "x64-linux")
        + _paragraph("codec", "arm64-osx", version="2.1-beta.0+build", extra=("Default-Features: rapid",))
        + _paragraph(extra=("Port-Version: 2", f"Abi: {_ABI}", "Depends: backend, codec:x64-linux",
                            "Default-Features: fast, future"))
        + _paragraph(feature="fast", extra=("Depends: backend, codec, tool",))
    )
    assert status.parse(text.rstrip().replace("\n", newline)) == [
        {"name": "codec", "triplet": "arm64-osx", "version": "2.1-beta.0+build", "port_version": 0,
         "features": [], "abi": None, "dependencies": []},
        {"name": "codec", "triplet": "x64-linux", "version": "1.2.3", "port_version": 2,
         "features": ["fast", "rapid"], "abi": _ABI, "dependencies": [
             ("backend", "x64-linux"), ("codec", "arm64-osx"), ("tool", "x64-linux"), ("tool", "x64-windows"),
         ]},
        {"name": "tool", "triplet": "x64-linux", "version": "1.2.3", "port_version": 0,
         "features": [], "abi": None, "dependencies": []},
    ]


def test_only_prose_has_opaque_continuations():
    extra = ("Maintainer: Test <owner@private.invalid>", "    Package: hidden",
             "Description: Authored \u65e5\u672c\u8a9e", "    Depends: hidden", "    Status: purge ok not-installed")
    assert status.parse(_paragraph(extra=extra)) == status.parse(_paragraph())


@pytest.mark.parametrize("text", ["", "\r\n", "\n\n"])
def test_empty_snapshot_has_no_installations(text):
    assert status.parse(text) == []


@pytest.mark.parametrize("text", [
    None, b"Package: codec", _paragraph() + _paragraph(), _paragraph() + _paragraph(version="3.0"),
    _paragraph(feature="fast"), _paragraph() + _paragraph(triplet="arm64-osx", feature="fast"),
    _paragraph() + 2 * _paragraph(feature="fast"),
    _paragraph() + _paragraph(feature="fast", extra=("Version: 1.2.3",)),
    _paragraph() + _paragraph(feature="fast", extra=("Port-Version: 1",)),
    _paragraph() + _paragraph(feature="fast", extra=(f"Abi: {_ABI}",)),
    _paragraph() + _paragraph(feature="fast", extra=("Default-Features: extra",)),
    _paragraph() + _paragraph(feature="core"), _paragraph() + _paragraph(feature="default"),
    _paragraph() + _paragraph(feature="a/b"), _paragraph().replace("install ok installed", "install ok half-installed"),
    _paragraph() + _paragraph("old").replace("install ok installed", "purge ok not-installed"),
    _paragraph().replace("install ok installed", "hold ok installed"),
    _paragraph().replace("Multi-Arch: same\n", ""), _paragraph().replace("Multi-Arch: same", "Multi-Arch: foreign"),
    _paragraph().replace("Status: install ok installed\n", ""), _paragraph().replace("Architecture: x64-linux\n", ""),
    _paragraph().replace("Package: codec\n", ""), _paragraph().replace("Version: 1.2.3\n", ""),
    _paragraph().replace("Package: codec", "Package: codec\npackage: other"),
    _paragraph().replace("Version: ", "Version:\t"), _paragraph().replace("\n", "\r"),
    _paragraph().replace("\n", "\x00"), _paragraph().replace("\n", "\u2028"),
    _paragraph().replace("\n", "\ud800"), "    orphan\n" + _paragraph(),
    _paragraph() + "    orphan\n", _paragraph().rstrip() + "\n" + _paragraph("other"),
    _paragraph("Codec"), _paragraph("a--b"), _paragraph(triplet="ARM64"),
    _paragraph(version="1.2.3#2"), _paragraph(version="1..2"), _paragraph(version="1.2."),
])
def test_reject_ambiguous_or_incomplete_installations(text):
    _reject(text)


@pytest.mark.parametrize("field", [
    "Version: 2", "Package: codec", "Feature: fast", "Architecture: x64-linux", "Status: install ok installed",
    "Multi-Arch: same", "Unknown: opaque", "Depends: ", "Depends: foo,", "Depends: ,foo", "Depends: foo,,bar",
    "Depends: foo:", "Depends: bar:x64:extra", "Depends: foo[core]", "Depends: foo (windows)", "Depends: $(foo)",
    "Depends: foo@version", "Depends: A", "Depends: foo:x64_WIN", "Depends: foo\n    bar",
    "Depends: foo\nDepends: bar", "Description: text\n\tinvalid", "Maintainer: private\n   ",
    "Default-Features: fast,", "Default-Features: fast,fast", "Default-Features: x (linux)",
    "Port-Version: -1", "Port-Version: +1", "Port-Version: 01", "Port-Version: 2147483648",
    "Abi: " + _ABI.upper(), "Abi: " + _ABI[:-1], "Abi: " + "x" * 64, "Abi: " + _ABI + "a",
])
def test_reject_ambiguous_fields(field):
    _reject(_paragraph(extra=(field,)))


def test_identifier_limits_are_shared_with_build_selection():
    for validate in (status.valid_name, status.valid_triplet, status.valid_feature, status.valid_version):
        assert validate("a" * 100) and validate("x64-linux")
        for value in (None, False, [], "", "a" * 101, "x\n", "a/b", "\uff11", "-extra"):
            assert validate(value) is False
    assert status.valid_version("A~b_1.2+e") and not status.valid_name("A~b_1.2+e")
    assert not status.valid_feature("default") and not status.valid_feature("core")
    assert status.parse(_paragraph(extra=("Port-Version: 2147483647",)))[0]["port_version"] == 2**31 - 1


def test_features_and_dependencies_are_bounded_before_deduplication():
    text = _paragraph() + "".join(_paragraph(feature=f"part-{n}") for n in range(128))
    assert len(status.parse(text)[0]["features"]) == 128
    _reject(text + _paragraph(feature="excess"))
    text = _paragraph(extra=("Depends: " + "codec," * 49_999 + "leaf",))
    assert status.parse(text)[0]["dependencies"] == [("leaf", "x64-linux")]
    _reject(text + _paragraph(feature="extra", extra=("Depends: leaf",)))


def test_paragraph_and_installation_budgets_are_independent(monkeypatch):
    monkeypatch.setattr(status, "_MAX_INSTALLATIONS", 2)
    monkeypatch.setattr(status, "_MAX_PARAGRAPHS", 3)
    text = _paragraph() + _paragraph(triplet="arm64-osx")
    _reject(text + _paragraph("other"))
    assert len(status.parse(text + _paragraph(feature="fast"))) == 2
    _reject(text + _paragraph(feature="fast") + _paragraph(feature="faster"))


def test_byte_limit_counts_multibyte_prose(monkeypatch):
    text = _paragraph(extra=("Description: \u65e5",))
    monkeypatch.setattr(status, "_MAX_BYTES", len(text.encode()))
    assert status.parse(text) == status.parse(_paragraph())
    _reject(text + "\n")
