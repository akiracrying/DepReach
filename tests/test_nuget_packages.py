"""Synthetic nupkg archives, no .NET runtime, registry, extraction or installation."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import zipfile

import pytest

from scripts import nuget_packages as packages
from tests.nuget_example import build


_NAME, _VERSION = "Example.Api", "1.0.0"
_FILE = "example.api.1.0.0.nupkg"
_LIB = "lib/net8.0/_._"
_SPEC = "Example.Api.nuspec"
_DEPENDENCY = '<dependency id="Example.Core" version="[1.0.0, 2.0.0)" exclude="Build,Analyzers" />'
_GROUP = '<group targetFramework="net8.0">' + _DEPENDENCY + "</group>"
_NUSPEC = ('<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
           '<metadata><id>Example.Api</id><version>1.0.0</version><authors>Demo</authors>'
           '<description>Private fixture data</description><repository type="git" />'
           '<dependencies>' + _GROUP + '</dependencies></metadata></package>')
_CORE = "package/services/metadata/core-properties/" + "a" * 32 + ".psmdcp"
_NS = "http://schemas.openxmlformats.org/package/2006/"
_REL = (f'<Relationships xmlns="{_NS}relationships">'
        f'<Relationship Target="/{_SPEC}" Id="r1" Type="manifest"/>'
        f'<Relationship Target="/{_CORE}" Id="r2" Type="properties"/></Relationships>')


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("feed attempted to extract, connect or run commands")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "zipfile.ZipFile.extract", "zipfile.ZipFile.extractall"):
        monkeypatch.setattr(operation, forbidden)


def _raw(*entries, spec=_NUSPEC):
    contents = io.BytesIO()
    with zipfile.ZipFile(contents, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_SPEC, spec)
        for path, data in entries or [(_LIB, b"")]:
            archive.writestr(path, data)
    return contents.getvalue()


def _feed(tmp_path, raw):
    folder = tmp_path / "private-feed"
    folder.mkdir()
    (folder / _FILE).write_bytes(raw)
    manifest = tmp_path / "private-list.json"
    digest = base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    row = {"id": _NAME, "version": _VERSION, "sha512": digest, "listed": True}
    manifest.write_text(json.dumps({"schema_version": 1, "packages": [row]}), encoding="utf-8")
    return folder, manifest


def _reject(tmp_path, raw, reason=r"nuget_[a-z_]+"):
    with pytest.raises(ValueError, match="^" + reason + "$"):
        packages.Feed(*_feed(tmp_path, raw), outside=())


def test_sdk_style_metadata_and_only_opaque_assembly_data(tmp_path):
    raw = _raw(("lib/net8.0/Example.Api.dll", b"fixture only, never load"),
               ("_rels/.rels", _REL),
               ("[Content_Types].xml", f'<Types xmlns="{_NS}content-types">'
                                       '<Default Extension="dll" ContentType="application/octet"/></Types>'),
               (_CORE, f'<coreProperties xmlns="{_NS}metadata/core-properties"><version>1.0.0</version>'
                       '</coreProperties>'))
    folder, path = _feed(tmp_path, raw)
    feed = packages.Feed(folder, path, outside=(tmp_path / "project", tmp_path / "output"))
    assert feed.info == {"mode": "snapshot", "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "records": 1}
    expected = {"id": _NAME, "version": _VERSION,
                "sha512": base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii"),
                "dependencies": {"Example.Core": "[1.0.0, 2.0.0)"}}
    row = feed.lookup("EXAMPLE.API", _VERSION)
    assert row == expected
    row["dependencies"].clear()
    assert feed.lookup(_NAME, _VERSION) == expected
    assert list(folder.iterdir()) == [folder / _FILE]
    with pytest.raises(ValueError, match="^nuget_package_missing$"):
        feed.lookup(_NAME, "1.0.1")


def test_complete_offline_example_with_two_releases(tmp_path):
    root, folder, path, _ = build(tmp_path)
    feed = packages.Feed(folder, path, outside=(root,))
    assert feed.info["records"] == 3
    assert feed.lookup("Sample.Gateway", "2.0.0")["dependencies"] == {"Sample.Codec": "1.2.3"}
    for version in ("1.2.3", "1.2.4"):
        assert feed.lookup("sample.codec", version)["dependencies"] == {}


@pytest.mark.parametrize("change", ["duplicate", "extra", "type", "case", "version", "listed", "hash", "limit"])
def test_manifest_contract(tmp_path, change):
    folder, path = _feed(tmp_path, _raw())
    document = json.loads(path.read_bytes())
    row = document["packages"][0]
    if change == "extra":
        row["path"] = "private-path"
    elif change == "type":
        document["schema_version"] = True
    elif change == "case":
        document["packages"].append({**row, "id": _NAME.lower()})
    elif change == "version":
        row["version"] = "01.2.3"
    elif change == "listed":
        row["listed"] = 1
    elif change == "hash":
        row["sha512"] = row["sha512"][:-3] + "B=="
    elif change == "limit":
        document["packages"] = [{**row, "version": f"1.0.{i}"} for i in range(65)]
    raw = json.dumps(document)
    if change == "duplicate":
        raw = '{"schema_version":1,' + raw[1:]
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError, match="^nuget_invalid_manifest$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("part", [
    "../private", "/x", "lib\\net8.0\\a.dll", "lib/net8.0/../a.dll", "lib/net8.0/com1.dll",
    "lib/net8.0/a:b.dll", "lib/net8.0/a.dll", "lib/net8.0/A.dll.", "lib/net8.0/b.dll/x.dll",
    "tools/install.ps1", "build/a.targets", "buildTransitive/a.props", "analyzers/dotnet/cs/a.dll",
    "runtimes/linux-x64/native/tool", "native/tool.dll", "ref/net8.0/a.dll", "lib/net6.0/a.dll",
    "Other.nuspec", "EXAMPLE.Api.nuspec", "contentFiles/any/test.cs", ".signature.p7s",
])
def test_only_portable_noncolliding_members(tmp_path, part):
    _reject(tmp_path, _raw(("lib/net8.0/A.dll", b"fixture"), (part, b"private")))


@pytest.mark.parametrize("change", [
    ("Example.Api", "Another"), ("<version>1.0.0", "<version>1.0.1"), ("net8.0", "net7.0"),
    (_GROUP, _GROUP + _GROUP), (_GROUP, _DEPENDENCY), (_DEPENDENCY, _DEPENDENCY + _DEPENDENCY.lower()),
    ("Example.Core", "example.api"), ("Build,Analyzers", "Runtime"), ("[1.0.0, 2.0.0)", "*"),
    ("</metadata>", "<contentFiles/></metadata>"), ("</package>", "<files/></package>"),
    ("<package ", '<!DOCTYPE package [<!ENTITY demo "private">]><package '),
])
def test_reject_nuspec_that_cannot_bind_the_checked_graph(tmp_path, change):
    _reject(tmp_path, _raw(spec=_NUSPEC.replace(*change)), "nuget_invalid_nuspec")


@pytest.mark.parametrize("spec", ["1.2.3", "[1.2.3]", "[1.2.3, )", "(,2.0.0]", "[1.2.3,1.2.3]", "(1.0.0,2.0.0)"])
def test_supported_dependency_versions_retain_the_original_range(tmp_path, spec):
    raw = _raw(spec=_NUSPEC.replace("[1.0.0, 2.0.0)", spec))
    feed = packages.Feed(*_feed(tmp_path, raw), outside=())
    assert feed.lookup(_NAME, _VERSION)["dependencies"] == {"Example.Core": spec}


@pytest.mark.parametrize("spec", [None, "1.2", "1.2.3-*", "01.2.3", "(,)", "[1.2.3,]", "(1.2.3,1.2.3]",
                                  "[2.0.0,1.0.0]", "[1.0.0,2.0.0", "1000000000.1.1", "1.2.3+build"])
def test_invalid_or_ambiguous_intervals(spec):
    assert not packages.valid_spec(spec)


def test_reject_external_opc_relationship(tmp_path):
    _reject(tmp_path, _raw((_LIB, b""), ("_rels/.rels", _REL.replace("/" + _SPEC, "https://example.invalid/x"))))


def test_reject_symlink_inside_archive(tmp_path):
    link = zipfile.ZipInfo("lib/net8.0/Example.dll")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    _reject(tmp_path, _raw((link, b"private-path")))


@pytest.mark.parametrize("case", ["truncated", "header", "extra", "ratio", "placeholder", "duplicate", "count"])
def test_bounded_unambiguous_zip(tmp_path, case):
    raw = _raw()
    if case == "truncated":
        raw = raw[:-1]
    elif case == "header":
        raw = raw.replace(_SPEC.encode(), _SPEC.lower().encode(), 1)
    elif case == "extra":
        raw += b"private"
    elif case == "ratio":
        raw = _raw(("lib/net8.0/Example.dll", b"x" * 200_000))
    elif case == "placeholder":
        raw = _raw((_LIB, b""), ("lib/net8.0/Example.dll", b"fixture"))
    elif case == "duplicate":
        with pytest.warns(UserWarning):
            raw = _raw((_LIB, b""), (_LIB, b""))
    else:
        raw = _raw(*[(f"lib/net8.0/a{i}.dll", b"fixture") for i in range(128)])
    _reject(tmp_path, raw)


@pytest.mark.parametrize("kind,link", [
    ("archive", "symlink"), ("manifest", "symlink"), ("parent", "symlink"),
    ("archive", "hardlink"), ("manifest", "hardlink"),
])
def test_linked_feed_entries_are_never_loaded(tmp_path, monkeypatch, kind, link):
    folder, path = _feed(tmp_path, _raw())
    target = {"archive": folder / _FILE, "manifest": path, "parent": folder}[kind]
    original = Path.lstat

    def linked(candidate):
        info = original(candidate)
        if target != candidate:
            return info
        fields = list(info)
        if link == "symlink":
            fields[stat.ST_MODE] = stat.S_IFLNK
        else:
            fields[stat.ST_NLINK] = 2
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", linked)
    with pytest.raises(ValueError, match="^nuget_unsafe_feed$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("kind", ["outside", "manifest_inside", "extra", "dir", "missing", "hash", "wrong_name"])
def test_trust_boundary_matches_exactly_the_available_archives(tmp_path, kind):
    folder, path = _feed(tmp_path, _raw())
    outside = ()
    if kind == "outside":
        outside = (tmp_path,)
    elif kind == "manifest_inside":
        other = folder / "manifest.json"
        other.write_bytes(path.read_bytes())
        path = other
    elif kind == "extra":
        (folder / "private.nupkg").write_bytes(b"private")
    elif kind == "dir":
        (folder / "private").mkdir()
    elif kind == "missing":
        folder = tmp_path / "empty"
        folder.mkdir()
    elif kind == "hash":
        (folder / _FILE).write_bytes(b"not the package")
    else:
        (folder / _FILE).rename(folder / "other.nupkg")
    message = "nuget_package_hash_mismatch" if kind == "hash" else r"nuget_[a-z_]+"
    with pytest.raises(ValueError, match="^" + message + "$"):
        packages.Feed(folder, path, outside=outside)


@pytest.mark.parametrize("kind", ["archive", "manifest", "extra", "same_size"])
def test_lookup_rechecks_after_open(tmp_path, kind):
    folder, path = _feed(tmp_path, _raw())
    feed = packages.Feed(folder, path, outside=())
    feed.lookup(_NAME, _VERSION)
    if kind == "archive":
        (folder / _FILE).write_bytes(b"private")
    elif kind == "manifest":
        path.write_bytes(path.read_bytes() + b"\n")
    elif kind == "same_size":
        archive = folder / _FILE
        before = archive.stat()
        raw = archive.read_bytes()
        archive.write_bytes(b"X" + raw[1:])
        os.utime(archive, ns=(before.st_atime_ns, before.st_mtime_ns))
    else:
        (folder / "private").mkdir()
    with pytest.raises(ValueError, match=r"^nuget_[a-z_]+$"):
        feed.lookup(_NAME, _VERSION)
