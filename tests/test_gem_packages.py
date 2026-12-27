"""Verify RubyGems snapshots without extracting files or evaluating package code."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat

import pytest

from scripts import gem_packages as packages
from tests.gem_fixtures import _compress, _metadata, _package, _tar, archive


_NAME, _VERSION = "Example-lib", "1.2.3"
_ERROR = r"^gem_[a-z_]{1,60}$"
_SPEC = _metadata(_NAME, _VERSION, {"helper": "~> 2.0"}, ">= 0", ">= 0")
_DATA = _tar([("lib/fixture.rb", b"# Inert file\n")])


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution, extraction or YAML object loading")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "tarfile.TarFile.extract", "tarfile.TarFile.extractall",
                      "yaml.load", "yaml.safe_load", "yaml.unsafe_load"):
        monkeypatch.setattr(operation, forbidden)


def _files(root, *archives):
    cache, manifest = root / "cache", root / "index.json"
    cache.mkdir()
    rows = []
    for version, data in archives or [(_VERSION, archive(_NAME, _VERSION))]:
        digest = hashlib.sha256(data).hexdigest()
        (cache / (digest + ".gem")).write_bytes(data)
        rows.append({"name": _NAME, "version": version, "sha256": digest})
    manifest.write_bytes(json.dumps({"schema_version": 1, "packages": rows}).encode())
    return cache, manifest


def _reject(tmp_path, raw):
    with pytest.raises(ValueError, match=_ERROR):
        packages.Feed(*_files(tmp_path, (_VERSION, raw)), outside=())


def test_locked_versions_are_separate_and_returned_records_are_copies(tmp_path):
    deps = {"helper": "~> 1.0, >= 1.0.4", "second": "!= 1.0.0"}
    first = archive(_NAME, _VERSION, deps, ruby=">= 3.1", rubygems="> 3")
    assert first == archive(_NAME, _VERSION, deps, ruby=">= 3.1", rubygems="> 3")
    second = archive(_NAME, "1.2.4")
    cache, manifest = _files(tmp_path, (_VERSION, first), ("1.2.4", second))
    feed = packages.Feed(cache, manifest, outside=(tmp_path / "output",))
    assert feed.info == {"source": "rubygems", "mode": "snapshot",
                         "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    feed.digests.clear()
    feed.lookup(_NAME, _VERSION)["require"].clear()
    assert feed.digests == {(_NAME, _VERSION): hashlib.sha256(first).hexdigest(),
                            (_NAME, "1.2.4"): hashlib.sha256(second).hexdigest()}
    assert feed.lookup(_NAME, _VERSION) == dict(name=_NAME, version=_VERSION, require=deps,
                                               ruby=">= 3.1", rubygems="> 3")
    assert feed.lookup(_NAME, "1.2.4") == dict(name=_NAME, version="1.2.4", require={},
                                              ruby=">= 0", rubygems=">= 0")
    for key in ((_NAME.lower(), _VERSION), (_NAME, "1.2.3.0"), ([], _VERSION)):
        with pytest.raises(ValueError, match="^gem_package_missing$"):
            feed.lookup(*key)
    feed.confirm()


def test_does_not_project_development_dependencies(tmp_path):
    spec = _SPEC.replace(b":runtime", b":development")
    spec += b"homepage: https://example.invalid\nemail: [nobody@example.invalid]\n"
    feed = packages.Feed(*_files(tmp_path, (_VERSION, _package(spec, _DATA))), outside=())
    assert feed.lookup(_NAME, _VERSION)["require"] == {}


def _psych():
    # Psych emits numeric references for repeated requirements and version objects.
    prefix = _SPEC.split(b"dependencies:")[0]
    middle = _SPEC[_SPEC.index(b"executables:"):_SPEC.index(b"required_ruby_version:")]
    suffix = _SPEC[_SPEC.index(b"requirements: []"):]
    return prefix + b"""dependencies:
- !ruby/object:Gem::Dependency
  name: helper
  requirement: &1 !ruby/object:Gem::Requirement
    requirements:
    - - "~>"
      - &2 !ruby/object:Gem::Version
        version: '2.0'
  type: :runtime
  prerelease: false
  version_requirements: *1
""" + middle + b"""required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - &3
    - ">="
    - *2
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - *3
""" + suffix


def test_psych_requirements_can_share_already_complete_values(tmp_path):
    feed = packages.Feed(*_files(tmp_path, (_VERSION, _package(_psych(), _DATA))), outside=())
    assert feed.lookup(_NAME, _VERSION) == dict(name=_NAME, version=_VERSION, require={"helper": "~> 2.0"},
                                               ruby=">= 2.0", rubygems=">= 2.0")


@pytest.mark.parametrize("old,new", [
    (b'"1.10"', b"1.10"), (b'"0"', b"0"), (b'"1.2"', b"1.2"),
    (b"specification_version: 4", b'specification_version: "4"'),
    (b"rubygems_version: 4.1.4", b"rubygems_version: 4.10"),
    (b"summary: Offline fixture", b"summary: :other"), (b"authors: [DepReach]", b"authors:\n- :runtime"),
    (b"metadata: {}", b"metadata:\n  type: :runtime"), (b"metadata: {}", b"metadata:\n  :example: test"),
    (b"--- ", b"\n--- "), (b"--- ", b"# comment\n--- "), (b"--- ", b"\xef\xbb\xbf--- "), (b"--- ", b""),
    (b'"helper"', b"true"), (b'"helper"', b"off"), (b'"helper"', b"Null"),
    (b'"helper"', b"2026-01-01"), (b'"helper"', b"123"), (b'"helper"', b":helper"),
    (b'"~>"', b":operator"), (b'"1.10"', b":version"),
])
def test_implicit_psych_types_and_noncanonical_headers_are_rejected(tmp_path, old, new):
    spec = _metadata(_NAME, _VERSION, {"helper": "~> 1.2"}, ">= 1.10", ">= 0")
    assert old in spec
    _reject(tmp_path, _package(spec.replace(old, new), _DATA))


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_quoted_short_versions_keep_their_precision(tmp_path, newline):
    spec = _metadata(_NAME, _VERSION, {"true": "~> 1.10"}, ">= 1.10", ">= 0")
    spec = spec.replace(b'"1.2.3"', b"1.2.3").replace(b'"0"', b"'0'").replace(b'"~>"', b"~>")
    spec = spec.replace(b"summary: Offline fixture", b"summary: ':other'").replace(b"\n", newline)
    feed = packages.Feed(*_files(tmp_path, (_VERSION, _package(spec, _DATA))), outside=())
    assert feed.lookup(_NAME, _VERSION) == dict(name=_NAME, version=_VERSION, require={"true": "~> 1.10"},
                                               ruby=">= 1.10", rubygems=">= 0")


@pytest.mark.parametrize("old,new", [
    (b"*1", b"*3"), (b"*1", b"*2"), (b"*2", b"*3"), (b"&3", b"&1"), (b"*3", b"*4"),
    (b"dependencies:", b"dependencies: &4"), (b"metadata: {}", b"metadata: &4 {}"),
    (b"licenses: []", b"licenses: [*2]"), (b"authors: [DepReach]", b"authors: &4 [*4]"),
    (b"test_files: []", b"*1: []"), (b"summary: Offline fixture", b"summary: [" + b"*1," * 3000 + b"]"),
])
def test_only_bounded_backwards_references_to_typed_values(tmp_path, old, new):
    assert old in _psych()
    _reject(tmp_path, _package(_psych().replace(old, new, 1), _DATA))


@pytest.mark.parametrize("old,new", [
    (b"Gem::Specification", b"Gem::Other"), (b"Gem::Version", b"Other"), (b"Gem::Dependency", b"Gem::Version"),
    (b"Gem::Requirement", b"Gem::Dependency"), (b"Example-lib", b"example-lib"), (b"1.2.3", b"1.2.4"),
    (b"platform: ruby", b"platform: x86_64-linux"), (b"extensions: []", b"extensions: [ext/extconf.rb]"),
    (b"executables: []", b"executables: [foo]"), (b"bindir: bin", b"bindir: lib"),
    (b"require_paths: [lib]", b"require_paths: [../lib]"), (b"lib/fixture.rb", b"lib/other.rb"),
    (b"files: [lib/fixture.rb]", b"files: [lib/fixture.rb, lib/fixture.rb]"), (b"helper", b"Example-lib"),
    (b"~>", b">="), (b'">="', b'"bad"'), (b":runtime", b":unsupported"), (b":runtime", b"':runtime'"),
    (b"prerelease: false", b"prerelease: true"), (b"prerelease: false", b'prerelease: "false"'),
    (b"cert_chain: []", b"cert_chain: [x]"), (b"requirements: []", b"requirements: [libfoo]"),
    (b"required_ruby_version:", b"other:"), (b"required_rubygems_version:", b"other:"),
    (b"version_requirements:", b"requirement:"), (b"version_requirements:", b"other:"),
    (b"authors: [DepReach]", b"authors: !ruby/object:Gem::Version {version: 0}"),
    (b"metadata: {}", b"metadata: {nested: {a: b}}"), (b"metadata: {}", b"metadata: {<<: {a: b}}"),
    (b"summary: Offline fixture", b"summary: !ruby/object:Unknown {}"),
    (b"summary: Offline fixture", b"summary: &text [*text]"),
    (b"summary: Offline fixture", b"summary: [unclosed"), (b"summary: Offline fixture", b"summary: \xff"),
    (b"summary: Offline fixture", b"summary: " + b"[" * 30 + b"]" * 30),
    (b"summary: Offline fixture", b"summary: " + b"A" * (256 * 1024)),
    (b"test_files: []", b"test_files: []\n---\nother: doc"), (b"test_files: []", b"platform: ruby"),
    (b"test_files: []", b"signing_key: /private"), (b"test_files: []", b"post_install_message: hello"),
    (b"test_files: []", b"test_files: [../file]"), (b"extra_rdoc_files: []", b"extra_rdoc_files: [unlisted]"),
])
def test_untrusted_or_contradictory_metadata(tmp_path, old, new):
    assert old in _SPEC
    _reject(tmp_path, _package(_SPEC.replace(old, new, 1), _DATA))


@pytest.mark.parametrize("requirement", ["1.0.pre", "1.00", "1.0.0-alpha", "1 || 2", "9999999999",
                                         "1.2.3.4.5.6.7.8.9", ">= 1, >= 1", ">= 1, >="])
@pytest.mark.parametrize("field", ["ruby", "rubygems", "require"])
def test_all_constraints_are_numeric_and_bounded(tmp_path, field, requirement):
    value = {"helper": requirement} if field == "require" else requirement
    _reject(tmp_path, archive(_NAME, _VERSION, **{field: value}))


@pytest.mark.parametrize("names", [
    ["../foo.rb"], ["a/../foo.rb"], ["/home/file.rb"], ["c:/foo.rb"], ["lib//x.rb"], ["lib/./x.rb"],
    ["lib\\file.rb"], [".git/config"], ["nul"], ["COM1.rb"], ["dir./a.rb"], ["lib/rubygems_plugin.rb"],
    ["lib/rubygems_plugin"], ["lib/bundler_plugin.rb"],
    ["bin/tool"], ["EXE/tool"], ["lib/native.bundle"], ["lib/thing.SO"], ["lib/thing.dll"], ["lib/tool.exe"],
    ["lib/fixture.rb", "lib/fixture.rb"], ["lib/one", "lib/one/two"], ["lib/one/two", "lib/one"],
    ["lib/one", "Lib/two"], ["lib/one", "lib/ONE"], ["a/" * 24 + "b.rb"],
])
def test_unambiguous_pure_ruby_members_even_if_spec_lists_them(tmp_path, names):
    data = _tar([(name, b"file") for name in names])
    spec = _SPEC.replace(b"[lib/fixture.rb]", json.dumps(names).encode())
    _reject(tmp_path, _package(spec, data))


def _header(tar, start, data):
    buf = bytearray(tar)
    buf[start:start + len(data)] = data
    buf[148:156] = b"        "
    buf[148:156] = ("%06o" % sum(buf[:512])).encode() + b"\0 "
    return bytes(buf)


@pytest.mark.parametrize("start,value", [
    (156, b"1"), (156, b"2"), (156, b"5"), (156, b"g"), (156, b"x"), (156, b"L"), (156, b"S"),
    (100, b"0000755"), (100, b"0004644"), (100, b"0120644"), (124, b"77777777777"),
    (157, b"link"), (258, b"bad"), (32, b"hidden"), (345, b"../"), (350, b"hidden"),
])
def test_no_tar_extensions_or_alternate_names(tmp_path, start, value):
    _reject(tmp_path, _package(_SPEC, _header(_DATA, start, value)))


@pytest.mark.parametrize("body", [b"#! /bin/sh", b"\x7fELF\x00", b"MZ\x00"])
def test_no_executables(tmp_path, body):
    _reject(tmp_path, _package(_SPEC, _tar([("lib/fixture.rb", body)])))


@pytest.mark.parametrize("kind", [
    "truncated", "trailing", "padding", "checksum", "duplicate", "missing", "extra", "body", "metadata",
    "corrupt", "appended", "other-hash", "checksums-alias", "inner-padding", "inner-trailer", "unlisted",
])
def test_checksums_and_tar_framing(tmp_path, kind):
    raw = _package(_SPEC, _DATA)
    entries = packages._tar(raw, 3)
    if kind == "truncated":
        raw = raw[:1024]
    elif kind == "trailing":
        raw += b"x" * 512
    elif kind == "padding":
        raw = raw[:1023] + b"x" + raw[1024:]
    elif kind == "checksum":
        raw = raw[:143] + b"1" + raw[144:]
    elif kind == "duplicate":
        raw = _tar([*entries.items(), next(iter(entries.items()))])
    elif kind == "missing":
        raw = _tar(list(entries.items())[:2])
    elif kind == "extra":
        raw = _tar([*entries.items(), ("metadata", _SPEC)])
    elif kind == "inner-padding":
        raw = _package(_SPEC, _DATA[:1023] + b"x" + _DATA[1024:])
    elif kind == "inner-trailer":
        raw = _package(_SPEC, _DATA[:1024])
    elif kind == "unlisted":
        raw = _package(_SPEC, _tar([("lib/fixture.rb", b"x"), ("lib/extra.rb", b"y")]))
    else:
        checksums = gzip.decompress(entries["checksums.yaml.gz"])
        if kind == "body":
            entries["data.tar.gz"] = _compress(_DATA + b"\0" * 512)
        elif kind == "metadata":
            entries["metadata.gz"] = _compress(_SPEC + b"\n")
        elif kind == "corrupt":
            entries["checksums.yaml.gz"] = entries["checksums.yaml.gz"][:-1]
        elif kind == "appended":
            entries["checksums.yaml.gz"] += _compress(b"")
        elif kind == "other-hash":
            entries["checksums.yaml.gz"] = _compress(checksums.replace(b"SHA512", b"SHA1"))
        else:
            entries["checksums.yaml.gz"] = _compress(checksums.replace(b"SHA512:", b"SHA512: &alias"))
        raw = _tar(entries.items())
    _reject(tmp_path, raw)


@pytest.mark.parametrize("kind", ["schema", "empty", "overflow", "extra", "name", "version", "leading",
                                  "sha", "case", "repeat", "collision", "duplicate-key", "unknown", "bad"])
def test_manifest_is_an_exact_approval(tmp_path, kind):
    cache, manifest = _files(tmp_path)
    doc = json.loads(manifest.read_bytes())
    item = doc["packages"][0]
    if kind == "schema":
        doc["schema_version"] = True
    elif kind == "empty":
        doc["packages"].clear()
    elif kind == "overflow":
        doc["packages"] *= 257
    elif kind == "extra":
        doc["approved"] = True
    elif kind == "name":
        item["name"] = "Example/user"
    elif kind == "version":
        item["version"] = "1.2"
    elif kind == "leading":
        item["version"] = "1.2.03"
    elif kind == "sha":
        item["sha256"] = item["sha256"].upper()
    elif kind == "case":
        doc["packages"].append(dict(item, name=_NAME.lower(), sha256="0" * 64))
    elif kind == "repeat":
        doc["packages"].append(dict(item, sha256="0" * 64))
    elif kind == "collision":
        doc["packages"].append(dict(item, version="1.2.4"))
    elif kind == "unknown":
        item["url"] = "https://example.invalid/"
    raw = json.dumps(doc).encode()
    if kind == "bad":
        raw = b"\xff"
    elif kind == "duplicate-key":
        raw = b'{"schema_version": 1,' + raw[1:]
    manifest.write_bytes(raw)
    with pytest.raises(ValueError, match="^gem_invalid_manifest$"):
        packages.Feed(cache, manifest, outside=())


@pytest.mark.parametrize("kind", ["overlap", "manifest", "extra", "hash", "missing", "relative", "dotdot", "inside"])
def test_external_inputs_are_exact_and_disjoint(tmp_path, kind):
    folder, manifest = _files(tmp_path)
    outside = ()
    if kind == "overlap":
        outside = (tmp_path,)
    elif kind == "inside":
        outside = (folder / "missing",)
    elif kind == "manifest":
        manifest = folder / "manifest.json"
        manifest.write_bytes(b"private-data")
    elif kind == "extra":
        (folder / "additional").mkdir()
    elif kind == "hash":
        next(folder.iterdir()).write_bytes(b"private-data")
    elif kind == "missing":
        folder = tmp_path / "empty"
        folder.mkdir()
    elif kind == "relative":
        manifest = Path("index.json")
    else:
        folder = folder / ".." / folder.name
    with pytest.raises(ValueError, match=_ERROR):
        packages.Feed(folder, manifest, outside=outside)


@pytest.mark.parametrize("kind,link", [("archive", True), ("manifest", True), ("folder", True),
                                       ("archive", False), ("manifest", False)])
def test_linked_inputs_are_not_read(tmp_path, monkeypatch, kind, link):
    folder, manifest = _files(tmp_path)
    target = {"archive": next(folder.iterdir()), "manifest": manifest, "folder": folder}[kind]
    original = Path.lstat

    def linked(candidate):
        info = original(candidate)
        if candidate != target:
            return info
        values = list(info)
        if link:
            values[stat.ST_MODE] = stat.S_IFLNK
        else:
            values[stat.ST_NLINK] = 2
        return os.stat_result(values)

    monkeypatch.setattr(Path, "lstat", linked)
    with pytest.raises(ValueError, match="^gem_unsafe_feed$"):
        packages.Feed(folder, manifest, outside=())


@pytest.mark.parametrize("item", ["manifest", "archive", "extra"])
def test_recheck_file_contents_even_after_restoring_mtime(tmp_path, item):
    folder, manifest = _files(tmp_path)
    feed = packages.Feed(folder, manifest, outside=())
    if item == "extra":
        (folder / "private-extra").mkdir()
    else:
        path = manifest if item == "manifest" else next(folder.iterdir())
        info = path.stat()
        path.write_bytes(b"x" + path.read_bytes()[1:])
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    for check in (feed.confirm, lambda: feed.lookup(_NAME, _VERSION)):
        with pytest.raises(ValueError, match="^gem_feed_changed$"):
            check()


@pytest.mark.parametrize("limit", ["_ARCHIVE", "_TOTAL", "_EXPANDED"])
def test_limits_cover_expansion_and_every_release(tmp_path, monkeypatch, limit):
    first, second = archive(_NAME, _VERSION), archive(_NAME, "1.2.4")
    monkeypatch.setattr(packages, limit, len(first) * (2 if limit == "_TOTAL" else 1) - 1)
    with pytest.raises(ValueError, match="^gem_package_limit$"):
        packages.Feed(*_files(tmp_path, (_VERSION, first), ("1.2.4", second)), outside=())


def test_unused_releases_must_also_be_verified(tmp_path):
    first = archive(_NAME, _VERSION)
    second = archive("Another", "1.2.4")
    with pytest.raises(ValueError, match="^gem_invalid_package$"):
        packages.Feed(*_files(tmp_path, (_VERSION, first), ("1.2.4", second)), outside=())
