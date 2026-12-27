"""Clojure source dependencies cannot stand in for JVM bytecode."""
import stat
from types import SimpleNamespace
import zipfile

import pytest

from scripts import jvm_jars
from tests.test_jvm_jars import _jar


_SOURCE = ("client/core.clj", b"(ns client.core)")
_MAVEN = "META-INF/maven/"


def _record(path, *, mode=0xFFFF0010, system=3, body=b"", method=zipfile.ZIP_STORED):
    info = zipfile.ZipInfo(path)
    info.external_attr = mode
    info.create_system = system
    info.compress_type = method
    return info, body


def _reject(data):
    with pytest.raises(ValueError, match="^invalid_jvm_jar$"):
        jvm_jars.read(data, java=17, allow_clojure_sources=True)


@pytest.mark.parametrize("name", ["example.clj", "client/route.cljc", "new_client/café.clj"])
def test_source_archive_needs_explicit_opt_in_and_cannot_supply_an_owner(name, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Source-only archives must stay opaque")

    for operation in ("subprocess.Popen", "zipfile.ZipFile.extractall", "zipfile.ZipFile.extract"):
        monkeypatch.setattr(operation, forbidden)
    monkeypatch.setattr(jvm_jars.jvm_class, "parse", forbidden)
    raw = _jar((name, "(def message \"λ\")".encode()), method=zipfile.ZIP_DEFLATED)
    with pytest.raises(ValueError, match="^invalid_jvm_jar$"):
        jvm_jars.read(raw, java=17)
    with pytest.raises(ValueError, match="^invalid_jvm_jar$"):
        jvm_jars.read(raw, java=17, allow_clojure_sources=1)
    assert jvm_jars.read(raw, java=17, allow_clojure_sources=True) == {}


@pytest.mark.parametrize("name", [
    "META-INF/client/core.clj", "META-INF/maven/core.clj", "client/core.cljs",
    "client/core.CLJ", "client/core.clj.txt", "client/.clj", "client/core.txt",
    "client/core.cljc/", "client/../core.clj", "bad path/core.clj", "client/.hidden/core.clj",
])
def test_only_namespace_resources_can_qualify(name):
    _reject(_jar((name, b"" if name.endswith("/") else _SOURCE[1])))


@pytest.mark.parametrize("body", [b"", b"\xef\xbb\xbf \t\n", b"\xff", b"(ns a)\x00"])
def test_no_source_evidence_from_empty_or_binary_entries(body):
    _reject(_jar(("client/core.cljc", body)))


@pytest.mark.parametrize("extra", [
    ("META-INF/MANIFEST.MF", b"Class-Path: other.jar\n"),
    ("client/Core.class", b"broken"),
    ("META-INF/hidden.class", b"ignored"),
    ("module-info.class", b"descriptor only"),
    ("client/Core.CLASS", b"broken"),
    ("client/other.jar", b"nested"),
    ("CLIENT/core.clj", b"duplicate"),
    _record("client/path.clj", mode=stat.S_IFLNK << 16),
])
def test_source_cannot_bypass_class_or_structure_checks(extra):
    _reject(_jar(_SOURCE, extra))
    _reject(_jar(extra, _SOURCE))


def test_maven_directory_markers_work_for_source_and_compiled_archives(monkeypatch):
    markers = [_record(_MAVEN + suffix) for suffix in ("", "org.clojure/", "org.clojure/spec.alpha/")]
    raw = _jar(*markers, _SOURCE)
    assert jvm_jars.read(raw, java=17, allow_clojure_sources=True) == {}
    cls = SimpleNamespace(owner="client/Core", methods={})
    monkeypatch.setattr(jvm_jars.jvm_class, "parse", lambda raw, java: cls)
    compiled = _jar(*markers, _SOURCE, ("client/Core.class", b"compiled"))
    assert jvm_jars.read(compiled, java=17) == {"client/Core": cls}
    assert jvm_jars.read(compiled, java=17, allow_clojure_sources=True) == {"client/Core": cls}


@pytest.mark.parametrize("record", [
    _record("client/"), _record("META-INF/"), _record("META-INF/mavenx/"),
    _record(_MAVEN + "org.example/demo/extra/"), _record(_MAVEN + "org.example/pom.xml"),
    _record(_MAVEN, system=0), _record(_MAVEN, mode=0xFFFF0000), _record(_MAVEN, mode=0xFFFF0410),
    _record(_MAVEN, mode=(stat.S_IFLNK << 16) | 0x10), _record(_MAVEN, body=b"payload"),
    _record(_MAVEN, method=zipfile.ZIP_DEFLATED),
])
def test_maven_mode_exception_requires_exact_empty_metadata_directory(record):
    _reject(_jar(_SOURCE, record))
