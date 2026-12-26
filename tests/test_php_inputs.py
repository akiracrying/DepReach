"""Verify the PSR-4, component, revision and external file boundary offline."""
import hashlib
import json

import pytest

from scripts import php_inputs
from scripts.build_calls import Inputs
from tests.test_ci import read, write
from tests.test_composer_graph import _manifest
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_BRIDGE = "pkg:composer/demo/bridge@1.0.0"
_CODEC = "pkg:composer/demo/codec@1.2.3"
_TEST = "pkg:composer/demo/test@1.0.0"
_ENTRY = r"App\Entry::run"
_TARGET = r"Demo\Codec::decode"


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _package(name, namespace, reference, version="1.0.0", **fields):
    return {
        "name": name, "version": version, "autoload": {"psr-4": {namespace + "\\": "src/"}},
        "source": {"type": "git", "url": f"https://github.com/{name}.git", "reference": reference},
        "dist": {"type": "zip", "url": f"https://api.github.com/repos/{name}/zipball/{reference}",
                 "reference": reference, "shasum": ""}, **fields,
    }


def _file(directory, purl, namespace, name, reference, method):
    raw = f"<?php namespace {namespace}; class {name} {{ public static function {method} }}".encode()
    digest = hashlib.sha256(raw).hexdigest()
    (directory / (digest + ".php")).write_bytes(raw)
    return {"class": namespace + "\\" + name, "path": "src/" + name + ".php", "purl": purl,
            "reference": reference, "sha256": digest}


def _fixture(tmp_path):
    path = tmp_path / "inventory/composer.lock"
    manifest, lock = _manifest(
        {"name": "demo/app", "require": {"demo/bridge": "^1"}, "require-dev": {"demo/test": "*"},
         "autoload": {"psr-4": {"App\\": "src"}}},
        [_package("demo/bridge", "Bridge", "a" * 40, "v1.0.0", require={"demo/codec": "^1.2"}),
         _package("demo/codec", "Demo", "b" * 40, "1.2.3")],
        [_package("demo/test", "Test", "c" * 40)])
    write(path, lock)
    path.with_name("composer.json").write_bytes(manifest)
    sources = tmp_path / "sources"
    sources.mkdir()
    doc = {
        "schema": 1, "lock_sha256": _hash(path), "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "entry": _ENTRY,
        "files": [
            _file(sources, "root", "App", "Entry", None, r"run() { \Bridge\Proxy::call(); }"),
            _file(sources, _BRIDGE, "Bridge", "Proxy", "a" * 40, r"call() { \Demo\Codec::decode(); }"),
            _file(sources, _CODEC, "Demo", "Codec", "b" * 40, "decode() {}"),
        ],
        "targets": [{"purl": _CODEC, "advisory": "TEST-OLD", "symbol": _TARGET}],
    }
    return path, write(tmp_path / "review.json", doc), sources, doc


def _load(path, catalog, sources, doc):
    write(catalog, doc)
    return php_inputs.load(Inputs(path.parent, path.parent.parent / "out"), path, catalog, sources)


def test_bind_review_to_exact_production_references_and_nesting(tmp_path):
    path, catalog, sources, doc = _fixture(tmp_path)
    extra = _file(sources, _CODEC, r"Demo\Text", "Parser", "b" * 40, "parse() {}")
    extra["path"] = "src/Text/Parser.php"
    doc["files"].append(extra)
    doc["targets"].append({"purl": _CODEC, "advisory": "TEST-OLD", "symbol": r"Demo\Text\Parser::parse"})
    result = _load(path, catalog, sources, doc)
    assert result["lock_sha256"] == _hash(path) and result["manifest_sha256"] == _hash(path.with_name("composer.json"))
    assert result["review_sha256"] == _hash(catalog) and result["entry"] == _ENTRY
    assert result["references"] == {_BRIDGE: "a" * 40, _CODEC: "b" * 40}
    assert result["targets"] == {(_CODEC, "TEST-OLD"): [_TARGET, r"Demo\Text\Parser::parse"]}
    for item in doc["files"]:
        sha = item["sha256"]
        assert result["files"][item["class"]] == {
            "purl": item["purl"], "sha256": sha, "source": (sources / (sha + ".php")).read_bytes()}


def test_missing_intermediate_file_does_not_invent_an_input_or_change_target_version(tmp_path):
    path, catalog, sources, doc = _fixture(tmp_path)
    del doc["files"][1]
    result = _load(path, catalog, sources, doc)
    assert result["references"] == {_CODEC: "b" * 40}
    assert set(result["files"]) == {r"App\Entry", r"Demo\Codec"}


@pytest.mark.parametrize("autoload", [
    {"psr-4": {"App\\": "lib/"}}, {"psr-4": {"app\\": "lib/"}}, {"psr-4": {"Demo\\Text\\": "lib/"}},
    {"psr-4": {"": "src/"}}, {"psr-4": {"Bridge": "src/"}}, {"psr-4": {"Bridge\\": ["src", "lib"]}},
    {"psr-4": {"Bridge\\": "../src"}}, {"psr-4": {"Bridge\\": "//host/share"}},
    {"psr-4": {"Bridge\\": r"C:\src"}}, {"psr-4": {"Bridge\\": "src//lib"}},
    {"psr-4": {"Bridge\\": "src/."}}, {"psr-4": {"Bridge\\": None}},
    {"psr-4": []}, {"files": ["bootstrap.php"]}, {"classmap": ["src/"]}, {"psr-0": {"Bridge": "src"}},
])
def test_even_an_unsubmitted_package_cannot_supply_a_competing_loader(tmp_path, autoload):
    path, catalog, sources, doc = _fixture(tmp_path)
    del doc["files"][1]
    lock = read(path)
    lock["packages"][0]["autoload"] = autoload
    doc["lock_sha256"] = _hash(write(path, lock))
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("case", ["missing_edge", "wrong_constraint", "missing_origin", "conflict", "duplicate"])
def test_new_digest_cannot_legitimize_invalid_graph_or_source(tmp_path, case):
    path, catalog, sources, doc = _fixture(tmp_path)
    lock = read(path)
    bridge, codec = lock["packages"]
    if case == "missing_edge":
        del bridge["require"]
    elif case == "wrong_constraint":
        bridge["require"]["demo/codec"] = "^2"
    elif case == "missing_origin":
        del codec["source"], codec["dist"]
    elif case == "conflict":
        codec["dist"]["reference"] = "e" * 40
    else:
        lock["packages"].append({**codec, "version": "2.0.0"})
    doc["lock_sha256"] = _hash(write(path, lock))
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("field,value", [
    ("schema", True), ("schema", 1.0), ("extra", None), ("files", []), ("targets", []),
    ("entry", _TARGET), ("entry", "App\\Entry"), ("entry", r"App\Entry::../secret"),
    ("entry", r"app\Entry::run"), ("entry", None), ("lock_sha256", "0" * 64), ("manifest_sha256", ""),
])
def test_exact_schema_entry_and_digests(tmp_path, field, value):
    path, catalog, sources, doc = _fixture(tmp_path)
    doc[field] = value
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("field,value", [
    ("class", r"Bridge\Proxy"), ("class", r"demo\Codec"), ("class", r"\Demo\Codec"),
    ("path", "src/codec.php"), ("path", "src/../Codec.php"), ("path", "vendor/demo/codec/src/Codec.php"),
    ("reference", "c" * 40), ("reference", None), ("sha256", "../secret"), ("sha256", False),
    ("purl", _BRIDGE), ("purl", "pkg:composer/demo/codec@2.0.0"), ("extra", 1),
])
def test_file_identity_is_exact_and_case_sensitive(tmp_path, field, value):
    path, catalog, sources, doc = _fixture(tmp_path)
    doc["files"][-1][field] = value
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("case", ["dev", "class", "path", "target", "root", "owner", "advisory"])
def test_reject_ambiguous_or_unbound_owners(tmp_path, case):
    path, catalog, sources, doc = _fixture(tmp_path)
    target = doc["targets"][0]
    if case == "dev":
        doc["files"].append(_file(sources, _TEST, "Test", "Run", "c" * 40, "run() {}"))
    elif case == "class":
        doc["files"].append(_file(sources, _CODEC, "Demo", "codec", "b" * 40, "log() {}"))
    elif case == "path":
        lock = read(path)
        lock["packages"][1]["autoload"]["psr-4"]["Other\\"] = "src/"
        doc["lock_sha256"] = _hash(write(path, lock))
        doc["files"].append(_file(sources, _CODEC, "Other", "Codec", "b" * 40, "log() {}"))
    elif case == "target":
        doc["targets"].append({**target, "symbol": r"Demo\Codec::DECODE"})
    elif case == "root":
        target.update(purl="root", symbol=_ENTRY)
    elif case == "owner":
        target["purl"] = _BRIDGE
    else:
        target["advisory"] = "<invalid>"
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("case", ["mutated", "internal", "duplicate_key", "nul", "encoding", "changed"])
def test_only_read_reviewed_external_bytes_and_confirm_stability(tmp_path, case):
    path, catalog, sources, doc = _fixture(tmp_path)
    inputs = Inputs(path.parent, tmp_path / "out")
    item = doc["files"][0]
    source = sources / (item["sha256"] + ".php")
    if case == "mutated":
        source.write_bytes(b"<?php // modified")
    elif case == "internal":
        catalog = write(path.parent / catalog.name, doc)
    elif case == "duplicate_key":
        catalog.write_bytes(b'{"schema":1,' + json.dumps(doc).encode()[1:])
    elif case in {"nul", "encoding"}:
        raw = b"\x00" if case == "nul" else b"\xff"
        item["sha256"] = hashlib.sha256(raw).hexdigest()
        (sources / (item["sha256"] + ".php")).write_bytes(raw)
        write(catalog, doc)
    else:
        php_inputs.load(inputs, path, catalog, sources)
        source.write_bytes(b"<?php // changed later")
        with pytest.raises(ValueError):
            inputs.confirm()
        return
    with pytest.raises(ValueError):
        php_inputs.load(inputs, path, catalog, sources)


@pytest.mark.parametrize("limit", ["_MAX_FILES", "_MAX_FILE", "_MAX_TOTAL", "_MAX_TARGETS", "_MAX_PREFIXES"])
def test_bounded_input(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(php_inputs, limit, 0)
    with pytest.raises(ValueError):
        _load(*_fixture(tmp_path))
