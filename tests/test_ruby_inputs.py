"""Verify Bundler restrictions without evaluating any Ruby or invoking a resolver."""
import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ruby_inputs
from scripts.build_calls import Inputs
from scripts.discovery import load_inventory
from tests.test_ci import write


_RUBY = Path(os.environ.get("DEPREACH_RUBY_SMOKE_BINARY", ""))
_BRIDGE = "pkg:gem/demo-bridge@1.0.0"
_CODEC = "pkg:gem/demo-codec@1.2.3"
_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    demo-bridge (1.0.0)
      demo-codec (~> 1.2, >= 1.2.3)
    demo-codec (1.2.3)

PLATFORMS
  ruby

DEPENDENCIES
  demo-bridge (~> 1.0)

BUNDLED WITH
   2.5.0
"""


@pytest.fixture(autouse=True)
def _offline(request, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution")

    for path in ("socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, forbidden)
    if request.function is not test_numeric_constraints_match_rubygems:
        monkeypatch.setattr("subprocess.Popen", forbidden)


@pytest.mark.skipif(not _RUBY.is_absolute(), reason="requires an explicitly provisioned Ruby CLI")
def test_numeric_constraints_match_rubygems(tmp_path):
    versions = "0 0.1 0.9.9 1 1.0 1.0.0 1.1.0 1.1.1.0 1.2.3 1.2.3.4 1.2.4 1.3.0 2.0 2.9.9 10 10.1 10.10 11".split()
    operators = ("~> ", "!= ", "= ", "< ", "> ", "<= ", ">= ", "")
    pairs = [(version, op + bound) for version, op, bound in itertools.product(versions, operators, versions)]
    # Feed only these fixed numeric pairs to the interpreter's own RubyGems
    # implementation. No Gemfile, CLI input or third-party gem is loaded.
    program = r"""
STDIN.each_line do |line|
  version, requirement = line.chomp.split("\t", 2)
  puts Gem::Requirement.new(requirement).satisfied_by?(Gem::Version.new(version))
end
"""
    env = {
        "PATH": str(_RUBY.parent), "LANG": "C",
        **{key: str(tmp_path) for key in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR", "GEM_HOME", "GEM_PATH")},
        **{key: os.environ[key] for key in ("SystemRoot", "SystemDrive") if key in os.environ},
    }
    data = "".join(f"{version}\t{requirement}\n" for version, requirement in pairs)
    result = subprocess.run([_RUBY, "--disable-gems", "-rrubygems/requirement", "-e", program],
                            cwd=tmp_path, env=env, input=data, text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    for (version, requirement), expected in zip(pairs, result.stdout.splitlines(), strict=True):
        try:
            ruby_inputs._matches(version, requirement)
            actual = "true"
        except ValueError:
            actual = "false"
        assert actual == expected, (version, requirement)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _file(sources, owner, purl, method):
    source = f"# Café\nmodule {owner}\n  def self.{method}\n  end\nend\n".encode()
    digest = _sha(source)
    (sources / (digest + ".rb")).write_bytes(source)
    return {"owner": owner, "purl": purl, "sha256": digest}


def _fixture(tmp_path, text=_LOCK):
    path = tmp_path / "inventory/Gemfile.lock"
    path.parent.mkdir()
    path.write_bytes(text.encode())
    sources = tmp_path / "sources"
    sources.mkdir()
    doc = {
        "schema": 1, "lock_sha256": _sha(path.read_bytes()), "platform": "ruby", "entry": "App.run",
        "files": [
            _file(sources, "App", "root", "run\n    Bridge.route"),
            _file(sources, "Bridge", _BRIDGE, "route\n    Codec.decode"),
            _file(sources, "Codec", _CODEC, "decode"),
        ],
        "targets": [{"purl": _CODEC, "advisory": "TEST-OLD", "symbol": "Codec.decode"}],
    }
    return path, write(tmp_path / "review.json", doc), sources, doc


def _load(path, catalog, sources, doc):
    write(catalog, doc)
    return ruby_inputs.load(Inputs(path.parent, catalog.parent / "out"), path, catalog, sources)


def test_scopes_bind_to_exact_refs_without_changing_inventory(tmp_path):
    checksums = (f"CHECKSUMS\n  demo-bridge (1.0.0) sha256={'a' * 64}\n"
                 f"  demo-codec (1.2.3) sha256={'b' * 64}\n\nRUBY VERSION\n   ruby 3.3.0p0\n\n")
    text = _LOCK.replace("BUNDLED WITH", checksums + "BUNDLED WITH").replace("\n", "\r\n")
    path, catalog, sources, doc = _fixture(tmp_path, text)
    doc["files"].append(_file(sources, "Tools::Check", _CODEC, "valid?"))
    doc["targets"].append({"purl": _CODEC, "advisory": "TEST-OLD", "symbol": "Tools::Check.valid?"})
    before, _, _, _ = load_inventory(path, include_dev=True, python_version=None)
    result = _load(path, catalog, sources, doc)
    assert result["lock_sha256"] == _sha(path.read_bytes()) and result["platform"] == "ruby"
    assert result["review_sha256"] == _sha(catalog.read_bytes()) and result["entry"] == "App.run"
    assert result["targets"] == {(_CODEC, "TEST-OLD"): ["Codec.decode", "Tools::Check.valid?"]}
    for item in doc["files"]:
        digest = item["sha256"]
        assert result["files"][item["owner"]] == {
            "purl": item["purl"], "sha256": digest, "source": (sources / (digest + ".rb")).read_bytes()}
    after, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    assert before == after and inventory["completeness"] == "partial"
    assert set(inventory["reasons"]) == {"bundler_platform_selection_unknown", "version_ranges_not_validated"}
    ref, = (key for key, row in paths.components.items() if row["purl"] == _CODEC)
    assert [step["purl"] for step in paths.path(ref)["steps"]] == [_BRIDGE, _CODEC]


@pytest.mark.parametrize("old,new", [
    ("  ruby\n", ""), ("  ruby\n", "  x86_64-linux\n"), ("  ruby\n", "  ruby\n  ruby\n"),
    ("  ruby\n", "  ruby\n  arm64-darwin\n"), ("GEM\n", "PATH\n  remote: ./lib\nGEM\n"),
    ("GEM\n", "GEM\nGEM\n"), ("GEM\n", "GIT\n"), ("PLATFORMS", "UNKNOWN"),
    ("https://rubygems.org/", "https://private.invalid/"), ("  specs:", "  remote: https://rubygems.org/\n  specs:"),
    ("1.2.3)\n\nPLATFORMS", "1.2.3-x86_64-linux)\n\nPLATFORMS"),
    ("    demo-codec (1.2.3)", "    demo-codec (1.2.3)\n    demo-codec (1.2.3)"),
    ("    demo-codec (1.2.3)", "    demo-codec (1.2.3)\n    demo-codec (2.0.0)"),
    ("    demo-codec (1.2.3)", "    demo-codec (1.2.3.pre)"),
    ("    demo-codec (1.2.3)", "    demo-codec (1.2.3)\n      demo-bridge"),
    ("    demo-codec (1.2.3)", "    demo-codec (1.2.3)\n      demo-codec"),
    ("    demo-codec (1.2.3)", ""), ("      demo-codec (~> 1.2, >= 1.2.3)", ""),
    ("      demo-codec", "      unknown"), ("      demo-codec", "      demo-codec\n      demo-codec"),
    ("  demo-bridge (~> 1.0)", "  demo-bridge!"), ("  demo-bridge (~> 1.0)", ""),
    ("  demo-bridge (~> 1.0)", "  demo-bridge (>= 1.0.1)"),
    ("BUNDLED WITH", "DEPENDENCIES\n  demo-codec\nBUNDLED WITH"),
    ("BUNDLED WITH", "CHECKSUMS\n  demo-codec (1.2.3) sha256=" + "a" * 64 + "\nBUNDLED WITH"),
    ("2.5.0", "2.5.0\n   2.6.1"), ("2.5.0", "2.5.0\t"),
])
def test_unmodeled_ambiguous_or_disconnected_locks_are_rejected(tmp_path, old, new):
    assert old in _LOCK
    with pytest.raises(ValueError):
        _load(*_fixture(tmp_path, _LOCK.replace(old, new)))


@pytest.mark.parametrize("requirement", [
    "1.2.3", "= 1.2.3.0", "!= 1.2", "> 1.2.2", ">=1.2.3", "< 1.3", "<=1.2.3", "~> 1", "~> 1.0",
    "~> 1.2.0", "~> 1.2.3.0", "~> 1.2.1, != 1.2.2, < 1.2.4",
])
def test_numeric_constraints_on_transitive_edges(tmp_path, requirement):
    result = _load(*_fixture(tmp_path, _LOCK.replace("~> 1.2, >= 1.2.3", requirement)))
    assert result["files"]["Codec"]["purl"] == _CODEC


@pytest.mark.parametrize("requirement", [
    "1.2", "!= 1.2.3", "< 1.2.3", "<= 1.2", "> 1.2.3.0", ">= 1.2.4", "~> 0", "~> 1.3",
    "~> 1.1.0", "~> 1.2.2.0", ">= 1.0, < 1.2.3", "1.*", "^1", "", "    ", ">= 0,", "1.2.3-beta",
])
def test_unmet_or_unrecognized_requirement_blocks_review(tmp_path, requirement):
    with pytest.raises(ValueError):
        _load(*_fixture(tmp_path, _LOCK.replace("~> 1.2, >= 1.2.3", requirement)))


def test_two_parents_and_optional_omission_of_an_intermediate_source(tmp_path):
    text = _LOCK.replace("  demo-bridge (~> 1.0)", "  demo-bridge\n  demo-codec (>= 1.2)")
    path, catalog, sources, doc = _fixture(tmp_path, text)
    doc["files"].pop(1)
    assert set(_load(path, catalog, sources, doc)["files"]) == {"App", "Codec"}
    _, _, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    ref, = (key for key, row in paths.components.items() if row["purl"] == _CODEC)
    assert len(paths.parents[ref]) == 2


@pytest.mark.parametrize("key,value", [
    ("schema", True), ("schema", 1.0), ("extra", []), ("entry", "Codec.decode"), ("entry", "app.run"),
    ("platform", "arm64-darwin"), ("lock_sha256", "0" * 64), ("files", {}), ("targets", []),
])
def test_review_header_and_entry(tmp_path, key, value):
    path, catalog, sources, doc = _fixture(tmp_path)
    doc[key] = value
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("key,value", [
    ("purl", "pkg:gem/demo-codec@1.2.3.0"), ("purl", "pkg:gem/demo-codec@1.2.3?os=linux"),
    ("purl", "pkg:gem/demo-codec@2.0"), ("purl", {}), ("owner", "App"), ("owner", "codec"),
    ("owner", "Foo:::Bar"), ("owner", "Codec.send"), ("sha256", "../review.json"), ("extra", "unused"),
])
def test_approved_source_must_bind_one_locked_version(tmp_path, key, value):
    path, catalog, sources, doc = _fixture(tmp_path)
    doc["files"][2][key] = value
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("case", ["duplicate", "owner", "root", "version", "id", "field", "method"])
def test_target_binding_is_exact(tmp_path, case):
    path, catalog, sources, doc = _fixture(tmp_path)
    target = doc["targets"][0]
    if case == "duplicate":
        doc["targets"].append(target)
    elif case == "root":
        target.update(purl="root", symbol="App.run")
    elif case == "version":
        target["purl"] = _BRIDGE
    elif case == "owner":
        target["symbol"] = "Bridge.route"
    elif case == "id":
        target["advisory"] = "invalid"
    elif case == "field":
        target["extra"] = True
    else:
        target["symbol"] = "Codec.decode()"
    with pytest.raises(ValueError):
        _load(path, catalog, sources, doc)


@pytest.mark.parametrize("case", ["changed", "duplicate_key", "encoding", "nul", "empty", "internal", "stale"])
def test_input_boundaries(tmp_path, case):
    path, catalog, sources, doc = _fixture(tmp_path)
    inputs = Inputs(path.parent, tmp_path / "out")
    item = doc["files"][0]
    source = sources / (item["sha256"] + ".rb")
    if case == "changed":
        source.write_bytes(b"changed")
    elif case == "duplicate_key":
        catalog.write_bytes(b'{"schema":1,' + json.dumps(doc).encode()[1:])
    elif case == "internal":
        catalog = write(path.parent / "approval.json", doc)
    elif case == "stale":
        ruby_inputs.load(inputs, path, catalog, sources)
        source.write_bytes(b"changed")
        with pytest.raises(ValueError):
            inputs.confirm()
        return
    else:
        raw = {"nul": b"\x00", "encoding": b"\xff", "empty": b""}[case]
        item["sha256"] = _sha(raw)
        (sources / (item["sha256"] + ".rb")).write_bytes(raw)
        write(catalog, doc)
    with pytest.raises(ValueError):
        ruby_inputs.load(inputs, path, catalog, sources)


@pytest.mark.parametrize("limit", ["_MAX_FILES", "_MAX_FILE", "_MAX_TOTAL", "_MAX_TARGETS", "_MAX_GEMS", "_MAX_EDGES"])
def test_input_limits(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(ruby_inputs, limit, 0)
    with pytest.raises(ValueError):
        _load(*_fixture(tmp_path))
