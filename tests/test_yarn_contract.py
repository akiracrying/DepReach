"""Yarn Classic selection checks on authored inputs with no resolver process or network."""
from copy import deepcopy
from hashlib import sha256
import json
from types import SimpleNamespace

import pytest

from scripts import yarn_contract, yarn_lock, yarn_packages, yarn_resolver
from tests.test_fleet import offline
from tests.yarn_fix_fixtures import build


pytestmark = pytest.mark.usefixtures("offline")
_TOOLS = {"node_version": "24.22.3", "yarn_version": "1.22.22"}
_OLD, _NEW = "1.0.0", "1.0.1"


def _digest(data):
    return sha256(data).hexdigest()


def _case(folder, **kwargs):
    case = build(folder, **kwargs)
    feed = yarn_packages.Feed(case.archives, case.approved, outside=(case.app,))
    return case.project.read_bytes(), case.lock.read_bytes(), case.updated, feed


@pytest.fixture(scope="module")
def original(tmp_path_factory):
    manifest, raw, expected, feed = _case(tmp_path_factory.mktemp("diamond"))
    records = {key: feed.lookup(*key) for key in feed.digests}
    return manifest, raw, expected, feed.info, records


@pytest.fixture
def diamond(original):
    manifest, raw, expected, info, records = original
    feed = SimpleNamespace(info=info.copy(), records=deepcopy(records), confirmations=0)
    feed.digests = {key: row["sha256"] for key, row in records.items()}
    feed.lookup = lambda name, version: deepcopy(feed.records[name, version])

    def confirm():
        feed.confirmations += 1

    feed.confirm = confirm
    return manifest, raw, expected, feed


@pytest.fixture
def native(monkeypatch):
    calls = []

    def verify(runtime, root, records):
        assert runtime == "pinned"
        assert type(records) is list
        calls.append(deepcopy((root, records)))
        return _TOOLS.copy()

    monkeypatch.setattr(yarn_resolver, "verify", verify)
    return calls


def _prepare(manifest, raw, feed, *, name="demo", current=_OLD, version=_NEW):
    return yarn_contract.prepare(manifest, raw, name, current, version, feed=feed, runtime="pinned")


@pytest.mark.parametrize("mode,count", [("direct", 1), ("diamond", 2), ("both", 3)])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("host", ["registry.yarnpkg.com", "registry.npmjs.org"])
@pytest.mark.parametrize("fragment", [True, False])
def test_patch_changes_only_one_version_url_and_integrity(tmp_path, native, mode, count, newline, host, fragment):
    manifest, raw, expected, feed = _case(tmp_path, mode=mode, newline=newline, host=host, fragment=fragment)
    updated, proof = _prepare(manifest, raw, feed)
    assert updated == expected
    assert len(native) == 2 and native[0][0] == native[1][0]
    root = native[0][0]
    original, proposed = (rows for _, rows in native)
    assert proposed == [feed.lookup("demo", _NEW) if row["name"] == "demo" else row for row in original]
    assert proof == {
        "strategy": "yarn_locked_patch", "incoming_requirements": count, "packages_checked": len(original),
        "before_sha256": _digest(raw), "after_sha256": _digest(expected), "project_sha256": _digest(manifest),
        "manifest_sha256": feed.info["sha256"], **_TOOLS,
        "previous_archive_sha256": feed.digests["demo", _OLD],
        "candidate_archive_sha256": feed.digests["demo", _NEW],
        "yarn_graph": {"roots": root["dependencies"], "packages": {row["name"]: row["dependencies"]
                                                                  for row in original}},
    }


def test_three_parents_can_share_one_selector(tmp_path, native):
    manifest, raw, expected, feed = _case(tmp_path, mode="both", constraint="^1.0.0", candidate="1.0.10")
    assert b"demo@^1.0.0:\n" in raw
    updated, proof = _prepare(manifest, raw, feed, version="1.0.10")
    assert updated == expected and proof["incoming_requirements"] == 3 and len(native) == 2


def test_minimal_header_and_no_final_newline_preserved(diamond, native):
    manifest, raw, expected, feed = diamond

    def trim(data):
        return data.split(b"\n", 1)[1].replace(b"\n\n\n", b"\n").rstrip(b"\n")

    assert _prepare(manifest, trim(raw), feed)[0] == trim(expected)
    assert len(native) == 2 and feed.confirmations == 1


@pytest.mark.parametrize("mode", ["direct", "diamond", "both"])
@pytest.mark.parametrize("constraint", ["1.0.0", "^1.0.1", "1.0.1", "~1.1.0"])
def test_all_parents_must_allow_old_and_new_versions(tmp_path, native, mode, constraint):
    manifest, raw, _, feed = _case(tmp_path, mode=mode, constraint=constraint)
    with pytest.raises(ValueError, match="^yarn_parent_constraint$"):
        _prepare(manifest, raw, feed)
    assert not native


@pytest.mark.parametrize("name", ["true-lib", "false-lib"])
def test_classic_boolean_prefix_keys_need_literal_quotes(diamond, native, name):
    manifest, raw, expected, feed = diamond

    def rename(data):
        return data.replace(b"demo", name.encode())

    def quote(data):
        return rename(data.replace(b"demo@^1.0.0, demo@~1.0.0", b'"demo@^1.0.0", "demo@~1.0.0"')
                      .replace(b"    demo ", b'    "demo" '))

    for version in (_OLD, _NEW):
        row = feed.records.pop(("demo", version))
        row["name"] = name
        feed.records[name, version] = row
        feed.digests[name, version] = feed.digests.pop(("demo", version))
    for parent in ("left", "right"):
        deps = feed.records[parent, _OLD]["dependencies"]
        deps[name] = deps.pop("demo")
    with pytest.raises(ValueError, match="^yarn_invalid_lock$"):
        _prepare(manifest, rename(raw), feed, name=name)
    assert not native
    assert _prepare(manifest, quote(raw), feed, name=name)[0] == quote(expected)
    assert len(native) == 2


@pytest.mark.parametrize("spec,version,allowed", [
    ("^0.0.0", "0.0.1", False), ("^0.0.9", "0.0.10", False), ("~0.0.9", "0.0.10", True),
    ("^0.6.13", "0.6.14", True), ("^0.6.13", "0.7.0", False), ("^1.0.0", "1.9.9", True),
    ("~1.0.0", "1.1.0", False), ("1.0.0", "1.0.0", True), ("1.0.0", "1.0.1", False),
    ("^1.0.0", "2.0.0", False), ("^999999.0.0", "999999.999999.999999", True),
])
def test_parent_range_boundaries(spec, version, allowed):
    graph = {"roots": {"leaf": spec}, "packages": {"leaf": {}}}
    if allowed:
        yarn_contract.validate_graph(graph, {"leaf": version})
    else:
        with pytest.raises(ValueError, match="^yarn_parent_constraint$"):
            yarn_contract.validate_graph(graph, {"leaf": version})


@pytest.mark.parametrize("version", ["1.0.0", "0.9.9", "1.0.01", "1.0.1+1", "1.0.1-rc.1", "1.0.1000000",
                                     "1.1.0", "2.0.0", "", 4, None])
def test_patch_must_be_strictly_newer_and_canonical(diamond, native, version):
    manifest, raw, _, feed = diamond
    with pytest.raises(ValueError, match="^yarn_not_patch_upgrade$"):
        _prepare(manifest, raw, feed, version=version)
    assert not native


@pytest.mark.parametrize("old,new", [
    (b"# yarn lockfile v1", b"# yarn lockfile v2"), (b"# yarn lockfile v1", b"# yarn lockfile v1\n# yarn lockfile v1"),
    (b"# THIS", b"\xef\xbb\xbf# THIS"), (b"THIS", b"THIS\x00"), (b"THIS", b"THIS\xff"),
    (b"THIS", b"THIS" + b"a" * (1 << 20)), (b"\n", b"\r\n"), (b"\n", b"\x0b"), (b"\n", b"\r"),
    (b"\n", b"\xc2\x85"), (b"\n", b"\xe2\x80\xa8"), (b"\n", b"\xe2\x80\xa9"),
    (b"demo@^1.0.0, demo@~1.0.0:", b"demo@^1.0.0:"),
    (b"demo@^1.0.0,", b"demo@^1.0.0, demo@1.0.0,"), (b"demo@^1.0.0,", b"demo@^1.0.0, demo@^1.0.0,"),
    (b"demo@^1.0.0,", b"right@^1.0.0,"), (b"demo@^1.0.0,", b'"demo@^1.0.0",'),
    (b"demo@^1.0.0,", b'"d\\u0065mo@^1.0.0",'), (b", ", b","), (b", ", b",   "),
    (b"~1.0.0:", b"~1.0.0::"), (b"~1.0.0:", b"~1.0.0 :"), (b"~1.0.0:", b"~1.0.0: # hidden"),
    (b"  version ", b"  version  "), (b"  version ", b"\tversion "), (b"  version ", b'  "version" '),
    (b'  version "1.0.0"', b'  version "1.0.0"\n  version "1.0.0"'), (b'  version "1.0.0"', b"  version 1.0.0"),
    (b"registry.yarnpkg.com", b"registry.private.invalid"), (b"registry.yarnpkg.com", b"registry.yarnpkg.com:443"),
    (b"registry.yarnpkg.com", b"registry.yarnpkg.com@registry.npmjs.org"), (b"https://", b"http://"),
    (b"demo/-/demo-1.0.0", b"demo/-/demo-1.0.1"), (b"demo/-/demo-1.0.0", b"demo/-/right-1.0.0"),
    (b".tgz#", b".tgz#0"), (b".tgz#", b".tgz?cache#"), (b".tgz#", b".tgz##"),
    (b"  integrity ", b"  integrity sha1-bad "), (b"  integrity ", b"  integrity: "),
    (b"sha512-", b"sha256-"), (b"sha512-", b"sha512-a"), (b"  dependencies:", b"  optionalDependencies:"),
    (b"  dependencies:", b"  dependencies:\n    demo \"~1.0.0\""), (b"    demo ", b"    left "),
    (b'    demo "^1.0.0"', b'    demo "~1.0.0"'), (b"    demo ", b"    demo: "),
    (b"  dependencies:", b"  peerDependencies:"), (b"  dependencies:", b"  os linux\n  dependencies:"),
    (b"  dependencies:", b"  dependencies:\n    newcomer \"1.0.0\""),
    (b"left@^1.0.0", b"demo@1.0.0"), (b"left@^1.0.0", b"demo@^1.0.0"),
])
def test_nonliteral_malformed_or_conflicting_lock_aborts_before_solver(diamond, native, old, new):
    manifest, raw, _, feed = diamond
    bad = raw.replace(old, new, 1)
    assert bad != raw
    with pytest.raises(ValueError, match="^yarn_[a-z_]+$"):
        _prepare(manifest, bad, feed)
    assert not native


@pytest.mark.parametrize("field", ["integrity", "shasum"])
@pytest.mark.parametrize("name", ["left", "right", "demo"])
def test_verify_every_archive_even_unmodified_siblings(diamond, native, name, field):
    manifest, raw, _, feed = diamond
    token = feed.records[name, _OLD][field].encode()
    replacement = token[:-3] + (b"A" if token[-3:-2] != b"A" else b"Q") + token[-2:]
    assert token in raw
    with pytest.raises(ValueError, match="^yarn_checksum_mismatch$"):
        _prepare(manifest, raw.replace(token, replacement), feed)
    assert not native


@pytest.mark.parametrize("damage", ["extra", "removed", "identity", "metadata", "digest", "sri", "deps", "collision",
                                    "orphan", "cycle", "root_selector", "root_child", "version", "sibling"])
def test_approval_and_root_must_describe_the_locked_closure(diamond, native, damage):
    manifest, raw, _, feed = diamond
    candidate = feed.records["demo", _NEW]
    if damage == "extra":
        feed.digests["extra", _OLD] = "f" * 64
    elif damage == "removed":
        del feed.digests["right", _OLD]
    elif damage == "identity":
        candidate["name"] = "other"
    elif damage == "metadata":
        candidate["extra"] = True
    elif damage == "digest":
        candidate["sha256"] = feed.digests["right", _OLD]
    elif damage == "sri":
        candidate["integrity"] = feed.records["demo", _OLD]["integrity"]
    elif damage == "deps":
        candidate["dependencies"]["left"] = "^1.0.0"
    elif damage == "collision":
        manifest = manifest.replace(b"private-app", b"demo")
    elif damage == "orphan":
        manifest = manifest.replace(b'"left": "^1.0.0", ', b"")
    elif damage == "cycle":
        feed.records["demo", _OLD]["dependencies"]["left"] = "^1.0.0"
    elif damage == "root_selector":
        manifest = manifest.replace(b"^1.0.0", b"~1.0.0")
    elif damage == "root_child":
        manifest = manifest.replace(b"left", b"extra")
    elif damage == "version":
        raw = raw.replace(b'  version "1.0.0"', b'  version "1.0.2"', 1)
    else:
        feed.records["left", _OLD]["dependencies"]["demo"] = "~1.0.0"
    with pytest.raises(ValueError, match="^yarn_[a-z_]+$"):
        _prepare(manifest, raw, feed)
    assert not native


@pytest.mark.parametrize("changed", [False, True])
def test_nonleaf_updates_preserve_literal_requirements(diamond, native, changed):
    manifest, raw, _, feed = diamond
    row = feed.records.pop(("demo", _NEW))
    row.update(name="left", dependencies={"demo": "~1.0.0" if changed else "^1.0.0"})
    feed.records["left", _NEW] = row
    feed.digests["left", _NEW] = feed.digests.pop(("demo", _NEW))
    if changed:
        with pytest.raises(ValueError, match="^yarn_requirements_changed$"):
            _prepare(manifest, raw, feed, name="left")
        assert not native
    else:
        updated, proof = _prepare(manifest, raw, feed, name="left")
        assert b"/left/-/left-1.0.1.tgz" in updated and proof["incoming_requirements"] == 1
        assert proof["yarn_graph"]["packages"]["left"] == {"demo": "^1.0.0"}
        assert len(native) == 2


@pytest.mark.parametrize("when", [1, 2])
def test_reject_inventory_parser_disagreement_before_solving(diamond, native, monkeypatch, when):
    manifest, raw, _, feed = diamond
    parse = yarn_lock._parse
    seen = []

    def disagree(data):
        seen.append(data)
        version, entries = parse(data)
        if len(seen) == when:
            entries[("left@^1.0.0",)]["dependencies"]["demo"] = "~1.0.0"
        return version, entries

    monkeypatch.setattr(yarn_lock, "_parse", disagree)
    with pytest.raises(ValueError, match="^yarn_invalid_lock$"):
        _prepare(manifest, raw, feed)
    assert len(seen) == when and not native


@pytest.mark.parametrize("tools", [{"node_version": "23.1.0"}, {"node_version": "24.1.0"}, {"yarn_version": "1.22.21"},
                                   {"extra": True}, {"node_version": "v24.22.3"}])
def test_observed_tools_must_match_across_both_runs(diamond, monkeypatch, tools):
    manifest, raw, _, feed = diamond
    replies = iter([_TOOLS, dict(_TOOLS, **tools)])
    monkeypatch.setattr(yarn_resolver, "verify", lambda *args: next(replies))
    with pytest.raises(ValueError, match="^yarn_resolver_changed$"):
        _prepare(manifest, raw, feed)
    assert not feed.confirmations


@pytest.mark.parametrize("stage", ["first", "second", "feed"])
def test_private_resolver_and_feed_errors_are_redacted(diamond, monkeypatch, stage):
    manifest, raw, _, feed = diamond

    def fail(*args):
        raise ValueError("private-path/dependency")

    if stage == "feed":
        feed.confirm = fail
    replies = iter([_TOOLS] * {"first": 0, "second": 1, "feed": 2}[stage])
    monkeypatch.setattr(yarn_resolver, "verify", lambda *args: next(replies, None) or fail())
    with pytest.raises(ValueError, match="^yarn_invalid_inputs$"):
        _prepare(manifest, raw, feed)


@pytest.mark.parametrize("spec", ["", "^1", "~1.0", ">=1.0.0", "01.0.0", "1.x", "npm:1.0.0", "file:x", None, True])
def test_saved_parent_constraints_require_exact_grammar(spec):
    with pytest.raises(ValueError, match="^yarn_parent_constraint$"):
        yarn_contract.validate_graph({"roots": {"left": spec}, "packages": {"left": {}}}, {"left": _OLD})


@pytest.mark.parametrize("damage", ["cycle", "self", "missing", "extra", "unknown", "bad_version", "bad_name",
                                    "rootless", "disconnected", "extra_field", "bad_type"])
def test_saved_graph_consistency(damage):
    graph = {"roots": {"a": _OLD}, "packages": {"a": {"b": _OLD}, "b": {}}}
    versions = {"a": _OLD, "b": _OLD}
    if damage == "cycle":
        graph["packages"]["b"]["a"] = _OLD
    elif damage == "self":
        graph["packages"]["a"]["a"] = _OLD
    elif damage == "missing":
        del graph["packages"]["b"]
    elif damage == "extra":
        graph["packages"]["c"] = {}
    elif damage == "unknown":
        graph["packages"]["b"]["c"] = _OLD
    elif damage == "bad_version":
        versions["a"] = True
    elif damage == "bad_name":
        graph = json.loads(json.dumps(graph).replace('"a"', '"constructor"'))
        versions["constructor"] = versions.pop("a")
    elif damage == "rootless":
        graph["roots"] = {}
    elif damage == "disconnected":
        graph["packages"]["a"] = {}
    elif damage == "extra_field":
        graph["extra"] = True
    else:
        graph["packages"]["b"] = []
    with pytest.raises(ValueError, match="^yarn_invalid_graph$"):
        yarn_contract.validate_graph(graph, versions)


def test_graph_package_and_requirement_budgets_include_roots():
    versions = {f"x{i}": _OLD for i in range(128)}
    roots = {"x0": _OLD}
    edges = {f"x{i}": {f"x{i + 1}": _OLD} if i < 127 else {} for i in range(128)}
    graph = {"roots": roots, "packages": edges}
    yarn_contract.validate_graph(graph, versions)
    more = [(f"x{i}", f"x{j}") for i in range(128) for j in range(i + 2, 128)]
    for parent, child in more[:896]:
        edges[parent][child] = "^1.0.0"
    yarn_contract.validate_graph(graph, versions)
    parent, child = more[896]
    edges[parent][child] = "^1.0.0"
    with pytest.raises(ValueError, match="^yarn_invalid_graph$"):
        yarn_contract.validate_graph(graph, versions)
    del edges[parent][child]
    del edges["x0"]["x2"]
    versions["x128"] = roots["x128"] = _OLD
    edges["x128"] = {}
    with pytest.raises(ValueError, match="^yarn_invalid_graph$"):
        yarn_contract.validate_graph(graph, versions)
