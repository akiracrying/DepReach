"""Synthetic, in-memory checks for roots inferred from Composer declarations."""
from copy import deepcopy
import hashlib
import json

import pytest

from scripts import composer_graph
from scripts.composer_graph import roots


def _manifest(root, packages, dev=()):
    # These synthetic manifests have no config.platform or config.policy.
    fields = ("minimum-stability", "name", "prefer-stable", "require", "require-dev", "version")
    obj = {key: [] if root[key] == {} else root[key] for key in fields if key in root}
    encoded = json.dumps(obj, separators=(",", ":")).replace("/", r"\/").encode()
    lock = {"content-hash": hashlib.md5(encoded, usedforsecurity=False).hexdigest(),
            "packages": packages, "packages-dev": list(dev)}
    for key, section in (("require", "platform"), ("require-dev", "platform-dev")):
        platforms = {k: v for k, v in root.get(key, {}).items() if "/" not in k}
        if platforms:
            lock[section] = platforms
    return json.dumps(root).encode(), lock


def _package(name, version="1.2.3", **kwargs):
    return {"name": name, "version": version, **kwargs}


def _single(spec="^1.0", version="1.2.3"):
    return _manifest({"require": {"demo/pkg": spec}}, [_package("demo/pkg", version)])


def _graph():
    return _manifest(
        {"require-dev": {"demo/tools": "*"}, "name": "demo/app", "require": {"demo/bridge": "^1"}},
        [_package("demo/bridge", "v1.0.0", require={"demo/leaf": "~1.2.0"}),
         _package("demo/leaf", **{"require-dev": {"never/resolved": "dev-main"}})],
        [_package("demo/tools", require={"demo/helper": "^1", "demo/leaf": "v1.2.3"}),
         _package("demo/helper")],
    )


def _reject(pair, code):
    assert code in composer_graph.REASONS
    for include_dev in (False, True):
        with pytest.raises(ValueError) as caught:
            roots(*pair, include_dev=include_dev)
        assert caught.value.args == (code,)


def test_hash_sorts_only_root_keys_and_distinguishes_nested_order():
    # md5 of the compact PHP representation with escaped slashes, in UTF-8:
    # {"name":"demo\/app","require":{"vendor\/bridge":"^1.2","vendor\/a":"*"},"require-dev":[]}
    lock = {"content-hash": "589d7cc70029abebdb9c69905ca87d9a",
            "packages": [_package("vendor/bridge"), _package("vendor/a")]}
    data = {"require-dev": {}, "require": {"vendor/bridge": "^1.2", "vendor/a": "*"},
            "name": "demo/app", "config": {"sort-packages": True}, "description": "ignored"}
    for raw in (json.dumps(data, indent=4), json.dumps(dict(reversed(data.items())))):
        assert roots(raw.encode(), lock, include_dev=False) == ["vendor/a", "vendor/bridge"]
    data["require"] = dict(reversed(data["require"].items()))
    _reject((json.dumps(data).encode(), lock), "composer_content_hash_mismatch")


def test_ignore_inert_metadata_but_bind_stability_and_version():
    data = {"require": {"demo/pkg": "^1.0"}, "version": "1.2.3", "minimum-stability": "stable",
            "prefer-stable": False, "type": "project"}
    raw, lock = _manifest(data, [_package("demo/pkg")])
    lock.update({"prefer-lowest": False, "stability-flags": [], "aliases": [], "platform": {},
                 "platform-dev": [], "minimum-stability": "stable", "plugin-api-version": "2.6.0"})
    assert roots(raw, lock, include_dev=True) == ["demo/pkg"]
    _reject((raw.replace(b"1.2.3", b"1.2.4"), lock), "composer_content_hash_mismatch")
    _reject((raw.replace(b"false", b"true"), lock), "composer_content_hash_mismatch")
    del lock["content-hash"]
    _reject((raw, lock), "composer_content_hash_mismatch")


def test_runtime_and_dev_closures_overlap_safely_on_shared_children():
    raw, lock = _graph()
    snapshot = deepcopy(lock)
    assert roots(raw, lock, include_dev=False) == ["demo/bridge"]
    assert roots(raw, lock, include_dev=True) == ["demo/bridge", "demo/tools"]
    assert lock == snapshot


def test_normalized_name_and_dev_only():
    raw, lock = _manifest({"require-dev": {"Demo/Test--Helper": "v1.2.3"}}, [], [_package("demo/test--helper")])
    assert roots(raw, lock, include_dev=True) == ["demo/test--helper"]
    assert roots(raw, lock, include_dev=False) == []


@pytest.mark.parametrize("spec,lower,valid,invalid", [
    ("v1.2.3", "1.2.3", "v1.2.3", "1.2.4"),
    ("0.0.0", "0.0.0", "v0.0.0", "1.0.0"),
    ("^0", "0.0.0", "0.8.9", "1.0.0"),
    ("^0.0", "0.0.0", "0.0.9", "0.1.0"),
    ("^0.0.0", "0.0.0", "v0.0.0", "0.0.1"),
    ("^0.0.3", "0.0.3", "v0.0.3", "0.0.4"),
    ("^v0.2.3", "0.2.3", "0.2.10", "0.3.0"),
    ("^1", "1.0.0", "1.10.3", "2.0.0"),
    ("^1.9", "1.9.0", "1.10.3", "1.8.99"),
    ("^1.2.3", "1.2.3", "1.10.3", "1.2.2"),
    ("~1", "1.0.0", "1.10.3", "2.0.0"),
    ("~0.2", "0.2.0", "0.3.0", "1.0.0"),
    ("~1.2.3", "1.2.3", "1.2.99", "1.3.0"),
    ("~v1.2.3", "v1.2.3", "v1.2.10", "1.2.2"),
    ("1.*", "1.0.0", "1.99.99", "2.0.0"),
    ("v1.2.*", "1.2.0", "v1.2.9", "1.3.0"),
])
def test_stable_constraints(spec, lower, valid, invalid):
    for release in (lower, valid):
        assert roots(*_single(spec, release), include_dev=False) == ["demo/pkg"]
    _reject(_single(spec, invalid), "composer_constraint_mismatch")


@pytest.mark.parametrize("spec", [
    "^1 || ^2", "1 - 2", "~1.2.3.4", "1.2", "1.2.x", "1.*.*", "", "dev-next as 1.2.3", "self.version",
    "1.2.3-RC1", "^1.0@dev", "1.2.03", "1.2.3\n", ">=1.2 <2.0", "x" * 257, None, False,
])
def test_unsupported_requirements_are_not_treated_as_matches(spec):
    _reject(_single(spec), "composer_constraint_unsupported")


@pytest.mark.parametrize("release", [
    "dev-main", "1.2.3-dev", "v1.2.3+build", "1.2.3-rc", "1.2.3.4", "01.2.3", "1.2", "100000.1.0",
    "1.2.3 ", "v1.2.3\n", None, True,
])
def test_unstable_or_ambiguous_release_is_not_even_matched_by_star(release):
    _reject(_single("*", release), "composer_metadata_unsupported")


def test_php_and_extensions_are_not_packages_and_require_lock_agreement():
    raw, lock = _manifest(
        {"require": {"php": "^8.1 || ^8.2", "demo/pkg": "*"}, "require-dev": {"ext-ctype": "*"}},
        [_package("demo/pkg", require={"php": ">=8.1", "ext-json": "*"})],
    )
    for include_dev in (True, False):
        assert roots(raw, lock, include_dev=include_dev) == ["demo/pkg"]
    _reject((raw, {**lock, "platform-dev": {}}), "composer_scope_mismatch")
    _reject((raw, {**lock, "platform": {"php": "^7.4"}}), "composer_scope_mismatch")
    lock["packages"][0]["require"]["php"] = "private:token"
    _reject((raw, lock), "composer_constraint_unsupported")


@pytest.mark.parametrize("field,value", [
    ("conflict", {"other/pkg": "*"}), ("provide", {"other/contract": "*"}),
    ("replace", {"other/pkg": "*"}), ("extra", {"branch-alias": {}}), ("type", "composer-plugin"),
    ("scripts", {"post-install-cmd": ["do-nothing"]}),
])
def test_unmodeled_root_and_package_controls_block_graph(field, value):
    raw, lock = _single()
    _reject((json.dumps({**json.loads(raw), field: value}).encode(), lock), "composer_metadata_unsupported")
    lock["packages"][0][field] = value
    _reject((raw, lock), "composer_metadata_unsupported")


@pytest.mark.parametrize("additional", [
    {"minimum-stability": "dev"}, {"aliases": [{"alias": "test"}]}, {"stability-flags": {"demo/pkg": 20}},
    {"prefer-lowest": True}, {"prefer-stable": True}, {"prefer-lowest": 0}, {"packages-dev": None},
])
def test_unsupported_lock_features(additional):
    raw, lock = _single()
    _reject((raw, {**lock, **additional}), "composer_metadata_unsupported")


def test_only_canonical_paired_source_and_dist_metadata():
    raw, lock = _single()
    ref = "a" * 40
    row = lock["packages"][0]
    row["source"] = {"type": "git", "url": "https://github.com/demo/pkg.git", "reference": ref}
    row["dist"] = {"type": "zip", "url": f"https://api.github.com/repos/demo/pkg/zipball/{ref}",
                   "reference": ref, "shasum": ""}
    assert roots(raw, lock, include_dev=True) == ["demo/pkg"]
    for section, override in (
        ("dist", {"reference": "b" * 40}), ("dist", {"type": "path"}), ("dist", {"url": "../pkg.zip"}),
        ("source", {"url": "https://github.com/owner/fork.git"}), ("source", {"reference": "main"}),
        ("source", {"url": "https://demo:private@github.com/demo/pkg.git"}),
    ):
        changed = deepcopy(lock)
        changed["packages"][0][section].update(override)
        _reject((raw, changed), "composer_source_unsupported")
    del row["dist"]
    _reject((raw, lock), "composer_source_unsupported")
    _reject((raw, {**lock, "repositories": []}), "composer_source_unsupported")


@pytest.mark.parametrize("name", ["demo", "../demo/pkg", "demo/", "demo/pkg.git#token", "demo/private?", "demo/ш",
                                   "vendor/a/b", "composer-runtime-api", "lib-z", "demo/" + "a" * 251])
def test_names_and_platform_subset(name):
    _reject(_manifest({"require": {name: "*"}}, [_package("demo/pkg")]), "composer_metadata_unsupported")


def test_scope_is_verified_even_when_omitting_dev():
    raw, lock = _graph()
    lock["packages"][0]["require"]["demo/helper"] = "^1"
    _reject((raw, lock), "composer_scope_mismatch")
    raw, lock = _graph()
    lock["packages"].append(lock["packages-dev"].pop())
    _reject((raw, lock), "composer_scope_mismatch")
    _reject(_manifest({"require": {"demo/pkg": "*"}, "require-dev": {"demo/pkg": "*"}},
                      [_package("demo/pkg")]), "composer_scope_mismatch")
    raw, lock = _graph()
    lock["packages-dev"][0]["require"]["demo/leaf"] = "^2"
    _reject((raw, lock), "composer_constraint_mismatch")


def test_closure_and_duplicate_identity_checks():
    raw, lock = _graph()
    for extra in ("demo/orphan", "DEMO/bridge", "demo/app", "demo/helper"):
        changed = deepcopy(lock)
        changed["packages"].append(_package(extra))
        _reject((raw, changed), "composer_graph_incomplete")
    for child in ("demo/bridge", "demo/leaf", "demo/missing"):
        changed = deepcopy(lock)
        changed["packages"][1]["require"] = {child: "*"}
        _reject((raw, changed), "composer_graph_incomplete")
    _reject(_manifest({"require": {"demo/pkg": "*", "Demo/pkg": "*"}}, [_package("demo/pkg")]),
            "composer_graph_incomplete")
    _reject(_manifest({"require": {"php": "^8"}}, []), "composer_graph_incomplete")


@pytest.mark.parametrize("raw", [b"", b"\xff", b"[]", b'{"a":1}', b'{"a":NaN}', b'{"a":1e3000}',
                                 b'{"require":{},"require":{}}', b'{"require":{"demo/pkg":"*","demo/pkg":"*"}}',
                                 br'{"description":"\ud800"}', br'{"authors":[{"\udc00":"x"}]}',
                                 b"[" * 1500 + b"]" * 1500])
def test_bad_root_json_is_always_a_bounded_failure(raw):
    _reject((raw, _single()[1]), "composer_manifest_invalid")


def test_limits_and_nonrecursive_traversal(monkeypatch):
    raw, lock = _manifest({"require": {"demo/p0": "*"}}, [
        _package(f"demo/p{i}", require={f"demo/p{i + 1}": "*"} if i < 1199 else {}) for i in range(1200)
    ])
    assert roots(raw, lock, include_dev=False) == ["demo/p0"]
    _reject((b" " * (1024 * 1024) + raw, lock), "composer_graph_limit")
    _reject((b'{"description":' + b"[" * 33 + b"]" * 33 + b"}", lock), "composer_graph_limit")
    monkeypatch.setattr(composer_graph, "_MAX_EDGES", 1199)
    _reject((raw, lock), "composer_graph_limit")
    monkeypatch.setattr(composer_graph, "_MAX_EDGES", 1200)
    monkeypatch.setattr(composer_graph, "_MAX_PACKAGES", 1199)
    _reject((raw, lock), "composer_graph_limit")
