"""Synthetic in-memory Cargo graph and index. No Cargo, installation or registry."""
from copy import deepcopy
from hashlib import sha256
import json

import pytest

from scripts import cargo_fix
from scripts.cargo_fix import propose_updates


_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
_MANIFEST = b'[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nouter = "1"\n'
_LOCK = f'''# fixture, not a command
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "outer",
]

[[package]]  # leaf
name = "leaf"
version  =  "1.2.0"  # version = "1.2.0"
source = "{_REGISTRY}"
checksum = "{'a' * 64}" # private-value {'a' * 64}

[[package]]
name = "outer"
version = "1.2.0"
source = "{_REGISTRY}"
checksum = "{'b' * 64}"
dependencies = ["leaf"]
'''.encode()
_PLAN = {"actions": [{"status": "review_candidate", "purl": "pkg:cargo/leaf@1.2.0",
                       "candidate_version": "1.2.1"}]}
_TARGET = "pkg:cargo/leaf@1.2.1"
_EDGE = {"name": "leaf", "req": "^1.2", "features": [], "optional": False, "default_features": True,
         "kind": "normal", "target": None, "registry": None}


def _row(name, version, digit, deps=()):
    return {"name": name, "vers": version, "cksum": digit * 64, "yanked": False,
            "features": {}, "deps": deepcopy(list(deps))}


def _records():
    return {("outer", "1.2.0"): _row("outer", "1.2.0", "b", [_EDGE]),
            ("leaf", "1.2.0"): _row("leaf", "1.2.0", "a"),
            ("leaf", "1.2.1"): _row("leaf", "1.2.1", "c")}


def _run(*, raw=_LOCK, manifest=_MANIFEST, plan=_PLAN, records=None, lookup=None, findings=lambda _: []):
    rows = _records() if records is None else records
    before = deepcopy((plan, rows))
    result = propose_updates(raw, manifest, plan, lookup_release=lookup or (lambda *args: rows.get(args)),
                             lookup_findings=findings)
    assert before == (plan, rows)
    evidence = result[1]
    output = json.dumps(evidence)
    assert "private" not in output and "https" not in output
    assert evidence["verification"] == "metadata_only" and not evidence["archive_verified"]
    assert evidence["project_tests"] == "not_run"
    assert evidence["before_sha256"] == sha256(raw).hexdigest()
    assert evidence["after_sha256"] == sha256(result[0]).hexdigest()
    return result


def _blocked(reason=None, **options):
    result, evidence = _run(**options)
    assert result == options.get("raw", _LOCK)
    assert evidence["status"] == "blocked" and evidence["actions"] == []
    assert evidence["reason"] and (not reason or evidence["reason"] == reason)


@pytest.mark.parametrize("version", [3, 4])
@pytest.mark.parametrize("line_end", [b"\n", b"\r\n"])
@pytest.mark.parametrize("trailing", [True, False])
def test_transitive_update_is_byte_exact_and_checks_all_releases(monkeypatch, version, line_end, trailing):
    raw = _LOCK.replace(b"version = 4", f"version = {version}".encode()).replace(b"\n", line_end)
    if not trailing:
        raw = raw.rstrip(b"\r\n")
    seen, queries = [], []

    def lookup(name, version):
        seen.append((name, version))
        return _records()[name, version]

    def forbidden(*args, **kwargs):
        pytest.fail("no file access, package manager or external lookup")

    with monkeypatch.context() as guards:
        guards.setattr("subprocess.Popen", forbidden)
        guards.setattr("socket.socket.connect", forbidden)
        guards.setattr("builtins.open", forbidden)
        output, evidence = _run(raw=raw, lookup=lookup, findings=lambda p: queries.append(p) or [])
    assert sorted(seen) == sorted(_records()) and queries == [_TARGET]
    assert output == (raw.replace(b'version  =  "1.2.0"', b'version  =  "1.2.1"')
                      .replace(b"a" * 64, b"c" * 64, 1))
    assert evidence["status"] == "proposed" and evidence["reason"] is None
    assert evidence["manifest_sha256"] == sha256(_MANIFEST).hexdigest()
    assert evidence["actions"] == [{"status": "proposed", "purl": "pkg:cargo/leaf@1.2.0",
                                    "target_purl": _TARGET, "candidate_version": "1.2.1",
                                    "incoming_constraints": 1}]


def test_nonleaf_candidate_preserves_all_edges_and_declarations():
    plan = {"actions": [{"status": "review_candidate", "purl": "pkg:cargo/outer@1.2.0",
                         "candidate_version": "1.2.1", "advisories": [{"osv_fix_versions": ["1.2.1"]}]}]}
    rows = _records()
    rows["outer", "1.2.1"] = _row("outer", "1.2.1", "d", [{"name": "leaf", "req": "^1.2"}])
    output, evidence = _run(plan=plan, records=rows)
    assert evidence["status"] == "proposed"
    assert output == (_LOCK.replace(b'\nversion = "1.2.0"', b'\nversion = "1.2.1"')
                      .replace(b"b" * 64, b"d" * 64))
    for changed in [[], [{"name": "other", "req": "1"}], [{"name": "leaf", "req": "1.2.0"}]]:
        rows["outer", "1.2.1"]["deps"] = changed
        _blocked("candidate_dependencies_changed", plan=plan, records=rows)


def test_shared_crate_must_meet_every_root_and_transitive_constraint():
    manifest = _MANIFEST + b'leaf = { version = "~1.2", optional = false, features = [] }\n'
    raw = _LOCK.replace(b' "outer",', b' "outer", "leaf",')
    output, evidence = _run(raw=raw, manifest=manifest)
    assert output != raw and evidence["actions"][0]["incoming_constraints"] == 2
    _blocked("dependency_range_mismatch", raw=raw, manifest=manifest.replace(b"~1.2", b"=1.2.0"),
             lookup=lambda *_: pytest.fail("manifest conflict must precede lookup"))
    rows = _records()
    rows["outer", "1.2.0"]["deps"][0]["req"] = ">=1.2.0, <1.2.1"
    _blocked("dependency_range_mismatch", raw=raw, manifest=manifest, records=rows)
    rows["outer", "1.2.0"]["deps"][0]["req"] = ">=1.2.1"
    _blocked("locked_range_mismatch", raw=raw, manifest=manifest, records=rows)


@pytest.mark.parametrize(("spec", "accepted", "rejected"), [
    ("1.2.0", "1.9.9", "2.0.0"), ("^1", "1.1.2", "2.0.0"), ("0", "0.9.9", "1.0.0"),
    ("0.0", "0.0.8", "0.1.0"), ("0.2.3", "0.2.9", "0.3.0"), ("^0.0.3", "0.0.3", "0.0.4"),
    ("~1", "1.8.9", "2.0.0"), ("~1.2", "1.2.9", "1.3.0"), ("~1.2.3", "1.2.4", "1.2.2"),
    ("1.*", "1.9.2", "0.9.2"), ("1.2.*", "1.2.3", "1.3.0"),
    ("=1", "1.9.9", "2.0.0"), ("=1.2", "1.2.6", "1.3.0"), ("=1.2.3", "1.2.3", "1.2.4"),
    (" > 1 ", "2.0.0", "1.9.9"), (">1.2", "1.3.0", "1.2.99"), ("<=1.2", "1.2.99", "1.3.0"),
    (">=1.2, < 1.4", "1.2.0", "1.4.0"), ("<= 1", "1.8.9", "2.0.0"),
])
def test_cargo_stable_requirements(spec, accepted, rejected):
    assert cargo_fix._matches(cargo_fix._version(accepted), spec)
    assert not cargo_fix._matches(cargo_fix._version(rejected), spec)


@pytest.mark.parametrize("spec", [
    "1.0 || 2", "*", "x", "1.2.0-alpha", "1.2+local", "01", "^1.*", "1.2.0.*", "1.2.0,", "1\t",
    ">=1 <2", "1.2 - 1.9", "1.2.3.4", "1." + "9" * 50, ["1"], True, None, {},
])
def test_unmodeled_constraints_do_not_admit_a_candidate(spec):
    rows = _records()
    rows["outer", "1.2.0"]["deps"][0]["req"] = spec
    _blocked("unsupported_dependency_range", records=rows)


@pytest.mark.parametrize("patch", [
    {"status": "no_version_evidence"}, {"purl": "pkg:npm/leaf@1.2.0"}, {"purl": "pkg:cargo/leaf@1.2.0?a=b"},
    {"purl": "pkg:cargo/leaf@1.2.0#private"}, {"purl": "pkg:cargo/not-listed@1.2.0"},
    {"purl": "pkg:cargo/leaf@1.1.0"}, {"purl": "pkg:cargo/app@0.1.0", "candidate_version": "0.1.1"},
    {"advisories": []}, {"advisories": [{"osv_fix_versions": ["1.2.1"], "vdb_fix_versions": ["1.2.1"]}]},
    {"advisories": [{"osv_fix_versions": ["1.2.1"]}, {"vdb_fix_versions": ["1.2.9"]}]},
    *[{"candidate_version": version} for version in [
        "1.2.0", "1.1.9", "2.0.0", "1.2.1-rc.1", "1.2.1+local", "1.2.01", "v1.2.1", "1.3",
        "1.2.18446744073709551616", "1.2.1\n", None, {}, 2]],
])
def test_invalid_or_contradictory_plan_is_blocked_before_lookup(patch):
    _blocked(plan={"actions": [{**_PLAN["actions"][0], **patch}]}, lookup=lambda *_: pytest.fail("no lookup"))


def test_empty_batch_and_multiple_actions_are_atomic():
    before, evidence = _run(plan={"actions": []})
    assert before == _LOCK and evidence["status"] == "not_applicable"
    _blocked("multiple_actions", plan={"actions": _PLAN["actions"] * 2})
    _blocked("invalid_plan", plan={})
    _blocked("invalid_plan", plan={"actions": {}})


def test_instance_must_match_the_actual_component_and_dependency_path():
    instance = {"component_ref": "depreach:cargo:1", "relationship": "transitive",
                "root_dependency": "pkg:cargo/outer@1.2.0", "declaration_group": "dependencies"}
    plan = deepcopy(_PLAN)
    plan["actions"][0]["instances"] = [instance]
    assert _run(plan=plan)[1]["status"] == "proposed"
    for changed in [[{**instance, "component_ref": "depreach:cargo:2"}], [instance, instance],
                    [{**instance, "relationship": "direct"}], [{**instance, "root_dependency": _TARGET}],
                    [{**instance, "declaration_group": "build-dependencies"}], None, "private"]:
        plan["actions"][0]["instances"] = changed
        _blocked("installation_set_changed", plan=plan, lookup=lambda *_: pytest.fail("no lookup"))


@pytest.mark.parametrize("manifest", [
    b"invalid", b"\xff", b" " * (256 * 1024 + 1), _MANIFEST.replace(b"app", b"other"),
    _MANIFEST.replace(b"0.1.0", b"0.1.1"), _MANIFEST + b'extra = "1"\n',
    _MANIFEST.replace(b'[dependencies]', b'rust-version="1.75"\n[dependencies]'),
    _MANIFEST.replace(b'[dependencies]', b'build="private.rs"\n[dependencies]'),
    *[_MANIFEST + f"\n[{key}]\n".encode() for key in ["workspace", "features", "dev-dependencies",
                                                      "build-dependencies", "patch.crates-io", "target", "replace"]],
    *[_MANIFEST.replace(b'outer = "1"', f'outer = {{version="1", {value}}}'.encode()) for value in [
        'path="private"', 'git="private"', 'package="alias"', "workspace=true", 'features=["x"]',
        "optional=true", 'registry="other"', "default-features=false", 'artifact="bin"']],
])
def test_unsupported_manifest_never_invokes_an_external_provider(manifest):
    _blocked(manifest=manifest, lookup=lambda *_: pytest.fail("no provider access"))


@pytest.mark.parametrize("raw", [
    b"bad", b"\xff", b" " * (1024 * 1024 + 1), _LOCK.replace(b"version = 4", b"version = 2"),
    _LOCK.replace(b"version = 4", b"version = 4.0"), _LOCK + b"\n[patch]\n",
    _LOCK.replace(b'["leaf"]', b'["leaf", "leaf"]'), _LOCK.replace(b'["leaf"]', b'["unknown"]'),
    _LOCK.replace(b'["leaf"]', b'["leaf 1.2.0"]'), _LOCK.replace(b'["leaf"]', b'[{}]'),
    _LOCK.replace(b'["leaf"]', b'["app"]'), _LOCK.replace(b'["leaf"]', b'["outer"]'),
    _LOCK.replace(b'["leaf"]', b'[]'), _LOCK.replace(b'"leaf"\nversion', b'"nul"\nversion'),
    _LOCK.replace(_REGISTRY.encode(), b"git+private", 1), _LOCK.replace(b"source =", b"other =", 1),
    _LOCK.replace(b"a" * 64, b"A" * 64, 1), _LOCK.replace(b"a" * 64, b"b" * 64, 1),
    _LOCK.replace(b'[[package]]  # leaf', b'[[package]]\nname="private"\nversion="1.0.0"\n[[package]]'),
    _LOCK + b'\n[[package]]\nname="LEAF"\nversion="1.3.0"\n',
    _LOCK + b'\n[[package]]\nname="leaf"\nversion="1.2.0"\n',
    _LOCK.replace(b'name = "leaf"', b'name = "leaf"\nname = "other"'),
])
def test_lock_must_be_one_complete_registry_graph(raw):
    _blocked(raw=raw, lookup=lambda *_: pytest.fail("invalid graph must precede provider access"))


@pytest.mark.parametrize("patch", [
    {"features": {"default": []}}, {"features2": {"x": []}, "v": 2}, {"rust_version": "1.75"},
    {"links": "native"}, {"v": 3}, {"v": True}, {"name": "other"}, {"vers": "2.0.0"},
    {"yanked": True}, {"yanked": 0}, {"cksum": "A" * 64}, {"unknown": "private"}, {"deps": {}},
])
@pytest.mark.parametrize("key", [("leaf", "1.2.0"), ("leaf", "1.2.1"), ("outer", "1.2.0")])
def test_reject_unsupported_metadata_on_current_candidate_and_other_nodes(patch, key):
    rows = _records()
    rows[key].update(patch)
    _blocked(records=rows)


@pytest.mark.parametrize("patch", [
    {"registry": "https://private"}, {"target": "cfg(windows)"}, {"package": "other"}, {"optional": True},
    {"optional": 0}, {"default_features": False}, {"features": ["extra"]}, {"features": {}},
    {"kind": "dev"}, {"kind": "build"}, {"other": 1}, {"name": "missing"},
])
def test_no_hidden_or_unmodeled_parents(patch):
    rows = _records()
    rows["outer", "1.2.0"]["deps"][0].update(patch)
    _blocked(records=rows)


def test_source_checksums_and_all_edges_are_checked_independently():
    for key in _records():
        rows = _records()
        del rows[key]
        _blocked("missing_release_metadata", records=rows)
        rows = _records()
        rows[key]["cksum"] = "a" * 64 if key[1] == "1.2.1" else "d" * 64
        _blocked("duplicate_checksum" if key[1] == "1.2.1" else "source_checksum_mismatch", records=rows)
    rows = _records()
    rows["outer", "1.2.0"]["deps"] = []
    _blocked("dependency_graph_mismatch", records=rows)
    rows["outer", "1.2.0"]["deps"] = [_EDGE, _EDGE]
    _blocked("duplicate_release_dependency", records=rows)
    rows = _records()
    rows["leaf", "1.2.1"]["deps"] = [_EDGE]
    _blocked("candidate_dependencies_changed", records=rows)


@pytest.mark.parametrize("value", [None, {}, False, [{"cve": "private"}]])
def test_only_an_empty_list_of_target_findings_is_accepted(value):
    _blocked("candidate_has_findings" if value else "invalid_findings", findings=lambda _: value)


@pytest.mark.parametrize("provider", ["lookup", "findings"])
def test_provider_failure_has_no_diagnostic_leak(provider):
    def failed(*args):
        raise ValueError("private registry token")

    def unavailable(*args):
        raise RuntimeError("private registry token")

    with pytest.raises(ValueError, match="^Cargo provider unavailable$"):
        _run(**{provider: failed})
    _blocked("lookup_failed", **{provider: unavailable})


def test_unrecognized_physical_toml_layout_is_not_rewritten():
    _blocked("unsupported_lock_layout", raw=_LOCK.replace(b"version  =", b'"version"  ='))
    _blocked("unsupported_lock_layout", raw=_LOCK.replace(b"[[package]]", b'[["package"]]', 1))
    # Even a complete TOML parse must match the exact expected document after the edit.
    raw = _LOCK.replace(b'checksum = "', b"checksum = '", 1).replace(b'" # private', b"' # private", 1)
    assert _run(raw=raw)[0] == raw.replace(b"1.2.0", b"1.2.1", 1).replace(b"a" * 64, b"c" * 64, 1)
