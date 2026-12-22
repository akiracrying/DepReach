"""In-memory module graphs and synthetic receipts. No Go command or filesystem."""
import base64

import pytest

from scripts import go_contract


_BRIDGE = "example.org/bridge"
_LEAF = "example.org/leaf"
_VIA = "v1.0.0"
_OLD = "v1.2.3"
_NEW = "v1.2.4"
_ROOT = (b"module example.org/app\n\ngo 1.22.0\n\nrequire example.org/bridge v1.0.0\n\n"
         b"require example.org/leaf v1.2.3 // indirect\n")
_PARENT = b"module example.org/bridge\n\ngo 1.22.0\n\nrequire example.org/leaf v1.2.3\n"
_CHILD = b"module example.org/leaf\n\ngo 1.22.0\n"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls or project execution permitted")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)


def _digest(number):
    return "h1:" + base64.b64encode(bytes([number]) * 32).decode()


def _receipt(name, version, number):
    return {"Path": name, "Version": version, "Sum": _digest(number), "GoModSum": _digest(number + 1)}


def _pair(name, version, number):
    return (f"{name} {version} {_digest(number)}\n"
            f"{name} {version}/go.mod {_digest(number + 1)}\n").encode()


_SUMS = _pair(_BRIDGE, _VIA, 1) + _pair(_LEAF, _OLD, 3)
_ADDED = _pair(_LEAF, _NEW, 5)


def _releases():
    return {
        (_BRIDGE, _VIA): (_PARENT, _receipt(_BRIDGE, _VIA, 1)),
        (_LEAF, _OLD): (_CHILD, _receipt(_LEAF, _OLD, 3)),
        (_LEAF, _NEW): (_CHILD, _receipt(_LEAF, _NEW, 5)),
    }


def _prepare(mod=_ROOT, sums=_SUMS, name=_LEAF, version=_NEW, *, releases=None, lookup=None):
    if lookup is None:
        records = _releases() if releases is None else releases

        def lookup(path, selected):
            return records.get((path, selected))

    return go_contract.prepare(mod, sums, name, version, lookup=lookup)


def _blocked(reason=None, **options):
    with pytest.raises(go_contract.Blocked, match=r"^go_[a-z_]+$") as caught:
        _prepare(**options)
    if reason:
        assert caught.value.reason == reason
    assert str(caught.value) == caught.value.reason


def test_indirect_upgrade_keeps_verified_historical_minimum_and_checks_each_release_once():
    records = _releases()
    calls = []

    def lookup(name, version):
        calls.append((name, version))
        return records[name, version]

    mod, sums, proof = _prepare(lookup=lookup)
    assert mod == _ROOT.replace(b"v1.2.3", b"v1.2.4")
    assert sums == _SUMS + _ADDED
    assert calls == list(records)
    assert proof == {"status": "verified", "modules": 2, "direct": 1, "indirect": 1,
                     "edges": 2, "releases": 3, "sums_added": 2}


def test_all_parents_must_agree_even_when_one_edge_would_already_explain_the_leaf():
    extra = "example.org/other"
    records = _releases()
    parent = _PARENT.replace(b"bridge", b"other")
    receipt = _receipt(extra, _VIA, 7)
    records[extra, _VIA] = parent, receipt
    root = _ROOT + b"require example.org/other v1.0.0\n"
    history = _pair(extra, _VIA, 7)
    _, sums, proof = _prepare(root, _SUMS + history, releases=records)
    assert sums == _SUMS + _ADDED + history
    assert proof == {"status": "verified", "modules": 3, "direct": 2, "indirect": 1,
                     "edges": 4, "releases": 4, "sums_added": 2}
    records[extra, _VIA] = parent.replace(b"v1.2.3", b"v1.2.2"), receipt
    _blocked("go_graph_conflict", mod=root, sums=_SUMS + history, releases=records)


def test_cross_major_upgrade_is_blocked_even_if_both_versions_need_no_module_suffix():
    root = _ROOT.replace(b"v1.2.3", b"v0.9.9")
    _blocked("go_not_upgrade", mod=root, lookup=lambda *_: pytest.fail("unexpected lookup"))


def test_direct_update_with_unchanged_dependencies_preserves_comments_blocks_and_crlf():
    raw = (b"// v1.0.0 private comment\r\nmodule app\r\ngo 1.22.1\r\nrequire (\r\n"
           b"\texample.org/bridge \tv1.0.0  // previously v1.0.0\r\n"
           b"\texample.org/leaf v1.2.3  // indirect\r\n)")
    version = "v1.10.0"
    records = _releases()
    records[_BRIDGE, version] = (_PARENT, _receipt(_BRIDGE, version, 7))
    history = _pair(_BRIDGE, "v1.9.0", 11).splitlines(keepends=True)[1]
    middle = _pair(_BRIDGE, _VIA, 1) + history
    last = _pair(_BRIDGE, "v1.11.0", 12) + _pair(_LEAF, _OLD, 3)

    def crlf(data):
        return data.rstrip(b"\n").replace(b"\n", b"\r\n")

    mod, sums, proof = _prepare(raw, crlf(middle + last), _BRIDGE, version, releases=records)
    assert mod == raw.replace(b"\tv1.0.0", b"\tv1.10.0")
    assert sums == crlf(middle + _pair(_BRIDGE, version, 7) + last)
    assert proof["direct"] == 1 and proof["sums_added"] == 2


@pytest.mark.parametrize("index", [0, 1, None])
def test_complete_missing_candidate_hash_only(index):
    existing = _ADDED if index is None else _ADDED.splitlines(keepends=True)[index]
    _, sums, proof = _prepare(sums=_SUMS + existing)
    assert sums == _SUMS + _ADDED
    assert proof["sums_added"] == int(index is not None)


@pytest.mark.parametrize("name,old,new", [
    ("gopkg.in/demo.v3", "v3.0.0", "v3.1.0"),
    ("example.org/demo/v2", "v2.9.0", "v2.10.0"),
    ("example.org/demo", "v0.1.0", "v0.1.1"),
])
def test_stable_releases_for_the_declared_module_major(name, old, new):
    root = f"module example.org/app\ngo 1.17\nrequire {name} {old}".encode()
    child = f"module {name}\ngo 1.17".encode()
    records = {(name, old): (child, _receipt(name, old, 1)), (name, new): (child, _receipt(name, new, 3))}
    baseline = _pair(name, old, 1)
    mod, sums, _ = _prepare(root, baseline, name, new, releases=records)
    assert mod == root.replace(old.encode(), new.encode())
    assert sums == baseline + _pair(name, new, 3)


@pytest.mark.parametrize("number", range(1, 7))
def test_every_selected_and_previously_recorded_target_digest_must_match(number):
    damaged = (_SUMS + _ADDED).replace(_digest(number).encode(), _digest(20).encode())
    _blocked("go_sum_mismatch", sums=damaged)


@pytest.mark.parametrize("index", range(4))
def test_each_original_checksum_is_mandatory(index):
    lines = _SUMS.splitlines(keepends=True)
    lines.pop(index)
    _blocked("go_sum_missing", sums=b"".join(lines))


@pytest.mark.parametrize("sums", [
    b"", _SUMS + b"\n", _SUMS.replace(b" h1:", b"  h1:"),
    _SUMS.replace(b" h1:", b"\th1:"), _SUMS.replace(b"\n", b"\r\n", 1),
    _SUMS.replace(b"/go.mod", b"/other"), _SUMS.replace(b"h1:", b"h2:"),
    _SUMS.replace(b"=", b"?"), _SUMS.replace(_digest(1).encode(), b"h1:" + b"A" * 42 + b"B="),
    _SUMS + _pair(_LEAF, "v1.2.2", 7), _ADDED + _SUMS,
    _SUMS + _pair(_LEAF, "v1.10.0", 7) + _pair(_LEAF, "v1.9.0", 9),
    _SUMS + _pair(_LEAF, "v1.3.0-beta", 7), _SUMS + _pair("example.org/../x", _VIA, 7),
    _SUMS + b"".join(reversed(_ADDED.splitlines(keepends=True))),
])
def test_ambiguous_malformed_or_out_of_order_history_is_blocked(sums):
    _blocked("go_sum_invalid", sums=sums)


@pytest.mark.parametrize("extra", [_SUMS, _pair(_LEAF, _OLD, 90), _ADDED + _ADDED])
def test_duplicate_sum_keys_even_identical_are_blocked(extra):
    _blocked("go_sum_duplicate", sums=_SUMS + extra)


@pytest.mark.parametrize("name,version", [
    (_LEAF, _OLD), (_LEAF, "v1.2.2"), (_LEAF, "v1.2.4-pre"), (_LEAF, "v1.02.4"),
    (_LEAF, "v1.2.4+incompatible"), (_LEAF, "v2.0.0"), (_LEAF, "1.2.4"),
    (_LEAF, "v1.2.4\n"), (_LEAF, None), (_LEAF, "v1.2." + "9" * 5000),
    ("example.org/unlisted", _NEW), ("../leaf", _NEW), ([], _NEW),
])
def test_bad_candidate_identity_or_version_is_rejected_before_provider_calls(name, version):
    _blocked(name=name, version=version, lookup=lambda *_: pytest.fail("unexpected lookup"))


@pytest.mark.parametrize("mod", [
    b"", _ROOT + b"module other/app\n", _ROOT + b"go 1.22\n", _ROOT + b"require (\n",
    _ROOT + b"require example.org/leaf v1.2.3\n", _ROOT + b"require (\n)\n",
    _ROOT + b"require example.org/app v1.2.3\n", _ROOT + b"replace example.org/leaf => ../secret\n",
    _ROOT + b"exclude example.org/leaf v1.2.4", _ROOT + b"retract v1.2.4",
    _ROOT + b"toolchain go1.23.1", _ROOT + b"godebug default=go1.22", _ROOT + b"/* unsupported */",
    _ROOT.replace(b"// indirect", b"// indirect; uncertain"), _ROOT.replace(b"\n", b"\r\n", 1),
    _ROOT.replace(b"go 1.22.0", b""), _ROOT.replace(b"1.22.0", b"1.16"), _ROOT.replace(b"go ", b"go v"),
    _ROOT.replace(b"module", b"module\x00"), _ROOT.replace(b"example.org/bridge", b'"example.org/bridge"'),
    _ROOT.replace(b"bridge", b"Bridge"), _ROOT.replace(b"bridge", b"bridge/v2"),
    _ROOT.replace(b"bridge", b"con.txt"), _ROOT.replace(b"bridge", b"../bridge"),
    _ROOT.replace(b"bridge", b"bridge~1"), _ROOT.replace(b"bridge", b"bridge/v1"),
    _ROOT.replace(b"bridge", b"bridge/v02"), _ROOT.replace(b"bridge", b"bridge+meta"),
    _ROOT.replace(b"example.org/app", b"example..org/app"),
    _ROOT.replace(b"v1.0.0", b"v1.0.0-20250101000000-abcdef012345"),
])
def test_unsupported_root_syntax_fails_before_delegated_artifact_lookup(mod):
    _blocked(mod=mod, lookup=lambda *_: pytest.fail("unexpected lookup"))


@pytest.mark.parametrize("field,bad", [
    ("Path", "example.org/unrelated"), ("Version", "v1.2.5"), ("Sum", None),
    ("Sum", "h1:bad"), ("GoModSum", [1]), ("GoModSum", "h1:" + "A" * 43 + "B"),
])
def test_verified_receipt_still_has_to_match_the_coordinate(field, bad):
    records = _releases()
    records[_LEAF, _NEW][1][field] = bad
    _blocked("go_release_invalid", releases=records)


def test_missing_or_malformed_release_and_provider_diagnostics():
    _blocked("go_release_unavailable", releases={})
    _blocked("go_release_invalid", lookup=lambda *_: (b"not a receipt",))

    class ProviderBlocked(ValueError):
        pass

    def missing(*_):
        raise ProviderBlocked("go_artifact_missing")

    with pytest.raises(ProviderBlocked, match="^go_artifact_missing$"):
        _prepare(lookup=missing)


@pytest.mark.parametrize("key,mod,reason", [
    ((_BRIDGE, _VIA), _PARENT.replace(b"leaf", b"unknown"), "go_graph_incomplete"),
    ((_BRIDGE, _VIA), _PARENT.replace(b"v1.2.3", b"v1.2.2"), "go_graph_conflict"),
    ((_BRIDGE, _VIA), _PARENT.replace(b"v1.2.3", b"v1.2.4"), "go_graph_conflict"),
    ((_BRIDGE, _VIA), _PARENT.split(b"require")[0], "go_graph_disconnected"),
    ((_LEAF, _OLD), _CHILD + b"require example.org/app v1.0.0", "go_graph_cycle"),
    ((_LEAF, _OLD), _CHILD + b"require example.org/bridge v1.0.0", "go_graph_cycle"),
    ((_LEAF, _OLD), _CHILD + b"replace example.org/other => ./other", "go_directive_unsupported"),
    ((_LEAF, _OLD), _CHILD.replace(b"1.22.0", b"1.23"), "go_language_incompatible"),
    ((_LEAF, _NEW), _CHILD.replace(b"1.22.0", b"1.22.1"), "go_language_incompatible"),
    ((_LEAF, _NEW), _CHILD.replace(b"leaf", b"wrong"), "go_release_invalid"),
    ((_LEAF, _NEW), _CHILD + b"require example.org/other v0.1.0", "go_requirements_changed"),
    ((_LEAF, _NEW), _CHILD + b"toolchain go1.23", "go_directive_unsupported"),
    ((_LEAF, _NEW), _CHILD.replace(b"1.22.0", b"1.16"), "go_language_unsupported"),
])
def test_invalid_or_unclosed_module_graph(key, mod, reason):
    records = _releases()
    records[key] = mod, records[key][1]
    _blocked(reason, releases=records)


@pytest.mark.parametrize("candidate", [
    _PARENT.split(b"require")[0], _PARENT.replace(b"v1.2.3", b"v1.2.4"),
    _PARENT.rstrip() + b" // indirect",
])
def test_candidate_must_preserve_even_indirect_requirements(candidate):
    records = _releases()
    records[_BRIDGE, _NEW] = candidate, _receipt(_BRIDGE, _NEW, 7)
    _blocked("go_requirements_changed", name=_BRIDGE, releases=records)


def test_disconnected_indirect_modules_and_go_minor_release_boundary():
    _blocked("go_graph_disconnected", mod=_ROOT.replace(b"v1.0.0\n", b"v1.0.0 // indirect\n"))
    _blocked("go_language_incompatible", mod=_ROOT.replace(b"go 1.22.0", b"go 1.22"))


def test_projection_limits_for_files_and_retained_records():
    _blocked("go_file_limit", mod=_ROOT + b" " * (256 * 1024))
    _blocked("go_file_limit", sums=_SUMS + b" " * (4 * 1024 * 1024))
    _blocked("go_file_limit", sums=_SUMS + b"\n" * 16_384)
    records = _releases()
    records[_LEAF, _NEW] = (_CHILD + b" " * (256 * 1024), records[_LEAF, _NEW][1])
    _blocked("go_file_limit", releases=records)


def test_at_most_63_selected_modules_plus_the_new_release():
    mod = b"module app\ngo 1.22.0\n"
    sums = b""
    records = {}
    for i in range(63):
        name = f"example.org/p{i:02}"
        child = f"module {name}\ngo 1.22.0\n".encode()
        mod += f"require {name} {_OLD}\n".encode()
        sums += _pair(name, _OLD, i)
        records[name, _OLD] = child, _receipt(name, _OLD, i)
    records[name, _NEW] = child, _receipt(name, _NEW, 80)
    _, _, proof = _prepare(mod, sums, name, releases=records)
    assert proof["releases"] == 64
    _blocked("go_module_limit", mod=mod + b"require example.org/other v1.1.1\n",
             lookup=lambda *_: pytest.fail("unexpected lookup"))
