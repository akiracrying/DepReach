"""The download transport carries only locally authored proxy bytes in tests."""
import json
import os
from pathlib import Path

import pytest

from scripts import go_artifacts, go_contract, go_downloads, go_releases
from tests.test_ci_go_fix import _lines, case as case


_NAME = "example.org/leaf"
_REQUESTS = (("example.org/bridge", "v1.0.0"), (_NAME, "v1.2.3"), (_NAME, "v1.2.4"))


def _frame(data):
    return str(len(data)).encode("ascii") + b"\n" + data


def response(proxy: Path, receipts: Path, requests: tuple) -> bytes:
    """Encode the synthetic proxy from tests.test_ci_go_fix.case, not live files."""
    return _frame(receipts.read_bytes()) + b"".join(
        _frame((proxy / name / "@v" / (version + ext)).read_bytes())
        for name, version in requests for ext in (".mod", ".zip"))


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or extraction in a transport test")

    for api in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system",
                "zipfile.ZipFile.extractall", "zipfile.ZipFile.extract"):
        monkeypatch.setattr(api, forbidden)


@pytest.fixture
def folder(tmp_path):
    destination = tmp_path / "private downloads"
    destination.mkdir()
    return destination


def _wire(case):
    return response(case.proxy, case.downloads, _REQUESTS)


def _block(folder, raw, code, requests=_REQUESTS):
    with pytest.raises(ValueError, match="^go_download_" + code + "$"):
        go_downloads.materialize(folder, requests, raw)
    assert not list(folder.iterdir())


def _prepare(case, paths):
    proxy, receipts = paths
    records = go_releases.GoReleases(receipts, outside=(case.root, proxy))
    artifacts = go_artifacts.Artifacts(proxy, records, outside=(case.root,))
    return go_contract.prepare(*case.before, _NAME, "v1.2.4", lookup=artifacts.lookup)


def test_real_transport_contract_roundtrip_against_both_offline_verifiers(case, folder):
    requests = go_downloads.requests_for(*case.before, _NAME, "v1.2.4")
    assert requests == _REQUESTS
    # Ignore all auxiliary output from the Go client, including file names.
    rows = [dict(row, Zip="../private.zip", GoMod="file:///private", Info="private.info",
                 Origin={"URL": "https://private.invalid/"}) for row in reversed(case.rows)]
    case.downloads.write_bytes(b"".join(json.dumps(row, indent=2).encode() + b"\n" for row in rows))
    proxy, receipts = go_downloads.materialize(folder, requests, _wire(case))
    assert {proxy, receipts} == set(folder.iterdir())
    assert b"private" not in receipts.read_bytes()
    assert [json.loads(line) for line in receipts.read_bytes().splitlines()] == [
        {key: row[key] for key in ("Path", "Version", "Sum", "GoModSum")} for row in case.rows]
    expected = {f"{name}/@v/{version}{ext}" for name, version in requests for ext in (".mod", ".zip")}
    assert {file.relative_to(proxy).as_posix() for file in proxy.rglob("*") if file.is_file()} == expected
    assert all((proxy / path).read_bytes() == (case.proxy / path).read_bytes() for path in expected)
    mod, sums, proof = _prepare(case, (proxy, receipts))
    assert (mod, sums) == case.after
    assert proof["direct"] == proof["indirect"] == 1 and proof["releases"] == 3


def test_history_is_not_a_source_of_requests_and_version_order_is_lexical(case):
    history = _lines(dict(case.rows[0], Path="private.example/legacy", Version="v0.0.1"))
    old, sums = case.before
    assert go_downloads.requests_for(old, case.after[1] + history, _NAME, "v1.2.4") == _REQUESTS
    current, target = _REQUESTS[1], (_NAME, "v1.2.10")
    direct = b"module private.example/root\r\ngo 1.22.0\r\nrequire example.org/leaf v1.2.3"
    assert go_downloads.requests_for(direct, sums + history, *target) == (target, current)


@pytest.mark.parametrize("line", range(4))
def test_require_both_hashes_for_every_selected_release_before_requests(case, line):
    mod, sums = case.before
    rows = sums.splitlines(keepends=True)
    del rows[line]
    with pytest.raises(go_contract.Blocked, match="^go_sum_missing$"):
        go_downloads.requests_for(mod, b"".join(rows) + _lines(case.rows[2]), _NAME, "v1.2.4")


@pytest.mark.parametrize("name,version", [
    ("example.org/other", "v1.2.4"), ("example.org/app", "v1.2.4"), ("example.org/Leaf", "v1.2.4"),
    (_NAME, "v1.2.2"), (_NAME, "v1.2.3"), (_NAME, "v2.0.0"), (_NAME, "v0.9.9"), (_NAME, "v1.2.5-beta"),
    (_NAME, "latest"), (_NAME, "1.2.4"), (_NAME, "v1.2.4\nprivate"), (_NAME, None), ([], "v1.2.4"),
])
def test_candidate_must_be_one_exact_stable_upgrade(case, name, version):
    with pytest.raises(go_contract.Blocked, match="^go_(target_invalid|not_upgrade)$"):
        go_downloads.requests_for(*case.before, name, version)


@pytest.mark.parametrize("mode", ["only_indirect", "duplicate", "directive", "unsorted",
                                  "invalid_history", "duplicate_sum", "malformed_sum"])
def test_bad_root_or_sum_file_is_rejected_before_network(case, mode):
    mod, sums = case.before
    if mode == "only_indirect":
        mod = mod.replace(b"bridge v1.0.0", b"bridge v1.0.0 // indirect")
    if mode == "duplicate":
        mod += b"require example.org/leaf v1.2.3\n"
    if mode == "directive":
        mod += b"replace example.org/leaf => ../private\n"
    if mode == "unsorted":
        sums = _lines(case.rows[1]) + _lines(case.rows[0])
    if mode == "duplicate_sum":
        sums += sums.splitlines(keepends=True)[-1]
    if mode == "invalid_history":
        sums += _lines(dict(case.rows[1], Path="private.example/../x"))
    if mode == "malformed_sum":
        sums = sums.replace(b"h1:", b"h9:")
    with pytest.raises(go_contract.Blocked, match="^go_[a-z_]+$"):
        go_downloads.requests_for(mod, sums, _NAME, "v1.2.4")


def test_request_count_boundary(case):
    names = [f"example.org/p{index:02d}" for index in range(64)]

    def arguments(size):
        mod = b"module app\ngo 1.22\n" + b"".join(f"require {name} v1.2.3\n".encode() for name in names[:size])
        sums = b"".join(_lines(dict(case.rows[1], Path=name)) for name in names[:size])
        return mod, sums, names[0], "v1.2.4"

    assert len(go_downloads.requests_for(*arguments(63))) == 64
    with pytest.raises(go_contract.Blocked, match="^go_module_limit$"):
        go_downloads.requests_for(*arguments(64))


@pytest.mark.parametrize("requests", [
    (), _REQUESTS[1:2], list(_REQUESTS), _REQUESTS[::-1], _REQUESTS + (_REQUESTS[2],),
    (_REQUESTS[0], _REQUESTS[1]), _REQUESTS + ((_NAME, "v1.2.5"),), _REQUESTS * 22,
    (None, *_REQUESTS[1:]), (["example.org/bridge", "v1.0.0"], *_REQUESTS[1:]),
    ((_NAME, "v0.9.9"), *_REQUESTS[1:2]), ((_NAME, "v1.2.3/../../x"), _REQUESTS[2]),
])
def test_detached_request_set_requires_one_pair_and_canonical_order(folder, requests):
    _block(folder, b"", "requests", requests)


@pytest.mark.parametrize("name", [
    "../private", "/tmp/private", "example.org/..", "example.org/./x", "example.org/x/../y",
    "example.org/x:private", "example.org/x\\y", "example.org/@v", "example.org/con.txt", "example.org/com1",
    "Example.org/leaf", "example.org/alias~1", "example.org/x.", "example.org/x\n", "example.org/v2", None,
])
def test_path_rejected_before_receipt_handling(folder, name):
    _block(folder, b"", "requests", ((name, "v1.2.3"), (name, "v1.2.4")))


@pytest.mark.parametrize("header", [
    b"", b"\n", b"0\n", b"00\n", b"01\n", b" 1\n", b"1 \n", b"+1\n", b"-1\n", b"1\r\n",
    b"1\x00\n", b"0x1\n", b"1.0\n", b"100000000\n", b"\xff\n", b"100\nshort", b"100", None,
])
def test_decimal_lf_framing_only(folder, header):
    _block(folder, header, "protocol")


@pytest.mark.parametrize("fault", ["truncated", "trailing", "separator", "zero", "missing", "extra", "text"])
def test_incomplete_or_extra_payloads_leave_no_files(case, folder, fault):
    entries = [case.downloads.read_bytes(), *((case.proxy / name / "@v" / (version + ext)).read_bytes()
                                            for name, version in _REQUESTS for ext in (".mod", ".zip"))]
    frames = list(map(_frame, entries))
    wire = b"".join(frames)
    malformed = {
        "truncated": wire[:-1], "trailing": wire + b"\n", "separator": b"\n".join(frames),
        "zero": frames[0] + b"0\n" + b"".join(frames[2:]), "missing": b"".join(frames[:-1]),
        "extra": wire + _frame(b"private"), "text": bytearray(wire),
    }
    _block(folder, malformed[fault], "protocol")


@pytest.mark.parametrize("fault", [
    "array", "duplicate", "missing", "other", "extra", "wrong_version", "unrequested_path", "missing_hash",
    "digest", "error", "replace", "duplicate_key", "invalid_origin", "nonfinite", "bad_utf8", "trailing",
])
def test_receipts_must_exactly_cover_the_requested_release_set(case, folder, fault):
    first, *rest = case.rows
    changes = {
        "array": json.dumps(case.rows).encode(),
        "duplicate": [first, first, *rest],
        "missing": rest,
        "other": [dict(first, Path="private.example/other"), *rest],
        "extra": [*case.rows, dict(first, Path="private.example/other")],
        "wrong_version": [dict(first, Version="v1.0.1"), *rest],
        "unrequested_path": [dict(first, Path="example.org/../private"), *rest],
        "missing_hash": [{k: v for k, v in first.items() if k != "GoModSum"}, *rest],
        "digest": [dict(first, Sum="h1:private"), *rest],
        "error": [dict(first, Error="private"), *rest],
        "replace": [dict(first, Replace={"Path": "private"}), *rest],
        "duplicate_key": case.downloads.read_bytes().replace(b"{", b'{"Path":"private",', 1),
        "invalid_origin": [dict(first, Origin="private"), *rest],
        "nonfinite": [dict(first, Origin={"private": float("nan")}), *rest],
        "bad_utf8": b"{\xff}",
        "trailing": case.downloads.read_bytes() + b"private",
    }
    data = changes[fault]
    case.downloads.write_bytes(data if isinstance(data, bytes) else b"".join(json.dumps(row).encode() for row in data))
    _block(folder, _wire(case), "receipts")


@pytest.mark.parametrize("owner,limit", [
    (go_downloads, "_MAX_RAW"), (go_releases, "_MAX_BYTES"), (go_artifacts, "_MAX_MOD"),
    (go_artifacts, "_MAX_ZIP"), (go_artifacts, "_MAX_TOTAL"),
])
def test_byte_limits_are_inclusive_and_checked_before_staging(case, folder, monkeypatch, owner, limit):
    sizes = {ext: [(case.proxy / name / "@v" / (version + ext)).stat().st_size for name, version in _REQUESTS]
             for ext in (".mod", ".zip")}
    wire = _wire(case)
    size = {"_MAX_RAW": len(wire), "_MAX_BYTES": case.downloads.stat().st_size,
            "_MAX_MOD": max(sizes[".mod"]), "_MAX_ZIP": max(sizes[".zip"]),
            "_MAX_TOTAL": sum(map(sum, sizes.values()))}[limit]
    monkeypatch.setattr(owner, limit, size - 1)
    _block(folder, wire, "limit")
    monkeypatch.setattr(owner, limit, size)
    go_downloads.materialize(folder, _REQUESTS, wire)


@pytest.mark.parametrize("which", ["mod", "zip", "sum"])
def test_framing_is_not_authentication(case, folder, which):
    # Even well-formed frames and receipt hashes still require verification.
    if which == "sum":
        case.before = (case.before[0], case.before[1].replace(
            case.rows[1]["Sum"].encode(), case.rows[2]["Sum"].encode()))
        expected = "go_sum_mismatch"
    else:
        target = case.proxy / _NAME / "@v" / ("v1.2.4." + which)
        if which == "mod":
            target.write_bytes(target.read_bytes() + b"\n")
            expected = "go_artifact_mod_sum_mismatch"
        else:
            target.write_bytes(b"private")
            expected = "go_artifact_invalid_zip"
    paths = go_downloads.materialize(folder, _REQUESTS, _wire(case))
    with pytest.raises(ValueError, match="^" + expected + "$"):
        _prepare(case, paths)


@pytest.mark.parametrize("case_name", ["missing", "parent", "relative", "occupied", "not_directory"])
def test_only_caller_owned_empty_real_absolute_directory(case, folder, case_name):
    private = folder.parent / "private"
    private.write_bytes(b"private")
    if case_name == "occupied":
        (folder / "already-here").write_bytes(b"keep")
    destination = {"missing": folder / "unknown", "parent": folder / ".." / folder.name,
                   "relative": Path(folder.name), "occupied": folder, "not_directory": private}[case_name]
    with pytest.raises(ValueError, match="^go_download_unsafe_path$"):
        go_downloads.materialize(destination, _REQUESTS, _wire(case))
    assert private.read_bytes() == b"private" and not (folder / "proxy").exists()
    if case_name == "occupied":
        assert (folder / "already-here").read_bytes() == b"keep"


def test_refuse_redirected_ancestor(case, folder, monkeypatch):
    alias = folder.parent / "alias"
    nested = folder / "nested"
    nested.mkdir()
    try:
        alias.symlink_to(folder, target_is_directory=True)
    except OSError:
        alias = folder
        original = go_artifacts.redirected
        info = folder.lstat()
        monkeypatch.setattr(go_artifacts, "redirected", lambda item: os.path.samestat(info, item) or original(item))
    with pytest.raises(ValueError, match="^go_download_unsafe_path$"):
        go_downloads.materialize(alias / "nested", _REQUESTS, _wire(case))
    assert not list(nested.iterdir())


@pytest.mark.parametrize("change", ["collision", "replaced"])
def test_no_overwrites_and_detect_swapped_staged_files(case, folder, change, monkeypatch):
    original = os.open
    target = folder / "proxy/example.org/bridge/@v/v1.0.0.mod"
    called = False

    def race(path, flags, *args, **kwargs):
        nonlocal called
        suffix = ".mod" if change == "collision" else ".zip"
        if not called and flags & os.O_CREAT and str(path).endswith(suffix):
            called = True
            if change == "replaced":
                target.rename(folder.parent / "original")
            target.write_bytes(b"private")
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", race)
    with pytest.raises(ValueError, match="^go_download_unsafe_path$"):
        go_downloads.materialize(folder, _REQUESTS, _wire(case))
    assert called and target.read_bytes() == b"private"


@pytest.mark.parametrize("change", ["contents", "links"])
def test_staged_candidate_must_match_raw_download_even_before_first_path_stat(case, folder, change, monkeypatch):
    original = Path.lstat
    target = folder / "downloads.json"
    called = False

    def race(path):
        nonlocal called
        if not called and path == target:
            called = True
            if change == "contents":
                # Keep the inode, length and JSON schema. The captured hash
                # has no prior go.sum entry to protect this new release.
                data = path.read_bytes()
                path.write_bytes(data.replace(case.rows[2]["Sum"].encode(), case.rows[1]["Sum"].encode()))
            else:
                try:
                    os.link(path, folder.parent / "other-receipts")
                except OSError:
                    fields = list(original(path))
                    fields[3] = 2  # st_nlink on systems without link permissions
                    return os.stat_result(fields)
        return original(path)

    monkeypatch.setattr(Path, "lstat", race)
    with pytest.raises(ValueError, match="^go_download_unsafe_path$"):
        go_downloads.materialize(folder, _REQUESTS, _wire(case))
    assert called
