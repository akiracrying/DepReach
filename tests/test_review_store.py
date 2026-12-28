"""Use only synthetic index bytes and empty local build directories."""
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import review_store


_REPO = "lab/service"
_REVISION = "ab" * 20
_DIGEST = "cd" * 32
_ROW = {"repository": _REPO, "revision": _REVISION, "run_id": "123", "manifest_sha256": _DIGEST}


def _encode(*rows):
    return json.dumps({"schema_version": 1, "builds": rows}, separators=(",", ":")).encode()


def _install(store, raw):
    (store / "index.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def case(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The selector must not start processes or contact a service")

    for name in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect"):
        monkeypatch.setattr(name, forbidden)
    root = tmp_path / "checkout"
    root.mkdir()
    store = tmp_path / "external"
    (store / _DIGEST).mkdir(parents=True)
    return dict(store=store, root=root, output=tmp_path / "new" / "report", repository=_REPO,
                revision=_REVISION, index_sha256=_install(store, _encode(_ROW)))


def _reject(case, **changes):
    with pytest.raises(ValueError) as exc:
        review_store.select_build(**{**case, **changes})
    assert exc.value.args == ("invalid_review_store",)
    assert exc.value.__suppress_context__


def test_exact_selection_ignores_other_builds_and_never_opens_payload(case):
    store = case["store"]
    rows = (dict(_ROW, repository="Lab/service", run_id="321"), _ROW,
            dict(_ROW, revision="e" * 40, manifest_sha256="f" * 64))
    raw = b"\n" + _encode(*rows) + b"\r\n"
    case["index_sha256"] = _install(store, raw)
    # Selection alone never authenticates the contents of the returned directory.
    (store / _DIGEST / "provenance.json").write_bytes(b"not a sealed build")
    assert review_store.select_build(**case) == (store / _DIGEST, "123", _DIGEST)
    assert (store / "index.json").read_bytes() == raw and not case["output"].exists()
    _reject(case, index_sha256=hashlib.sha256(raw.strip()).hexdigest())


@pytest.mark.parametrize("changes", [
    {"repository": "lab/Service"}, {"repository": "lab/.."}, {"repository": None},
    {"revision": "b" * 40}, {"revision": _REVISION.upper()}, {"revision": 123},
    {"index_sha256": None}, {"index_sha256": ""}, {"index_sha256": "a" * 63},
    {"index_sha256": "f" * 64}, {"index_sha256": "C" * 64}, {"index_sha256": 1},
])
def test_no_fallback_to_unapproved_or_near_matches(case, changes):
    _reject(case, **changes)


def test_digest_checked_before_parsing(case, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("An unapproved index must never be parsed")

    monkeypatch.setattr(review_store, "_select", forbidden)
    _reject(case, index_sha256="e" * 64)


@pytest.mark.parametrize("raw", [
    _encode(), _encode(_ROW, _ROW), _encode(_ROW, dict(_ROW, run_id="124", manifest_sha256="a" * 64)),
    _encode(dict(_ROW, repository="lab/other")), _encode(_ROW, None), _encode(_ROW, {}),
    _encode(dict(_ROW, path="../checkout")), _encode({k: v for k, v in _ROW.items() if k != "run_id"}),
    b"{}", b"null", b"[]", b'{"builds":{},"schema_version":1}', b"\xff",
    b"\xef\xbb\xbf" + _encode(_ROW), _encode(_ROW).decode().encode("utf-16"),
    _encode(_ROW) + b"{}", _encode(_ROW).replace(b':1,', b':true,'),
    _encode(_ROW).replace(b':1,', b':1.0,'), _encode(_ROW).replace(b':1,', b':2,'),
    _encode(_ROW).replace(b':1,', b':NaN,'), _encode(_ROW).replace(b':1,', b':Infinity,'),
    b'{"extra":true,' + _encode(_ROW)[1:], b'{"builds":[],' + _encode(_ROW)[1:],
    _encode(_ROW).replace(b'"123"', b'"0","run\\u005fid":"123"'),
    b"[" * 2000 + b"]" * 2000,
    _encode(_ROW).ljust(review_store._MAX_BYTES + 1),
])
def test_strict_bounded_index_even_with_matching_hash(case, raw):
    _reject(case, index_sha256=_install(case["store"], raw))


@pytest.mark.parametrize("key,value", [
    ("repository", "lab/."), ("repository", "-invalid/service"), ("repository", "lab/service/other"),
    ("repository", "lab/../service"), ("repository", "lab/service\n"), ("repository", 123),
    ("revision", "0" * 40), ("revision", "A" * 40), ("revision", "b" * 39), ("revision", None),
    ("run_id", "0"), ("run_id", "012"), ("run_id", 123), ("run_id", "9" * 17), ("run_id", "1.0"),
    ("manifest_sha256", "F" * 64), ("manifest_sha256", "../" + "c" * 61),
    ("manifest_sha256", "z" * 64), ("manifest_sha256", "e" * 63), ("manifest_sha256", None),
])
def test_invalid_nonmatching_entry_invalidates_entire_index(case, key, value):
    other = {**_ROW, "repository": "another/service", key: value}
    _reject(case, index_sha256=_install(case["store"], _encode(_ROW, other)))


def test_record_count_bound(case, monkeypatch):
    monkeypatch.setattr(review_store, "_MAX_BUILDS", 1)
    raw = _encode(_ROW, dict(_ROW, repository="another/service"))
    _reject(case, index_sha256=_install(case["store"], raw))


@pytest.mark.parametrize("key", ["root", "output"])
@pytest.mark.parametrize("location", ["same", "ancestor", "child", "descendant"])
def test_store_is_disjoint_from_both_scopes(case, key, location):
    store = case["store"]
    path = {"same": store, "ancestor": store.parent, "child": store / _DIGEST,
            "descendant": store / _DIGEST / "new" / "report"}[location]
    _reject(case, **{key: path})


@pytest.mark.parametrize("name", ["index.json", _DIGEST])
def test_missing_or_wrong_type(case, name):
    path = case["store"] / name
    path.rename(path.with_name("elsewhere"))
    _reject(case)
    if name == _DIGEST:
        path.write_bytes(b"file")
    else:
        path.mkdir()
    _reject(case)


def test_lexical_traversal_and_missing_parent(case):
    store = case["store"]
    _reject(case, store=store / ".." / store.name)
    _reject(case, root=store.parent / "missing-checkout")
    _reject(case, output=store / ".." / "report")


@pytest.mark.parametrize("name", ["store", "index", "directory", "root", "output", "hardlink"])
def test_redirected_paths_even_without_symlink_privileges(case, monkeypatch, name):
    store = case["store"]
    path = {"index": store / "index.json", "hardlink": store / "index.json",
            "directory": store / _DIGEST, **case}[name]
    if name == "output":
        path = path.parent
        path.mkdir()
    original = Path.lstat

    def redirected(self):
        info = original(self)
        if self != path:
            return info
        values = {k: getattr(info, k) for k in dir(info) if k.startswith("st_")}
        if name == "hardlink":
            values["st_nlink"] = 2
        else:
            values["st_file_attributes"] = stat.FILE_ATTRIBUTE_REPARSE_POINT
        return SimpleNamespace(**values)

    monkeypatch.setattr(Path, "lstat", redirected)
    _reject(case)


@pytest.mark.parametrize("kind", ["store", "directory", "index", "hardlink"])
def test_real_links(case, tmp_path, kind):
    store = case["store"]
    path = {"store": store, "directory": store / _DIGEST}.get(kind, store / "index.json")
    original = path.rename(tmp_path / "saved")
    try:
        if kind == "hardlink":
            os.link(original, path)
        else:
            path.symlink_to(original, target_is_directory=original.is_dir())
    except OSError:
        if os.name == "nt":
            pytest.skip("This Windows environment does not permit the requested link")
        raise
    _reject(case)


@pytest.mark.parametrize("attack", ["replace", "same_size", "disappear"])
def test_recheck_after_selection(case, monkeypatch, attack):
    index = case["store"] / "index.json"
    before = index.stat()
    original = review_store._select

    def change(*args):
        result = original(*args)
        if attack == "replace":
            replacement = index.with_suffix(".replacement")
            replacement.write_bytes(index.read_bytes())
            replacement.replace(index)
        elif attack == "same_size":
            index.write_bytes(_encode(dict(_ROW, run_id="987")))
        else:
            index.unlink()
            return result
        os.utime(index, ns=(before.st_atime_ns, before.st_mtime_ns))
        return result

    monkeypatch.setattr(review_store, "_select", change)
    _reject(case)
