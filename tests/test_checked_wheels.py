"""Stage authored archives as opaque bytes. No network, package installation or execution."""
import copy
import hashlib
import io
import json
import os
import socket
import stat
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from scripts import checked_wheels as wheels

SECRET = "private-token-must-not-leak"
URL = "https://files.pythonhosted.org/packages/aa/bb/" + "c" * 60 + "/"
OLD = b"Example_Pkg == 1.0   # private-token-must-not-leak\r\nbase==3.1\n"
NEW = b"base==3.1\nExample.Pkg==1.1\n"
BEFORE, AFTER = ("example-pkg", "1.0"), ("example-pkg", "1.1")
COMMON = ("base", "3.1")


def archive(name, version):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as wheel:
        wheel.writestr(f"{name}/__init__.py", "raise RuntimeError('must never import the fixture')\n")
        wheel.writestr(f"{name}-{version}.dist-info/METADATA", f"Name: {name}\nVersion: {version}\n")
    return stream.getvalue()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No real package manager, network or subprocess allowed")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    directory = tmp_path / SECRET
    directory.mkdir()
    packages, files, raw = {}, {}, {}
    for key in (BEFORE, AFTER, COMMON):
        name, version = key
        spelling = name.replace("-", "_")
        tag = "py2.py3" if key == COMMON else "py3"
        filename = f"{spelling}-{version}-{tag}-none-any.whl"
        raw[key] = archive(spelling, version)
        (directory / filename).write_bytes(raw[key])
        files[key] = {"filename": filename, "packagetype": "bdist_wheel", "url": URL + filename,
                      "digests": {"sha256": hashlib.sha256(raw[key]).hexdigest()},
                      "size": len(raw[key]), "yanked": False, "requires_python": ">=3.9"}
        packages[key] = {"info": {"name": spelling, "version": version, "requires_python": ">=3.11",
                                  "yanked": False, "home_page": SECRET}, "urls": [
            {"packagetype": "sdist", "url": SECRET},
            {"packagetype": "bdist_wheel", "filename": f"{spelling}-{version}-cp311-cp311-linux_x86_64.whl",
             "url": SECRET, "yanked": False},
            files[key],
        ]}
    calls = []

    def lookup(name, version):
        calls.append((name, version))
        return packages[name, version]

    return SimpleNamespace(store=directory, destination=tmp_path / "stage", packages=packages, files=files,
                           raw=raw, lookup=lookup, calls=calls)


def prepare(repo, *, before=OLD, after=NEW, online=False, **override):
    options = {"lookup_release": repo.lookup, "wheelhouse": None if online else repo.store, "download": online}
    result = wheels.prepare_wheels(before, after, repo.destination, **{**options, **override})
    text = json.dumps(result)
    assert SECRET not in text and "https://" not in text and str(repo.destination) not in text
    if result["status"] == "blocked":
        assert result["before"] == result["after"] == {"wheels": 0, "manifest_sha256": None}
        assert len(result["reasons"]) == 1
        assert "declared_hashes_verified" not in result
    return result


def blocked(repo, reason=None, **options):
    result = prepare(repo, **options)
    assert result["status"] == "blocked"
    if reason:
        assert result["reasons"] == [reason]
    assert not repo.destination.exists()


def check_staged(repo, report):
    assert report["status"] == "prepared" and report["reasons"] == []
    assert sorted(repo.calls) == sorted((BEFORE, AFTER, COMMON))
    assert report["unique_releases"] == 3
    assert {p.name for p in repo.destination.iterdir()} == {"before", "after"}
    size = 0
    for side, changed in (("before", BEFORE), ("after", AFTER)):
        folder = repo.destination / side
        expected, lines = {"locked.txt"}, []
        for key in (COMMON, changed):
            name, version = key
            filename = repo.files[key]["filename"]
            expected.add(filename)
            assert (folder / filename).read_bytes() == repo.raw[key]
            size += len(repo.raw[key])
            lines.append(f"{name}=={version} --hash=sha256:{hashlib.sha256(repo.raw[key]).hexdigest()}\n")
        assert expected == {p.name for p in folder.iterdir()}
        manifest = (folder / "locked.txt").read_bytes()
        assert manifest == "".join(lines).encode()
        assert report[side] == {"wheels": 2, "manifest_sha256": hashlib.sha256(manifest).hexdigest()}
    assert report["staged_bytes"] == size
    if os.name == "posix":
        for path in [repo.destination, *repo.destination.rglob("*")]:
            assert stat.S_IMODE(path.stat().st_mode) == (0o755 if path.is_dir() else 0o644)


def test_local_source_is_exact_read_only_and_nonrecursive(repo, monkeypatch):
    repo.files[BEFORE].pop("url")
    repo.files[COMMON].pop("size")
    (repo.store / "nested").mkdir()
    (repo.store / "nested/unrelated.whl").write_bytes(b"must not copy")
    monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: pytest.fail("Do not unpack archives"))
    original = copy.deepcopy(repo.packages)
    report = prepare(repo)
    assert report["source"] == "wheelhouse"
    assert "declared_hashes_verified" not in report
    check_staged(repo, report)
    assert repo.packages == original
    for key, row in repo.files.items():
        assert (repo.store / row["filename"]).read_bytes() == repo.raw[key]


@pytest.mark.parametrize("value", [b"", b"bad", b"demo>=1.0", b"thing-==1", b"demo==01.1",
                                   b"-r ../secret", b"demo==1 --hash=sha256:012", b"demo==1; os_name=='posix'",
                                   b"demo==1\nDemo==1", b"demo==1\n# secret \\\n", b"demo==1\n# \0secret"])
def test_nonplain_pins_do_not_call_metadata(repo, value):
    blocked(repo, "unsupported_requirements", before=value)
    assert not repo.calls


def test_pin_set_and_release_limits_precede_all_lookups(repo):
    blocked(repo, "pin_set_mismatch", after=NEW + b"extra==1\n")
    pins = b"".join(f"extra{i}==2\n".encode() for i in range(62))
    blocked(repo, "release_limit", before=OLD + pins, after=NEW + pins)
    assert not repo.calls


def test_metadata_failure_and_source_choice_are_closed(repo):
    blocked(repo, "invalid_wheel_source", wheelhouse=None)
    blocked(repo, "invalid_wheel_source", download=True)
    blocked(repo, "invalid_wheel_source", download=0)
    assert not repo.calls

    def fail(*args):
        raise OSError(SECRET)

    blocked(repo, "release_lookup_failed", lookup_release=fail)


@pytest.mark.parametrize("patch,reason", [
    ({"name": "other"}, "release_identity_mismatch"), ({"version": "2.0"}, "release_identity_mismatch"),
    ({"yanked": True}, "release_yanked_or_unknown"), ({"yanked": None}, "release_yanked_or_unknown"),
    ({"requires_python": ">=3.12"}, "incompatible_requires_python"),
    ({"requires_python": "invalid"}, "invalid_requires_python"),
])
def test_bad_release_metadata(repo, patch, reason):
    repo.packages[BEFORE]["info"].update(patch)
    blocked(repo, reason)


@pytest.mark.parametrize("patch,reason", [
    ({"filename": "../private-py3-none-any.whl"}, "invalid_wheel_filename"),
    ({"filename": "other-1.0-py3-none-any.whl"}, "wheel_identity_mismatch"),
    ({"filename": "example_pkg-1.1-py3-none-any.whl"}, "wheel_identity_mismatch"),
    ({"filename": "example_pkg-1.0-cp311-none-any.whl"}, "no_compatible_wheel"),
    ({"filename": "example_pkg-1.0-py3.abc-none-any.whl"}, "no_compatible_wheel"),
    ({"yanked": True}, "no_compatible_wheel"), ({"yanked": None}, "wheel_yanked_or_unknown"),
    ({"digests": {}}, "invalid_wheel_hash"), ({"digests": {"sha256": "z" * 64}}, "invalid_wheel_hash"),
    ({"digests": {"sha256": "0" * 64}}, "wheel_hash_mismatch"),
    ({"size": True}, "wheel_size_limit"), ({"size": 1}, "wheel_size_mismatch"),
    ({"requires_python": "<3.11"}, "no_compatible_wheel"),
])
def test_bad_selected_wheel_never_falls_back_to_native_or_source(repo, patch, reason):
    repo.files[BEFORE].update(patch)
    blocked(repo, reason)


def test_two_compatible_wheels_are_ambiguous(repo):
    alternative = repo.files[BEFORE].copy()
    alternative["filename"] = alternative["filename"].replace("-py3-", "-1-py3-")
    alternative["url"] = URL + alternative["filename"]
    repo.packages[BEFORE]["urls"].append(alternative)
    blocked(repo, "ambiguous_wheel")


def test_file_hash_size_or_missing_local_file_never_causes_download(repo):
    source = repo.store / repo.files[AFTER]["filename"]
    source.write_bytes(b"!" * len(repo.raw[AFTER]))
    blocked(repo, "wheel_hash_mismatch")
    source.unlink()
    blocked(repo, "wheel_read_failed")


@pytest.mark.parametrize("kind", ["parent", "directory", "link", "hardlink", "reparse", "fifo"])
def test_no_links_junctions_or_special_files(repo, monkeypatch, kind):
    target = {"directory": repo.store, "parent": repo.store.parent}.get(kind, repo.store / repo.files[BEFORE]["filename"])
    original = Path.lstat

    def info(path):
        if path != target:
            return original(path)
        if kind == "hardlink":
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        if kind == "reparse":
            return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return SimpleNamespace(st_mode=stat.S_IFIFO if kind == "fifo" else stat.S_IFLNK)

    monkeypatch.setattr(Path, "lstat", info)
    blocked(repo)


def test_never_overwrite_existing_destination_or_write_in_wheelhouse(repo):
    repo.destination.mkdir()
    target = repo.destination / "keep"
    target.write_bytes(b"unchanged")
    assert prepare(repo)["reasons"] == ["destination_exists"]
    assert target.read_bytes() == b"unchanged"
    repo.destination = repo.store / "cannot-stage"
    blocked(repo, "unsafe_wheelhouse")
    assert not repo.calls


@pytest.mark.parametrize("hashed", [False, True])
def test_partial_stage_cleaned_up_on_error(repo, monkeypatch, hashed):
    original = Path.open

    def fail(path, *args, **kwargs):
        if path == repo.destination / "after/locked.txt":
            raise PermissionError(SECRET)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail)
    blocked(repo, **(_pair(repo) if hashed else {}))


@pytest.mark.parametrize("kind", ["size", "aggregate", "deadline"])
def test_budget_for_both_sides_includes_duplicate_staging(repo, monkeypatch, kind):
    if kind == "deadline":
        monkeypatch.setattr(wheels, "_MAX_SECONDS", 0)
        blocked(repo, "wheel_time_limit", online=True)
        assert not repo.calls
    else:
        if kind == "aggregate":
            monkeypatch.setattr(wheels, "_MAX_BYTES", sum(map(len, repo.raw.values())))
        else:
            monkeypatch.setattr(wheels, "_MAX_WHEEL", 10)
        blocked(repo, "wheel_size_limit", online=True)


@pytest.mark.parametrize("url", [
    "http://files.pythonhosted.org", "https://files.pythonhosted.org.evil.invalid/packages/",
    "https://user:private-token-must-not-leak@files.pythonhosted.org/packages/", "file:///tmp/",
    URL + "more/", URL + "../", URL + "%2f", URL + "other.whl?file=", URL + "other.whl#",
    URL.replace(".org/", ".org:443/"), URL.replace("/packages/", "/other/"), "",
])
def test_only_canonical_pythonhosted_release_paths_can_be_requested(repo, url):
    repo.files[BEFORE]["url"] = url + repo.files[BEFORE]["filename"]
    blocked(repo, "invalid_wheel_url", online=True)


def transport(repo, monkeypatch, *, status=200, headers=None, fail=False, chunks=None):
    calls = []
    by_url = {row["url"]: repo.raw[key] for key, row in repo.files.items()}

    class Response:
        def __init__(self, data):
            self.data = data
            self.headers = headers if headers is not None else {"Content-Length": str(len(data))}
            self.status_code = status

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def iter_content(self, chunk_size):
            assert 0 < chunk_size <= 65536
            yield from chunks if chunks is not None else (self.data[:5], self.data[5:])

    def get(session, method, url, **options):
        calls.append((method, url, session.trust_env, options))
        if fail:
            raise OSError(SECRET)
        return Response(by_url[url])

    monkeypatch.setattr(requests.Session, "request", get)
    return calls


def test_explicit_download_uses_fresh_sessions_and_only_the_selected_wheels(repo, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "https://" + SECRET)
    calls = transport(repo, monkeypatch)
    report = prepare(repo, online=True)
    check_staged(repo, report)
    assert report["source"] == "pypi"
    assert len(calls) == 3 and {url for _, url, _, _ in calls} == {f["url"] for f in repo.files.values()}
    for method, url, trust_env, kwargs in calls:
        assert method == "GET" and not trust_env
        assert kwargs == {"stream": True, "timeout": (5, 15), "allow_redirects": False,
                          "headers": {"Accept-Encoding": "identity"}}


@pytest.mark.parametrize("options,reason", [
    ({"status": 302, "headers": {"Location": "https://" + SECRET}}, "wheel_download_failed"),
    ({"status": 404}, "wheel_download_failed"), ({"fail": True}, "wheel_download_failed"),
    ({"headers": {"Content-Encoding": "gzip"}}, "unexpected_content_encoding"),
    ({"headers": {"Content-Length": "broken"}}, "wheel_size_mismatch"),
    ({"headers": {"Content-Length": "1"}}, "wheel_size_mismatch"),
    ({"headers": {"Content-Length": "999999999"}}, "wheel_size_limit"),
])
def test_download_failures_are_sanitized_and_never_redirect(repo, monkeypatch, options, reason):
    calls = transport(repo, monkeypatch, **options)
    blocked(repo, reason, online=True)
    assert len(calls) == 1


def test_stream_limit_without_content_length_or_metadata_size(repo, monkeypatch):
    for file in repo.files.values():
        file.pop("size")
    monkeypatch.setattr(wheels, "_MAX_WHEEL", 8)
    calls = transport(repo, monkeypatch, headers={}, chunks=[b"1234", b"56789"])
    blocked(repo, "wheel_size_limit", online=True)
    assert len(calls) == 1


def test_no_download_after_metadata_lookups_exhaust_the_deadline(repo, monkeypatch):
    clock = SimpleNamespace(now=0)
    monkeypatch.setattr(wheels, "time", SimpleNamespace(monotonic=lambda: clock.now))

    def lookup(name, version):
        response = repo.lookup(name, version)
        if len(repo.calls) == 3:
            clock.now += 120
        return response

    blocked(repo, "wheel_time_limit", online=True, lookup_release=lookup)
    assert len(repo.calls) == 3


def test_streamed_bytes_are_hashed_even_when_both_sizes_match(repo, monkeypatch):
    altered = b"!" * len(repo.raw[COMMON])
    calls = transport(repo, monkeypatch, chunks=[altered])
    blocked(repo, "wheel_hash_mismatch", online=True)
    assert len(calls) == 1


def test_local_source_refuses_redirected_wheel_url_even_with_matching_hash(repo):
    repo.files[BEFORE]["url"] = "https://example.invalid/" + repo.files[BEFORE]["filename"]
    blocked(repo, "invalid_wheel_url")


def _hashed(repo, key, *, continued=False):
    name = "Example_Pkg" if key != COMMON else "base"
    separator = " \\\r\n    " if continued else " "
    digest = hashlib.sha256(repo.raw[key]).hexdigest()
    return f"{name}=={key[1]}{separator}--hash=sha256:{digest}\r\n".encode("ascii")


def _pair(repo):
    return {"before": b"# " + SECRET.encode() + b"\r\n" + _hashed(repo, BEFORE) + _hashed(repo, COMMON, continued=True),
            "after": _hashed(repo, COMMON) + _hashed(repo, AFTER, continued=True)}


@pytest.mark.parametrize("online", [False, True])
def test_declared_hashes_bind_every_release_without_changing_canonical_staging(repo, monkeypatch, online):
    pair = _pair(repo)
    assert wheels._versions(pair["before"]) == {"example-pkg": "1.0", "base": "3.1"}
    assert wheels._versions(pair["after"]) == {"example-pkg": "1.1", "base": "3.1"}
    repo.files[COMMON]["digests"]["sha256"] = repo.files[COMMON]["digests"]["sha256"].upper()
    calls = transport(repo, monkeypatch) if online else []
    report = prepare(repo, online=online, **pair)
    check_staged(repo, report)
    assert report["declared_hashes_verified"] is True
    assert len(calls) == (3 if online else 0)


@pytest.mark.parametrize("side", ["before", "after"])
def test_downgrading_or_switching_hash_mode_stops_before_metadata(repo, side):
    pair = _pair(repo)
    pair[side] = OLD if side == "before" else NEW
    blocked(repo, "pin_hash_mode_mismatch", **pair)
    assert not repo.calls


@pytest.mark.parametrize("case", ["missing", "extra", "duplicate", "directive", "wrong_algorithm", "marker"])
def test_invalid_or_incomplete_declarations_never_reach_lookup(repo, case):
    pair = _pair(repo)
    common = _hashed(repo, COMMON)
    pair["after"] = _hashed(repo, AFTER) + {
        "missing": b"base==3.1\n",
        "extra": common.rstrip() + b" --hash=sha256:" + b"7" * 64 + b"\n",
        "duplicate": common + common.replace(b"base", b"BASE"),
        "directive": common + b"-r private-requirements.txt\n",
        "wrong_algorithm": common.replace(b"sha256:", b"sha1:"),
        "marker": common.replace(b"3.1 ", b'3.1; python_version == "3.11" '),
    }[case]
    blocked(repo, "unsupported_requirements", **pair)
    assert not repo.calls


@pytest.mark.parametrize("side", ["before", "after"])
def test_unchanged_release_rejects_a_replaced_hash_in_either_direction(repo, side):
    pair = _pair(repo)
    original = repo.files[COMMON]["digests"]["sha256"].encode("ascii")
    pair[side] = pair[side].replace(original, b"a" * 64)
    blocked(repo, "declared_hash_mismatch", **pair)
    assert not repo.calls


def test_declared_hashes_do_not_enable_an_implicit_source_or_a_different_package_set(repo):
    pair = _pair(repo)
    blocked(repo, "invalid_wheel_source", wheelhouse=None, **pair)
    blocked(repo, "pin_set_mismatch", before=pair["before"], after=_hashed(repo, AFTER))
    assert not repo.calls
    blocked(repo, "release_lookup_failed", lookup_release=None, **pair)


def test_candidate_must_not_retain_the_outdated_hash(repo, monkeypatch):
    pair = _pair(repo)
    pair["after"] = pair["after"].replace(repo.files[AFTER]["digests"]["sha256"].encode("ascii"),
                                          repo.files[BEFORE]["digests"]["sha256"].encode("ascii"))
    calls = transport(repo, monkeypatch)
    blocked(repo, "declared_hash_mismatch", online=True, **pair)
    assert not calls


@pytest.mark.parametrize("key", [BEFORE, AFTER, COMMON])
@pytest.mark.parametrize("online", [False, True])
def test_all_declared_hashes_match_metadata_before_any_wheel_io(repo, monkeypatch, key, online):
    def forbidden(*args, **kwargs):
        pytest.fail("No archive read, download or staging before checking every declaration")

    for function in ("_local", "_download", "_stage"):
        monkeypatch.setattr(wheels, function, forbidden)
    repo.files[key]["digests"]["sha256"] = "0" * 64
    blocked(repo, "declared_hash_mismatch", online=online, **_pair(repo))


@pytest.mark.parametrize("key", [BEFORE, AFTER, COMMON])
@pytest.mark.parametrize("case,reason", [
    ("absent", "release_identity_mismatch"), ("ambiguous", "ambiguous_wheel"),
    ("no_digest", "invalid_wheel_hash"), ("no_wheel", "no_compatible_wheel"),
])
def test_declared_hash_cannot_replace_independent_metadata_or_choose_a_wheel(repo, key, case, reason):
    if case == "absent":
        repo.packages[key] = None
    elif case == "ambiguous":
        other = copy.deepcopy(repo.files[key])
        other.pop("url")
        other["filename"] = other["filename"].replace(f"-{key[1]}-", f"-{key[1]}-2-")
        other["digests"]["sha256"] = "f" * 64
        repo.packages[key]["urls"].append(other)
    elif case == "no_digest":
        repo.files[key].pop("digests")
    else:
        repo.files[key]["yanked"] = True
    blocked(repo, reason, **_pair(repo))


@pytest.mark.parametrize("key", [BEFORE, AFTER, COMMON])
def test_matching_metadata_and_pin_still_require_the_exact_archive(repo, key):
    path = repo.store / repo.files[key]["filename"]
    path.write_bytes(b"!" * len(repo.raw[key]))
    blocked(repo, "wheel_hash_mismatch", **_pair(repo))
    path.unlink()
    blocked(repo, "wheel_read_failed", **_pair(repo))
