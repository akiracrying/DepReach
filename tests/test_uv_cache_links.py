"""Scope the exception for uv's POSIX archive pointers to a single wheel index."""
import os
from pathlib import Path
import time

import pytest

from scripts import uv_resolver as uv


_POINTER = "../../../archive-v0/abc_23-ABZ"
_WHEEL = "wheels-v8/pypi/demo/1.2.3-py3-none-any"


@pytest.mark.parametrize("target", [
    "../../../../archive-v0/abc", "../../archive-v0/abc", "../../../archive-v0/abc/child",
    "/archive-v0/root", "../../../archive-v0/..", "../../../other/abc", "../../../archive-v0/abc/../abc",
    "-bad", "../../../archive-v0/abc\n", "../../../archive-v0/", "..\\..\\..\\archive-v0\\abc",
])
def test_wheel_link_disallows_other_targets(tmp_path, target, monkeypatch):
    monkeypatch.setattr(uv.os, "readlink", lambda path: target)
    assert not uv._wheel_link(tmp_path, tmp_path / _WHEEL)


@pytest.mark.parametrize("other", ["wheels-v8/pypi/.invalid/abc", "wheels-v8/url/name/abc",
                                   "wheels-v8/pypi/demo/nested/abc", "archive-v0/name", "wheels-v8/pypi/demo"])
def test_wheel_link_disallows_other_buckets(tmp_path, other, monkeypatch):
    monkeypatch.setattr(uv.os, "readlink", lambda path: _POINTER)
    assert not uv._wheel_link(tmp_path, tmp_path / other)


def test_pointer_requires_the_expected_directory(tmp_path, monkeypatch):
    target = tmp_path / "archive-v0" / "abc_23-ABZ"
    target.mkdir(parents=True)
    monkeypatch.setattr(uv.os, "readlink", lambda path: _POINTER)
    assert uv._wheel_link(tmp_path, tmp_path / _WHEEL)


@pytest.mark.skipif(os.name != "posix", reason="uv uses cache symlinks on POSIX")
@pytest.mark.parametrize("mode", ["safe", "external", "chain", "missing", "inner_link", "sibling"])
def test_real_posix_archive_pointer(tmp_path, mode):
    archive = tmp_path / "archive-v0" / "abc_23-ABZ"
    archive.parent.mkdir()
    link = tmp_path / _WHEEL
    link.parent.mkdir(parents=True)
    if mode == "chain":
        archive.symlink_to(tmp_path, target_is_directory=True)
    elif mode != "missing":
        archive.mkdir()
        if mode == "inner_link":
            (archive / "entry").symlink_to(tmp_path)
    if mode == "sibling":
        link = tmp_path / "not-the-index"
    link.symlink_to(Path(_POINTER) if mode != "external" else tmp_path.parent, target_is_directory=True)
    if mode == "safe":
        assert uv._cache(tmp_path, time.monotonic() + 10)
    else:
        with pytest.raises(uv.ResolverError, match="uv_invalid_cache"):
            uv._cache(tmp_path, time.monotonic() + 10)
