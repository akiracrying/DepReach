"""Exercise Dart Pub with only authored, anonymous records in a disposable cache."""
import hashlib
import os
from pathlib import Path

import pytest

from scripts import pub_resolver


_BINARY = os.environ.get("DEPREACH_DART_BINARY")
pytestmark = pytest.mark.skipif(_BINARY is None, reason="requires explicitly provisioned Dart SDK")


@pytest.fixture(scope="module")
def runtime():
    return pub_resolver.Runtime.pin(Path(_BINARY))


def _package(name, version="1.0.0", deps=None, *, sdk="^3.6.0"):
    return {"name": name, "version": version, "dependencies": deps or {}, "sdk": sdk,
            "sha256": hashlib.sha256(f"{name}-{version}".encode()).hexdigest()}


def _root(deps):
    return {"name": "private_service", "version": "0.0.0", "sdk": "^3.6.0", "dependencies": deps}


def _diamond(runtime, version, left, right, sdk="^3.6.0"):
    records = [_package("left", deps={"codec": left}), _package("right", deps={"codec": right}),
               _package("codec", version, sdk=sdk)]
    return pub_resolver.verify(runtime, _root({"left": "1.0.0", "right": "^1.0.0"}), records)


@pytest.mark.parametrize("version,left,right,sdk", [
    ("1.2.0", "1.2.0", "^1.2.0", "^3.6.0"),
    ("1.2.1", ">=1.2.0 <1.3.0", "^1.0.0", "^3.10.0"),
    ("1.2.10", "^1.2.9", ">=1.2.9 <1.2.11", ">=3.10.0 <3.15.0"),
    ("0.1.1", "^0.1.0", "0.1.1", ">=3.6.0 <4.0.0"),
    ("0.0.2", "^0.0.1", "^0.0.2", "3.14.5"),
])
def test_native_lock_and_graph_reproduce_every_parent(runtime, version, left, right, sdk):
    assert _diamond(runtime, version, left, right, sdk) == "3.14.5"


@pytest.mark.parametrize("version,left,right", [
    ("1.2.1", "^1.2.0", "1.2.0"),
    ("1.3.0", ">=1.2.0 <1.3.0", "^1.2.0"),
    ("0.2.0", "0.2.0", "^0.1.0"),
])
def test_native_solver_rejects_a_conflicting_parent(runtime, version, left, right):
    with pytest.raises(ValueError, match="^pub_resolution_failed$"):
        _diamond(runtime, version, left, right)


def test_native_sdk_must_satisfy_the_transitive_requirement(runtime):
    with pytest.raises(ValueError, match="^pub_sdk_constraint$"):
        _diamond(runtime, "1.2.3", "^1.0.0", "^1.0.0", ">=3.99.0 <4.0.0")


def test_native_graph_cannot_drop_an_unreferenced_package(runtime):
    with pytest.raises(ValueError, match="^pub_resolver_output$"):
        pub_resolver.verify(runtime, _root({"selected": "1.0.0"}), [_package("selected"), _package("extra")])


def test_native_environment_is_separate_from_user_cache_and_workspace(runtime, tmp_path, monkeypatch):
    for variable in ("PUB_CACHE", "DART_SDK", "HOME", "USERPROFILE", "APPDATA"):
        monkeypatch.setenv(variable, str(tmp_path / "fake-cache"))
    monkeypatch.setenv("PUB_HOSTED_URL", "http://127.0.0.1:1/")
    monkeypatch.setenv("DART_VM_OPTIONS", "--invalid-test-option")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pubspec.yaml").write_bytes(b"invalid fixture")
    assert _diamond(runtime, "1.2.1", "1.2.1", "^1.0.0") == "3.14.5"
    assert [item.name for item in tmp_path.iterdir()] == ["pubspec.yaml"]


def test_native_cache_covers_a_complete_chain(runtime):
    records = [_package(f"p{i}", deps={f"p{i-1}": "1.0.0"} if i else {}) for i in range(128)]
    assert pub_resolver.verify(runtime, _root({"p127": "^1.0.0"}), records) == "3.14.5"
