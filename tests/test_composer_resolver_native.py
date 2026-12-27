"""Run a separately provisioned Composer PHAR only on authored dependency metadata."""
import os
from pathlib import Path

import pytest

from scripts import composer_resolver


_PHP = Path(os.environ.get("DEPREACH_PHP_SMOKE_BINARY", ""))
_PHAR = Path(os.environ.get("DEPREACH_COMPOSER_PHAR", ""))
pytestmark = pytest.mark.skipif(not (_PHP.is_absolute() and _PHAR.is_absolute()),
                                reason="requires explicitly provisioned PHP and Composer 2.11.4")


def _trial(version, constraint="^1.0", *, scope="runtime"):
    root = {"require": {"example/first": "^1"}, "require-dev": {"example/test": "2.*"}}
    records = [
        {"name": "example/first", "version": "1.1.1", "scope": "runtime",
         "require": {"example/leaf": "~1.2.0"}},
        {"name": "example/test", "version": "2.0.0", "scope": "dev",
         "require": {"example/leaf": constraint}},
        {"name": "example/leaf", "version": version, "scope": scope, "require": {}},
    ]
    return composer_resolver.verify(_PHP, _PHAR, root, records)


@pytest.mark.parametrize("version,constraint", [
    ("1.2.3", "1.2.3"), ("1.2.4", "1.2.*"), ("1.2.4", "v1.2.4"),
    ("1.2.4", "*"), ("1.2.4", "^1.2.4"), ("1.2.4", "~1.2"),
])
def test_native_matches_selected_shared_dependency(tmp_path, monkeypatch, version, constraint):
    # A poisoned surrounding project or inherited configuration must have
    # no effect on a fresh package-only repository.
    marker = tmp_path / "composer.json"
    marker.write_bytes(b"invalid JSON")
    monkeypatch.chdir(tmp_path)
    for name in ("COMPOSER", "COMPOSER_AUTH", "COMPOSER_HOME", "PHPRC", "PHP_INI_SCAN_DIR"):
        monkeypatch.setenv(name, str(marker))
    assert _trial(version, constraint) is None
    assert marker.read_bytes() == b"invalid JSON" and not (tmp_path / "composer.lock").exists()


@pytest.mark.parametrize("version,constraint", [("1.2.4", "1.2.3"), ("1.3.0", "^1.0")])
def test_native_rejects_conflict_with_any_parent(version, constraint):
    with pytest.raises(ValueError, match="^composer_resolution_failed$"):
        _trial(version, constraint)


def test_native_detects_omitted_or_misclassified_runtime_dependency():
    with pytest.raises(ValueError, match="^composer_resolver_output$"):
        _trial("1.2.4", scope="dev")


@pytest.mark.parametrize("dev", [True, False])
def test_native_handles_single_scope_only(dev):
    root = {"require": {}, "require-dev": {}}
    root["require-dev" if dev else "require"]["example/single"] = "^0.1"
    package = {"name": "example/single", "version": "0.1.2", "require": {}, "scope": "dev" if dev else "runtime"}
    assert composer_resolver.verify(_PHP, _PHAR, root, [package]) is None


def test_native_reproduces_maximum_closed_graph():
    root = {"require": {"example/p127": "^1"}, "require-dev": {}}
    records = [
        {"name": f"example/p{i}", "version": "1.0.1", "scope": "runtime",
         "require": {f"example/p{j}": "~1.0" for j in range(i)}}
        for i in range(128)
    ]
    assert composer_resolver.verify(_PHP, _PHAR, root, records) is None
