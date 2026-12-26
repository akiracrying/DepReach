"""Selecting a read-only service set must never grant a draft profile."""
import os
from pathlib import Path
import stat

import pytest

from scripts import ci_components
from scripts.ci_components import detect_components, select_components
from tests.test_ci_profile import _file, _npm, _python
from tests.test_mixed_components import _GO, _MAVEN, _MOD, _POM, offline as offline
from tests.test_mixed_locks import services


_NONE = ({}, {}, "unsupported_project")


def _pair(root):
    _file(root, "apps/java/pom.xml", _POM)
    _file(root, "apps/go/go.mod", _MOD)
    return {"apps/go": "go.mod", "apps/java": "pom.xml"}


def test_read_only_selection_requires_a_literal_opt_in(tmp_path, monkeypatch):
    expected = _pair(tmp_path)
    _file(tmp_path, ".github/workflows/go.mod", "outside discovery")
    monkeypatch.setattr(ci_components.ci_profile, "detect_profile", lambda *_: pytest.fail("unexpected profile"))
    assert select_components(tmp_path) == _NONE
    for disabled in (False, None, "true", 1):
        assert select_components(tmp_path, include_read_only=disabled) == _NONE
    assert select_components(tmp_path, include_read_only=True) == ({}, expected, "read_only_components")
    assert detect_components(tmp_path) == ({}, "unsupported_project")


def test_one_service_cannot_opt_in_even_with_a_companion(tmp_path):
    assert select_components(tmp_path, include_read_only=True) == _NONE
    _file(tmp_path, "go/go.mod", _MOD)
    _file(tmp_path, "go/go.sum", "opaque")
    assert select_components(tmp_path, include_read_only=True) == _NONE
    _file(tmp_path, "other/go.mod", _MOD)
    assert select_components(tmp_path, include_read_only=True) == (
        {}, {"go": "go.mod", "other": "go.mod"}, "read_only_components")


def test_all_eight_supported_inventories_are_checked_in_stable_order(tmp_path, monkeypatch):
    expected = services(tmp_path) | _pair(tmp_path)
    _file(tmp_path, "exports/maven/maven-deps.json", _MAVEN)
    _file(tmp_path, "exports/go/go-deps.json", _GO)
    expected.update({"exports/maven": "maven-deps.json", "exports/go": "go-deps.json"})
    drafts, scans, reason = select_components(tmp_path, include_read_only=True)
    assert not drafts and reason == "read_only_components"
    assert list(scans.items()) == sorted(expected.items())
    _file(tmp_path, "extra/go.mod", _MOD)
    monkeypatch.setattr(ci_components, "load_inventory", lambda *a, **k: pytest.fail("over limit"))
    assert select_components(tmp_path, include_read_only=True) == ({}, {}, "component_limit")


@pytest.mark.parametrize("extra,body", [
    ("go.mod", _MOD), ("apps/go/sub/pom.xml", _POM), ("apps/java/go.mod", _MOD),
    ("apps/broken/pom.xml", "<project/>"), ("apps/broken/Cargo.lock", "invalid"),
    ("apps/broken/go.mod", _MOD + "replace example.org/lib => ../go\n"),
    ("apps/broken/maven-deps.json", "{}"), ("apps/broken/go-deps.json", "[]"),
    ("apps/unknown/package.json", "{}"), ("apps/unknown/private.lock", "unknown"),
    ("go.work", "go 1.22\n"), ("apps/.mvn/maven.config", "opaque"),
    ("apps/.cargo/config.toml", "opaque"), ("apps/other/GO-DEPS.JSON", _GO),
    ("apps/unsafe.name/go.mod", _MOD), ("a/b/c/d/e/go.mod", _MOD),
])
def test_ambiguous_or_incomplete_layout_never_returns_a_subset(tmp_path, extra, body):
    _pair(tmp_path)
    _file(tmp_path, extra, body)
    assert select_components(tmp_path, include_read_only=True)[:2] == ({}, {})


def test_case_ambiguous_ancestors_refuse_the_set_even_on_windows(tmp_path, monkeypatch):
    files = [tmp_path / "apps/go/go.mod", tmp_path / "Apps/java/pom.xml"]
    monkeypatch.setattr(ci_components, "discover", lambda *a, **k: (files, []))
    assert select_components(tmp_path, include_read_only=True) == ({}, {}, "ambiguous_component_path")


@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_linked_inputs_are_rejected_before_inventory_reads(tmp_path, monkeypatch, link):
    _pair(tmp_path)
    original = Path.lstat

    def linked(path):
        info = original(path)
        if path != tmp_path / "apps/java/pom.xml":
            return info
        fields = list(info)
        if link == "symlink":
            fields[stat.ST_MODE] = stat.S_IFLNK
        else:
            fields[stat.ST_NLINK] = 2
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", linked)
    monkeypatch.setattr(ci_components, "load_inventory", lambda *a, **k: pytest.fail("unsafe input"))
    assert select_components(tmp_path, include_read_only=True)[:2] == ({}, {})


def test_opt_in_preserves_profiles_and_never_ignores_a_failing_checker(tmp_path):
    _python(tmp_path / "api")
    expected = ({"api": "unittest"}, {}, "component_profiles")
    assert select_components(tmp_path, include_read_only=True) == select_components(tmp_path) == expected
    scans = _pair(tmp_path)
    expected = ({"api": "unittest"}, scans, "mixed_component_profiles")
    assert select_components(tmp_path, include_read_only=True) == select_components(tmp_path) == expected
    _npm(tmp_path / "web", manifest={"scripts": {"test": "must-not-run"}})
    assert select_components(tmp_path, include_read_only=True) == ({}, {}, "unsupported_component")
