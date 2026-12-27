"""Use the trusted RubyGems resolver only with synthetic, in-memory requirement records."""
import os
from pathlib import Path
import re

import pytest

from scripts import gem_resolver


_RUBY = Path(os.environ.get("DEPREACH_RUBY_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _RUBY.is_absolute(), reason="requires explicitly provisioned Ruby with RubyGems")


def _gem(name, version, require=None, **options):
    return {"name": name, "version": version, "require": require or {}, "ruby": ">= 0", "rubygems": ">= 0", **options}


def _trial(version, constraint="~> 1.2", **options):
    records = [_gem("left", "1.0.0", {"leaf": "~> 1.2.0"}), _gem("right", "1.0.0", {"leaf": constraint}),
               _gem("leaf", version, **options)]
    return gem_resolver.verify(_RUBY, {"left": "~> 1.0", "right": "1.0"}, records)


@pytest.mark.parametrize("version,constraint", [
    ("1.2.0", "1.2"), ("1.2.1", ">= 1.2, < 1.3"), ("1.2.10", "> 1.2.9"),
    ("1.2.1", "!= 1.2.0, ~> 1.2.0"), ("1.2.9", "<= 1.2.9"),
])
def test_resolve_all_diamond_requirements(version, constraint):
    ruby, rubygems = _trial(version, constraint)
    assert re.fullmatch(r"\d+\.\d+\.\d+", ruby)
    assert re.fullmatch(r"\d+(?:\.\d+){1,3}", rubygems)


@pytest.mark.parametrize("version,constraint", [
    ("1.2.1", "= 1.2"), ("1.2.1", "!= 1.2.1"), ("1.2.0", "> 1.2"), ("1.3.0", "~> 1.2"),
])
def test_native_solver_refuses_one_conflicting_parent(version, constraint):
    with pytest.raises(ValueError, match="^gem_resolution_failed$"):
        _trial(version, constraint)


@pytest.mark.parametrize("runtime", ["ruby", "rubygems"])
def test_runtime_constraints_are_gates(runtime):
    with pytest.raises(ValueError, match="^gem_resolution_failed$"):
        _trial("1.2.1", **{runtime: ">= 999.0"})


def test_native_solution_cannot_drop_an_orphan():
    with pytest.raises(ValueError, match="^gem_resolver_output$"):
        gem_resolver.verify(_RUBY, {"root": "1.0"}, [_gem("root", "1.0.0"), _gem("extra", "2.0.0")])


def test_ambient_flags_paths_and_project_configuration_are_ignored(monkeypatch, tmp_path):
    for key in ("RUBYLIB", "RUBYGEMS_GEMDEPS", "BUNDLE_GEMFILE", "GEM_PATH", "GEM_HOME"):
        monkeypatch.setenv(key, str(tmp_path / "missing"))
    monkeypatch.setenv("RUBYOPT", "-rdepreach_missing_configuration")
    monkeypatch.chdir(tmp_path)
    assert _trial("1.2.1")
    assert not list(tmp_path.iterdir())


def test_large_selection_reproduces_every_release():
    chain = [_gem(f"pkg{i}", "1.0.0", {f"pkg{i-1}": "= 1.0.0"} if i else {}) for i in range(128)]
    assert gem_resolver.verify(_RUBY, {"pkg127": ">= 0"}, chain)
