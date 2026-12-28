"""Reconfirm approved inputs after planning, before publishing any call evidence."""
import os
from pathlib import Path

import pytest

from scripts import ci
from scripts.build_calls import Inputs
from tests.test_ci import read
from tests.test_ci_jvm_calls import project
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_FILES = {
    "go": ("inventory/go-deps.json", "calls.json"),
    "jvm": ("inventory/maven-deps.json", "jars/entry.jar", "jars/lib.jar"),
    "dotnet": ("inventory/project.assets.json", "private-capture.json"),
    "php": ("inventory/composer.json", "inventory/composer.lock", "sources/*.php"),
    "ruby": ("inventory/Gemfile.lock", "sources/*.rb"),
    "elixir": ("source/mix.exs", "source/mix.lock", "build.json", "modules/Elixir.Sample.Codec.beam"),
    "gleam": ("inventory/gleam.toml", "inventory/manifest.toml", "approval.json", "modules/codec@decoder.beam"),
    "deno": ("inventory/deno.lock", "build.json", "sources.json"),
    "lua": ("inventory/luarocks.lock", "approval.json", "catalog.json", "sources.json"),
}


def _arguments(root, language):
    if language == "lua":
        from tests.lua_calls_example import build
        return [*build(root).args, "-o", str(root / "out")]
    if language == "deno":
        pytest.importorskip("tree_sitter_javascript")
        pytest.importorskip("tree_sitter_typescript")
        from tests.deno_calls_example import build
        return [*build(root).args, "-o", str(root / "out")]
    if language == "go":
        from tests.test_ci_go_calls import _fixture, _save
        return _save(root, *_fixture())
    if language == "dotnet":
        from tests.test_ci_dotnet_calls import _fixture, _prepare
        return _prepare(root, *_fixture())
    if language == "php":
        from tests.test_ci_php_calls import _prepare
        return _prepare(root)
    if language == "ruby":
        from tests.test_ci_ruby_calls import _args
        return _args(root)
    if language == "gleam":
        from tests.gleam_calls_example import prepare
        return prepare(root)
    assert language == "elixir"
    from tests.test_ci_elixir_calls import _prepare
    return _prepare(root)


def _edit_one_byte(path, monkeypatch):
    # A same-size edit can preserve the creation time on Windows. Model that
    # metadata collision on filesystems where ctime always changes on write.
    identity = Inputs._identity
    original = identity(path)
    stamp = path.stat()
    before = path.read_bytes()
    path.write_bytes(bytes([before[0] ^ 1]) + before[1:])
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    after = path.stat()
    assert after.st_size == stamp.st_size and after.st_mtime_ns == stamp.st_mtime_ns
    assert path.read_bytes() != before
    monkeypatch.setattr(Inputs, "_identity", staticmethod(lambda p: original if p == path else identity(p)))


@pytest.mark.parametrize("language,change", [
    pytest.param(language, change, id=f"{language}-{change or 'unchanged'}")
    for language, files in _FILES.items() for change in (None, "review.json", *files)
])
def test_call_review_rechecks_approved_bytes_before_publication(tmp_path, request, monkeypatch, language, change):
    original = ci.write_json
    plans, publications = [], []

    def observe(path, data):
        original(path, data)
        if path.name == "findings.json" and data:
            publications.append(path)
        if path.name == "open-risks.json":
            if change:
                _edit_one_byte(min(tmp_path.glob(change)), monkeypatch)
            # Only count a completed edit. CI converts hook exceptions to scan errors.
            plans.append((len(data), len(publications)))

    monkeypatch.setattr(ci, "write_json", observe)
    expected = 4 if change else 1
    if language == "jvm":
        # The Maven fixture authors a classpath and substitutes only the class reader.
        *_, extras, run = request.getfixturevalue("project")
        extras.extend(["--fail-on", "any"])
        run(expected)
        out = tmp_path / "result"
    else:
        args = _arguments(tmp_path, language)
        out = Path(args[-1])
        if "--fail-on" not in args:
            args.extend(["--fail-on", "any"])
        assert ci.main(args) == expected

    assert plans == [(1, 0)]
    summary = read(out / "summary.json")
    assert summary["exit_code"] == expected
    if change:
        assert not publications and summary["errors"] and summary["findings"] == 0
        assert all(not read(path) for path in out.rglob("findings.json"))
        assert all(not run["results"] for path in out.rglob("results.sarif") for run in read(path)["runs"])
        assert all(p["status"] != "scanned" for p in summary["projects"])
    else:
        row, = read(out / "findings.json")
        assert read(out / "project-0001/findings.json") == [row]
        assert summary["policy"]["triggered"] and not summary["errors"]
        evidence = row[language + "_call_evidence"]
        assert evidence["status"] == "reachable" and evidence["runtime_proven"] is False
