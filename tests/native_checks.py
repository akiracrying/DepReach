"""Record selected native pytest suites in a dedicated directory for one trusted job.

Only explicitly instrumented test runs write results. The summaries describe
the host running the controls, which can differ from the build target.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys

import pytest

from scripts.discovery import check_path, declaration_bytes


# Pin the number of cases so a partial selection cannot substitute for a suite.
# Mixed test files below contribute only their native controls.
SUITES = {
    "bun_image": 1, "cabal_native": 3, "cargo_native": 8, "composer_fix_native": 9,
    "composer_native": 4, "composer_osv": 1, "composer_resolver_native": 12, "conan_native": 8,
    "cpp_calls_native": 40,
    "dart_calls_native": 12, "dotnet_calls_native": 15, "elixir_calls_native": 23, "erlang_calls_native": 23,
    "fsharp_calls_native": 9, "gem_fix_native": 10, "gem_osv": 1, "gem_resolver_native": 14,
    "apk_native": 20,
    "wordpress_native": 17,
    "dpkg_native": 20,
    "gleam_native": 18, "gleam_calls_native": 20,
    "il_entry_native": 6, "vb_calls_native": 9,
    "go_calls_native": 14, "go_native": 1, "gradle_native": 5, "hex_native": 3, "julia_native": 3,
    "julia_calls_native": 25,
    "haskell_calls_native": 23,
    "ocaml_calls_native": 34,
    "deno_calls_native": 30,
    "deno_native": 16,
    "cocoapods_native": 19,
    "carton_native": 20,
    "luarocks_native": 22,
    "lua_calls_native": 6,
    "shards_native": 26,
    "zig_native": 18,
    "jvm_calls_native": 17, "jvm_clojure_native": 7, "jvm_gradle_native": 8, "jvm_languages_native": 14,
    "jvm_groovy_native": 20,
    "maven_restore": 2, "mix_native": 9, "native_exports": 2, "native_version_order": 2, "nuget_restore": 2,
    "opam_native": 2, "php_calls_native": 13, "pub_native": 10, "python_coverage_smoke": 2,
    "pub_resolver_native": 12, "pub_fix_native": 10,
    "yarn_resolver_native": 16, "yarn_fix_native": 10,
    "r_calls_native": 10, "r_bioc_native": 12, "rebar_native": 7, "renv_native": 2,
    "ruby_calls_native": 13, "ruby_inputs": 1,
    "rust_calls_native": 6, "swift_calls_native": 9, "swift_native": 7, "uv_smoke": 1, "vcpkg_native": 4,
}
_FOCUS = {
    "bun_image": {"test_native_bun_distinguishes_direct_and_transitive_packages"},
    "composer_osv": {"test_native_composer_numeric_ordering"},
    "gem_osv": {"test_native_rubygems_numeric_ordering"},
    "go_native": {"test_go_list_tracks_imports_with_unchanged_module_files"},
    "maven_restore": {"test_offline_maven_plugin_agrees_with_resolved_and_updated_trees"},
    "native_exports": {"test_maven_tree_from_an_offline_local_repository", "test_nuget_restore_from_an_offline_local_feed"},
    "nuget_restore": {"test_locked_restore_on_both_sides_with_an_isolated_local_feed"},
    "ruby_inputs": {"test_numeric_constraints_match_rubygems"},
}
_FILES = {f"tests/test_{key}.py": key for key in SUITES}
_OUTCOMES = ("passed", "failed", "skipped", "errors")
_ROOT = Path(__file__).resolve().parents[1]


def _suite(node):
    file, sep, test = node.partition("::")
    key = _FILES.get(file)
    name, _, params = test.partition("[")
    if not sep or not key or (key in _FOCUS and name not in _FOCUS[key]):
        return None
    if key == "rebar_native" and not params.startswith(("erl]", "erl-")):
        return None
    return key


def _header(key):
    source = _ROOT / "tests" / f"test_{key}.py"
    return {"schema": 1, "suite": key, "platform": sys.platform, "test_sha256": sha256(source.read_bytes()).hexdigest()}


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate native result field")
    return result


def _directory(path):
    if (not isinstance(path, Path) or ".." in path.parts or str(path).startswith(("\\", "//"))
            or any(":" in part for part in path.parts[1:])):
        raise ValueError("Expected a local native result directory")
    return path.absolute()


def _load(directory, results):
    folder = _directory(directory)
    check_path(folder)
    names = {f"{key}.json": key for key in SUITES}
    with os.scandir(folder) as entries:
        for entry in entries:
            key = names.pop(entry.name, None)
            if not key:
                raise ValueError("Unexpected native result file")
            path = folder / entry.name
            info = path.lstat()
            if info.st_nlink != 1 or not stat.S_ISREG(info.st_mode):
                raise ValueError("Expected a regular native result file")
            row = json.loads(declaration_bytes(path, 1024).decode("utf-8"), object_pairs_hook=_unique)
            header = _header(key)
            if (type(row) is not dict or row.keys() != header.keys() | set(_OUTCOMES)
                    or type(row["schema"]) is not int or any(row[k] != v for k, v in header.items())):
                raise ValueError("Native result does not match the test suite or host")
            counts = {k: row[k] for k in _OUTCOMES}
            if (any(type(n) is not int or n < 0 for n in counts.values())
                    or sum(counts.values()) != SUITES[key]):
                raise ValueError("Invalid native result counts")
            status = "failed" if counts["failed"] or counts["errors"] else (
                "incomplete" if counts["skipped"] else "passed")
            results[key] = dict(counts, platform=sys.platform, status=status)


def summarize(directory: Path | None, *, require_all: bool = False):
    """Read counts from this checkout. Only a trusted job can attest to execution."""
    results = {key: dict.fromkeys(_OUTCOMES, 0) | {"platform": None, "status": "missing"} for key in SUITES}
    if directory is not None:
        try:
            _load(directory, results)
        except (OSError, ValueError, RecursionError, OverflowError):
            raise ValueError("Invalid native test evidence") from None
    if require_all and any(row["status"] != "passed" for row in results.values()):
        raise ValueError("Native suites did not all pass")
    return results


def _outcome(phases):
    if ("error" in phases or phases.get("setup") == "failed" or phases.get("teardown") == "failed"):
        return "errors"
    if phases.get("call") == "failed":
        return "failed"
    if phases.get("teardown") != "passed":
        return "errors"
    if phases.get("setup") == "skipped" or phases.get("call") == "skipped":
        return "skipped"
    if phases.get("setup") == phases.get("call") == "passed":
        return "passed"
    return "errors"


class _Recorder:
    def __init__(self, path):
        self.path = path
        self.nodes = {}
        self.phases = defaultdict(dict)
        self.headers = {}

    def pytest_collection_finish(self, session):
        try:
            folder = _directory(self.path)
            check_path(folder, allow_missing=True)
            folder.mkdir(parents=True, exist_ok=True)
            previous = summarize(folder)
            for item in session.items:
                key = _suite(item.nodeid)
                if key:
                    if (item.nodeid in self.nodes or previous[key]["status"] != "missing"
                            or item.path != _ROOT / "tests" / f"test_{key}.py"):
                        raise ValueError
                    self.nodes[item.nodeid] = key
            counts = Counter(self.nodes.values())
            if not counts or any(n != SUITES[key] for key, n in counts.items()):
                raise ValueError
            self.headers = {key: _header(key) for key in counts}
        except (OSError, ValueError):
            raise pytest.UsageError("Select complete native suites and a fresh result location") from None

    def pytest_runtest_logreport(self, report):
        if report.nodeid in self.nodes:
            phases = self.phases[report.nodeid]
            if hasattr(report, "wasxfail") or report.when in phases:
                phases["error"] = "invalid"
            phases[report.when] = report.outcome

    def pytest_sessionfinish(self, session, exitstatus):
        if exitstatus not in (pytest.ExitCode.OK, pytest.ExitCode.TESTS_FAILED) or session.config.option.collectonly:
            return
        counts = defaultdict(Counter)
        for node, key in self.nodes.items():
            counts[key][_outcome(self.phases[node])] += 1
        try:
            for key, header in self.headers.items():
                if header != _header(key):
                    raise ValueError
                path = self.path / f"{key}.json"
                check_path(path.absolute(), allow_missing=True)
                result = header | {label: counts[key][label] for label in _OUTCOMES}
                with path.open("x", encoding="utf-8") as output:
                    json.dump(result, output, sort_keys=True)
                    output.write("\n")
        except (OSError, ValueError):
            raise pytest.UsageError("Could not save native results safely") from None


def pytest_addoption(parser):
    parser.addoption("--native-output", type=Path, help="Record native test outcomes for this host")


def pytest_configure(config):
    path = config.getoption("--native-output")
    if path is not None:
        config.pluginmanager.register(_Recorder(path))
