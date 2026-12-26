"""Exercise the standalone Go checker with invented packages and offline file proxies."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from scripts import checked_go
from tests.test_ci import read, write
from tests.test_ci_go_fix import _inputs, _sha, case as case
from tests.test_go_native import _fixture


_GO = Path(os.environ.get("DEPREACH_GO_SMOKE_BINARY", ""))
_CHECKER = Path(__file__).resolve().parents[1] / "scripts/check_go.go"
_ROOT = "example.org/app"
_LOG = "private-synthetic-test-log"


@pytest.fixture
def proxies(case, tmp_path):
    output = tmp_path / "report"
    output.mkdir()
    target = tmp_path / "staging"
    changes = [(case.root / name, old, new)
               for name, old, new in zip(("go.mod", "go.sum"), case.before, case.after)]
    proof = checked_go.prepare(case.root, changes, target, proxy=case.proxy,
                               receipts=case.downloads, output=output)
    assert proof["status"] == "prepared", proof
    return target


def test_inputs_bind_both_files_and_only_selected_versions(case, proxies):
    for side, version in (("before", "v1.2.3"), ("after", "v1.2.4")):
        mod, sums = getattr(case, side)
        assert read(proxies / side / "expected.json") == {
            "module": _ROOT, "requires": {"example.org/bridge": "v1.0.0", "example.org/leaf": version},
            "mod_sha256": _sha(mod), "sum_sha256": _sha(sums),
        }
        # The parent's previous minimum can supply a .mod, never a second zip.
        versions = proxies / side / "example.org/leaf/@v"
        assert [p.name for p in versions.glob("*.zip")] == [version + ".zip"]
        assert (versions / "v1.2.3.mod").is_file()
    assert _inputs(case.root) == case.before


@pytest.fixture(scope="module")
def compiled(tmp_path_factory):
    if sys.platform != "linux" or not _GO.is_absolute():
        pytest.skip("requires a provisioned DEPREACH_GO_SMOKE_BINARY on Linux")
    build = tmp_path_factory.mktemp("trusted-go")
    _, env = _fixture(build)
    env.update(PATH=str(_GO.parent), GOMAXPROCS="2")
    assert shutil.which("go", path=env["PATH"]) == str(_GO)
    source, binary = build / "run.go", build / "verify"
    source.write_bytes(_CHECKER.read_bytes())
    subprocess.run([_GO, "build", "-buildvcs=false", "-o", binary, source], cwd=build, timeout=180,
                   env={**env, "GO111MODULE": "off"}, stdin=subprocess.DEVNULL, check=True)
    return binary, env


def _exercise(compiled, app, proxy, *, passed):
    binary, env = compiled
    tmp = app / ".tmp"
    tmp.mkdir(exist_ok=True)
    # Share compiled objects but resolve each graph from a fresh module cache.
    modules = app.parent / "fresh-modules"
    modules.mkdir()
    env = {**env, "GOPROXY": proxy.as_uri(), "GOMODCACHE": str(modules), "GOTMPDIR": str(tmp)}
    result = subprocess.run([binary], cwd=app, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=180)
    assert result.stderr == b""
    if not passed:
        assert result.returncode == 1 and result.stdout == b""
        return
    assert result.returncode == 0
    assert result.stdout.count(b"\n") == 1 and result.stdout.endswith(b"\n")
    assert _LOG.encode() not in result.stdout and str(app).encode() not in result.stdout
    return json.loads(result.stdout)


def _digest(*pairs):
    return {"tests": len(pairs), "suite_sha256": _sha(json.dumps(sorted(pairs), separators=(",", ":")).encode())}


def _test(app, body="", imports=""):
    (app / "app_test.go").write_text(
        f'package app\nimport "testing"\n{imports}\nfunc TestContract(t *testing.T) {{\n'
        f't.Log("{_LOG}")\n{body}\n}}\n', encoding="utf-8")


@pytest.mark.parametrize("side", ["before", "after"])
def test_verify_selected_graph_and_sorted_package_qualified_suite(compiled, case, proxies, side):
    app = case.root
    mod, sums = getattr(case, side)
    (app / "go.mod").write_bytes(mod)
    (app / "go.sum").write_bytes(sums)
    _test(app, 't.Run("nested", func(t *testing.T) { t.Parallel() })')
    other = app / "other"
    other.mkdir()
    _test(other)
    # A library package with no test files is different from a skipped test.
    library = app / "library"
    library.mkdir()
    (library / "public.go").write_bytes(b"package library\n")
    result = _exercise(compiled, app, proxies / side, passed=True)
    assert result == _digest((_ROOT, "TestContract"), (_ROOT, "TestContract/nested"),
                             (_ROOT + "/other", "TestContract"))
    assert _inputs(app) == (mod, sums)


def test_same_count_different_subtests_produce_distinct_digests(compiled, case, proxies, tmp_path):
    results = []
    for subtest in ("one", "two"):
        app = tmp_path / subtest / "work"
        shutil.copytree(case.root, app)
        _test(app, f't.Run("{subtest}", func(t *testing.T) {{}})')
        results.append(_exercise(compiled, app, proxies / "before", passed=True))
    assert results[0]["tests"] == results[1]["tests"] == 2
    assert results[0]["suite_sha256"] != results[1]["suite_sha256"]


@pytest.mark.parametrize("change", ["module", "indirect", "extra", "missing", "go.mod", "go.sum"])
def test_unexpected_selection_or_stale_files_stop_before_project_tests(compiled, case, proxies, change):
    app, proxy = case.root, proxies / "before"
    _test(app, 'if err := os.WriteFile("visited", []byte("yes"), 0600); err != nil { t.Fatal(err) }',
          'import "os"')
    path = proxy / "expected.json"
    expected = read(path)
    if change == "module":
        expected["module"] = "example.org/unrelated"
    elif change == "indirect":
        expected["requires"]["example.org/leaf"] = "v1.2.4"
    elif change == "extra":
        expected["requires"]["example.org/unused"] = "v1.0.0"
    elif change == "missing":
        del expected["requires"]["example.org/bridge"]
    else:
        # Valid Go syntax and unchanged selected versions, but wrong bytes.
        (app / change).write_bytes((app / change).read_bytes() + b"\n")
    write(path, expected)
    _exercise(compiled, app, proxy, passed=False)
    assert not (app / "visited").exists()


@pytest.mark.parametrize("filename", ["go.mod", "go.sum"])
def test_mutation_by_otherwise_passing_test_blocks_completion(compiled, case, proxies, filename):
    _test(case.root, f'if err := os.WriteFile("{filename}", []byte("changed"), 0600); err != nil {{ t.Fatal(err) }}',
          'import "os"')
    _exercise(compiled, case.root, proxies / "before", passed=False)
    assert (case.root / filename).read_bytes() == b"changed"


@pytest.mark.parametrize("body", [
    't.Fatal("failed")', 't.Skip("skip")',
    't.Run("child", func(t *testing.T) { t.SkipNow() })',
    't.Run("child", func(t *testing.T) { t.Fail() })',
])
def test_failure_or_skipped_test_fails_even_with_other_passing_tests(compiled, case, proxies, body):
    _test(case.root, body)
    (case.root / "other_test.go").write_bytes(b'package app\nimport "testing"\nfunc TestOther(t *testing.T) {}\n')
    _exercise(compiled, case.root, proxies / "before", passed=False)


def test_absent_tests_are_not_success(compiled, case, proxies):
    _exercise(compiled, case.root, proxies / "before", passed=False)


def test_testmain_not_running_the_suite_is_not_success(compiled, case, proxies):
    _test(case.root)
    (case.root / "main_test.go").write_bytes(b'package app\nimport "testing"\nfunc TestMain(m *testing.M) {}\n')
    _exercise(compiled, case.root, proxies / "before", passed=False)


def test_checker_bounds_logs_from_passing_tests(compiled, case, proxies):
    _test(case.root, 'for i := 0; i < 9000; i++ { t.Log(strings.Repeat("x", 1024)) }', 'import "strings"')
    _exercise(compiled, case.root, proxies / "before", passed=False)
