"""Root Go profile selection uses source and declaration data, never a project tool."""
import os
import stat
from pathlib import Path

import pytest

from scripts import action_autofix, go_profile, isolated_tests
from tests.test_action_autofix import _NONE, _blocked, _cli, _create
from tests.test_ci_go_fix import case as case, offline as offline
from tests.test_ci_profile import _file


_TEST = '''package app

import "testing"

func TestApp(t *testing.T) {
    t.Log("authored profile example")
}
'''
_EXPECTED = {"profile": "go", "reason": "go_module_tests", "image": isolated_tests.GO_IMAGE,
             "args": ["--autofix-profile", "go", "--github-draft", "--verify-image", isolated_tests.GO_IMAGE,
                      "--allow-go", "--verify-go"]}


def add_test(root):
    """Supply the Go checker fixture with a real, local test declaration."""
    path = root / "app_test.go"
    path.write_text(_TEST, encoding="utf-8")
    return path


def test_go_requires_the_explicit_option_and_dry_selection_does_not_pull(case, monkeypatch, capsys):
    root = case.root
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: pytest.fail("unexpected pull"))
    monkeypatch.setenv("ALLOW_GO", "true")
    assert action_autofix.select(root, go=True) == _NONE
    add_test(root)
    assert action_autofix.select(root, go=True) == _EXPECTED
    assert action_autofix.select(root, go="true") == _NONE
    assert action_autofix.select(root) == _NONE
    _cli(capsys, [str(root), "--allow-go"], _EXPECTED)
    _cli(capsys, [str(root), "--pull"], _NONE)
    _blocked(capsys, [str(root), "--allow-go", "--pull"])
    _blocked(capsys, [str(root), "--allow-go", "--allow-go"])


@pytest.mark.parametrize("profile", ["unittest", "pytest", "npm", "pnpm"])
def test_go_permission_cannot_be_reused_for_another_ecosystem(tmp_path, profile, monkeypatch, capsys):
    _create(tmp_path, profile)
    assert action_autofix.select(tmp_path)["profile"] == profile
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: pytest.fail("unexpected pull"))
    assert action_autofix.select(tmp_path, go=True) == _NONE
    _cli(capsys, [str(tmp_path), "--pull", "--allow-go"], _NONE)


def test_only_the_pinned_image_is_pulled_with_a_private_home(case, tmp_path, monkeypatch, capsys):
    add_test(case.root)
    work = tmp_path / "trusted"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("CHECK_IMAGE", "untrusted")
    calls = []

    def invoke(cmd, private, timeout):
        assert private.parent == work and not list(private.iterdir())
        assert cmd == ["trusted", "pull", isolated_tests.GO_IMAGE] and timeout == 120
        calls.append(private)
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda root: "trusted" if root == case.root else pytest.fail())
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    _cli(capsys, [str(case.root), "--pull", "--allow-go"], _EXPECTED)
    private, = calls
    assert not private.exists()
    monkeypatch.setattr(isolated_tests, "_invoke", lambda *_: 1)
    _blocked(capsys, [str(case.root), "--pull", "--allow-go"])


def test_nested_packages_helper_files_and_workflows_do_not_conflict(case):
    _file(case.root, "pkg/detail/fixture_test.go", "package detail\n")
    _file(case.root, "pkg/detail/unit_linux_amd64_test.go", _TEST.replace("package app", "package detail_test")
          .replace('import "testing"', 'import (\n    "testing"\n)'))
    _file(case.root, ".github/workflows/check.yml", "name: example\n")
    _file(case.root, ".github/workflows/go.mod", "not a project")
    assert go_profile.supported(case.root)
    assert not go_profile.supported(case.root.parent)


@pytest.mark.parametrize("filename", [
    "go.work", "go.work.sum", "vendor/modules.txt", "pkg/vendor/helper.go", "nested/go.mod", "other/go.sum",
    "nested/Go.MOD", ".goenv", "go.env", ".go-version", ".npmrc", ".gitmodules", "go-deps.json",
    "go-tools.lock", "api/requirements.txt", "api/package-lock.json", "other/Cargo.lock", "services/App.csproj",
])
def test_mixed_or_configured_builds_abstain(case, filename):
    add_test(case.root)
    _file(case.root, filename, "private-untrusted-value")
    assert action_autofix.select(case.root, go=True) == _NONE


def test_enclosing_workspace_is_also_rejected(case):
    add_test(case.root)
    _file(case.root.parent, "go.work", "go 1.22\n")
    assert not go_profile.supported(case.root)


@pytest.mark.parametrize("edit", [
    lambda mod: mod + b"replace example.org/bridge => ./private\n",
    lambda mod: mod + b"toolchain go1.27.0\n",
    lambda mod: mod.replace(b"1.22.0", b"1.99.0"),
    lambda mod: mod.replace(b"bridge v1.0.0", b"bridge v1.0.0 // indirect"),
    lambda mod: mod.replace(b"leaf v1.2.3", b"leaf v1.2.4"),
    lambda mod: mod.replace(b"leaf v1.2.3", b"leaf v1.2.3-rc.1"),
    lambda mod: b"module example.org/app\n\ngo 1.22.0\n",
    lambda mod: mod + b"//" + b"x" * (256 * 1024),
])
def test_unsupported_mod_or_missing_current_version(case, edit):
    add_test(case.root)
    (case.root / "go.mod").write_bytes(edit(case.before[0]))
    assert not go_profile.supported(case.root)


@pytest.mark.parametrize("line", [0, 1, 2, 3])
def test_both_current_checksums_required_for_direct_and_indirect_modules(case, line):
    add_test(case.root)
    lines = case.after[1].splitlines(keepends=True)
    path = case.root / "go.sum"
    path.write_bytes(b"".join(lines))
    assert go_profile.supported(case.root)
    lines.pop(line)
    path.write_bytes(b"".join(lines))
    assert not go_profile.supported(case.root)
    path.write_bytes(case.before[1].replace(b"h1:", b"h2:", 1))
    assert not go_profile.supported(case.root)


@pytest.mark.parametrize("source", [
    _TEST.replace("TestApp", "Testapp"), _TEST.replace("TestApp", "ExampleApp"),
    _TEST.replace("func Test", "// func Test"), "/*\n" + _TEST + "\n*/",
    "package app\nconst example = `\n" + _TEST + "\n`\n",
    _TEST.replace("t.Log", "t.Skip"), _TEST.replace("*testing.T", "*testing.M"),
    _TEST.replace("func TestApp", "func (demo) TestApp"), _TEST.replace('import "testing"', ""),
    "//go:build special\n\n" + _TEST, "package app\n", _TEST.rstrip("}\n"), _TEST + " " * (256 * 1024),
])
def test_comments_literals_and_non_tests_cannot_select_a_runner(case, source):
    _file(case.root, "app_test.go", source)
    assert not go_profile.supported(case.root)


@pytest.mark.parametrize("path", [
    "_demo_test.go", ".demo_test.go", "pkg/testdata/demo_test.go", "_pkg/demo_test.go",
    "demo_windows_test.go", "demo_darwin_amd64_test.go", "demo_linux_arm64_test.go",
    "reports/demo_test.go", "private/demo.go", "demo_test.go.bak", ".github/workflows/demo_test.go",
])
def test_worker_invisible_tests_do_not_count(case, path):
    _file(case.root, path, _TEST)
    assert not go_profile.supported(case.root)


@pytest.mark.parametrize("filename", ["go.mod", "go.sum", "app.go", "app_test.go"])
@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_linked_inputs_are_not_read(case, monkeypatch, filename, link):
    add_test(case.root)
    original = Path.lstat

    def linked(path):
        info = original(path)
        if path != case.root / filename:
            return info
        fields = list(info)
        if link == "symlink":
            fields[stat.ST_MODE] = stat.S_IFLNK
        else:
            fields[stat.ST_NLINK] = 2
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", linked)
    assert not go_profile.supported(case.root)
