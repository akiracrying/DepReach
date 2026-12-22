"""Transport-only doubles. Never invoke an executable or consume a real uv cache."""
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import uv_resolver as resolver


_PRIVATE = "private-test-value"
_MANIFEST = (b'[project]\nname = "app"\nversion = "1.0"\nrequires-python = ">=3.11,<3.12"\n'
             b'dependencies = ["demo-pkg"]\n')
_LOCK = b'version = 1\n[[package]]\nname = "demo-pkg"\nversion = "1.2.0"\n'
_UPDATED = _LOCK.replace(b"1.2.0", b"1.2.1")


@pytest.fixture
def worker(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or real subprocess in resolver tests")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    for key in ("UV_INDEX", "UV_INDEX_URL", "UV_CONFIG_FILE", "UV_PROJECT", "UV_PYTHON", "UV_CACHE_DIR",
                "UV_INSECURE_HOST", "PIP_CONFIG_FILE", "PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV",
                "HTTP_PROXY", "HTTPS_PROXY", "NETRC", "GITHUB_TOKEN", "HOME", "PATH"):
        monkeypatch.setenv(key, _PRIVATE)
    binary = tmp_path / "trusted tools" / ("uv.exe" if os.name == "nt" else "uv")
    binary.parent.mkdir()
    binary.write_bytes(b"fixture executable")
    binary.chmod(0o755)
    cache = tmp_path / "trusted cache"
    (cache / "simple").mkdir(parents=True)
    (cache / "simple" / "entry").write_bytes(b"fixture")
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    originals = {"pyproject.toml": _MANIFEST, "uv.lock": _LOCK, "uv.toml": _PRIVATE.encode(),
                 "setup.py": b"raise AssertionError()", ".python-version": b"untrusted"}
    for name, content in originals.items():
        (checkout / name).write_bytes(content)
    monkeypatch.chdir(checkout)
    temp = tmp_path / "scratch space"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    calls = []

    def fake(command, **options):
        cwd = options["cwd"]
        calls.append((command, options))
        assert command[0] == str(binary) and command[1] == "lock"
        assert cwd.parent.parent == temp and not cwd.is_relative_to(checkout)
        assert {file.name for file in cwd.iterdir()} == {"pyproject.toml", "uv.lock"}
        assert (cwd / "pyproject.toml").read_bytes() == _MANIFEST
        assert options["shell"] is False and options["check"] is False
        assert all(options[key] == subprocess.DEVNULL for key in ("stdin", "stdout", "stderr"))
        assert 0 < options["timeout"] <= 120
        assert _PRIVATE not in repr(command) and _PRIVATE not in repr(options)
        env = options["env"]
        assert all(Path(env[k]).parent == cwd.parent for k in ("HOME", "USERPROFILE", "APPDATA",
                                                               "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                                                               "TMPDIR", "TMP", "TEMP", "PATH"))
        assert not list(Path(env["PATH"]).iterdir())
        assert not {"UV_CONFIG_FILE", "UV_INDEX", "NETRC", "PYTHONPATH", "VIRTUAL_ENV"} & env.keys()
        if os.name == "nt":
            assert env["SystemRoot"] == os.environ["SystemRoot"]
        code = state.effect(len(calls), cwd)
        return subprocess.CompletedProcess(command, code or 0, stdout=_PRIVATE, stderr=_PRIVATE)

    state = SimpleNamespace(binary=binary, cache=cache, checkout=checkout, temp=temp, calls=calls,
                            effect=lambda step, cwd: None)
    monkeypatch.setattr(subprocess, "run", fake)
    yield state
    assert {file.name: file.read_bytes() for file in checkout.iterdir()} == originals
    assert not list(temp.glob("depreach-uv-*"))
    assert not any(options["cwd"].parent.exists() for _, options in calls)


def _resolve(worker, **fields):
    args = dict(raw=_LOCK, manifest=_MANIFEST, name="demo-pkg", version="1.2.1",
                binary=worker.binary, cache=worker.cache)
    return resolver.resolve(**{**args, **fields})


def _reject(worker, expected, **fields):
    with pytest.raises(resolver.ResolverError) as error:
        _resolve(worker, **fields)
    assert error.value.reason == str(error.value) == expected


@pytest.mark.parametrize("changed", [True, False])
def test_exact_offline_command_sequence_in_private_workspace(worker, changed):
    result = _UPDATED if changed else _LOCK

    def update(step, cwd):
        lock = cwd / "uv.lock"
        assert lock.read_bytes() == (_LOCK if step <= 2 else result)
        if step == 2:
            (worker.cache / ".lock").write_bytes(b"ordinary uv cache stamp")
            staged = cwd / "updated"
            staged.write_bytes(result)
            staged.replace(lock)

    worker.effect = update
    assert _resolve(worker) == result
    expected = ["--offline", "--no-build", "--no-python-downloads", "--no-config", "--no-sources",
                "--python", sys.executable, "--cache-dir", str(worker.cache)]
    assert [command for command, _ in worker.calls] == [
        [str(worker.binary), "lock", *phase, *expected]
        for phase in (["--check"], ["--upgrade-package", "demo-pkg==1.2.1"], ["--check"])
    ]
    assert len({options["cwd"] for _, options in worker.calls}) == 1
    times = [options["timeout"] for _, options in worker.calls]
    assert times == sorted(times, reverse=True)


@pytest.mark.parametrize("fields", [
    {"name": "--script"}, {"name": "demo==1"}, {"name": "demo[extra]"}, {"name": "Upper"},
    {"name": "a/b"}, {"name": "other @ https://example.invalid"}, {"name": "a" * 201}, {"name": []},
    {"version": "1.0 --help"}, {"version": "1.0\n"}, {"version": ">=1"}, {"version": "1.0rc1"},
    {"version": "1.0+build"}, {"version": "1.０"}, {"version": "1.00"}, {"version": None},
    {"raw": b""}, {"raw": bytearray(_LOCK)}, {"manifest": None}, {"manifest": b""},
])
def test_unbounded_or_ambiguous_arguments_rejected_before_launch(worker, fields):
    _reject(worker, "uv_invalid_input", **fields)
    assert not worker.calls


def test_input_limits_and_trusted_interpreter(worker, monkeypatch):
    with monkeypatch.context() as limited:
        limited.setattr(resolver, "_LIMIT", max(len(_LOCK), len(_MANIFEST)))
        assert _resolve(worker) == _LOCK
        for kind in ("raw", "manifest"):
            _reject(worker, "uv_invalid_input", **{kind: b"x" * (resolver._LIMIT + 1)})
    monkeypatch.setattr(sys, "executable", "python")
    _reject(worker, "uv_invalid_input")
    assert len(worker.calls) == 3


@pytest.mark.parametrize("issue", [
    "relative", "missing", "directory", "cmd", "BAT", "ps1", "dotdot", "reparse", "linked", "binary_replaced",
    "not_executable",
])
def test_binary_is_absolute_executable_and_stable(worker, issue, monkeypatch):
    binary = worker.binary
    if issue in {"cmd", "BAT", "ps1"}:
        binary = binary.with_suffix("." + issue)
        binary.write_bytes(b"script")
        binary.chmod(0o755)
    elif issue == "relative":
        binary = Path(binary.name)
    elif issue == "missing":
        binary = binary.with_name("missing.exe")
    elif issue == "directory":
        binary = binary.parent
    elif issue == "not_executable":
        monkeypatch.setattr(os, "access", lambda path, mode: False)
    elif issue == "dotdot":
        binary = binary.parent / ".." / binary.parent.name / binary.name
    elif issue == "binary_replaced":
        def replace(step, cwd):
            binary.write_bytes(b"replacement")
        worker.effect = replace
    else:
        _alter_stat(monkeypatch, binary, issue)
    _reject(worker, "uv_invalid_binary", binary=binary)
    assert len(worker.calls) == int(issue == "binary_replaced")


def _alter_stat(monkeypatch, target, issue):
    lstat = Path.lstat

    def synthetic(item):
        info = lstat(item)
        if item != target:
            return info
        return SimpleNamespace(st_mode=info.st_mode, st_nlink=2 if issue == "linked" else 1,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if issue == "reparse" else 0)

    monkeypatch.setattr(Path, "lstat", synthetic)


@pytest.mark.parametrize("issue", ["relative", "missing", "file", "reparse", "nested_link", "entries"])
def test_cache_requires_a_real_bounded_local_directory(worker, issue, monkeypatch):
    path = worker.cache
    if issue == "relative":
        path = Path(path.name)
    elif issue == "missing":
        path = path / "missing"
    elif issue == "file":
        path = path / "simple" / "entry"
    elif issue == "reparse":
        _alter_stat(monkeypatch, path, issue)
    elif issue == "nested_link":
        if os.name == "posix":
            (path / "simple" / "link").symlink_to(worker.checkout, target_is_directory=True)
        else:
            # Windows sandboxes may prohibit link creation.
            monkeypatch.setattr(resolver, "redirected", lambda info: stat.S_ISREG(info.st_mode)
                                and info.st_size == len(b"fixture"))
    else:
        monkeypatch.setattr(resolver, "_MAX_ENTRIES", 1)
    _reject(worker, "uv_invalid_cache", cache=path)
    assert not worker.calls


def test_cache_directory_cannot_be_substituted_between_passes(worker):
    def replace(step, cwd):
        worker.cache.rename(worker.cache.with_name("old"))
        worker.cache.mkdir()

    worker.effect = replace
    _reject(worker, "uv_invalid_cache")
    assert len(worker.calls) == 1


def test_cache_walk_shares_the_subprocess_budget(worker, monkeypatch):
    clock = iter((0, 5, 121))
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    _reject(worker, "uv_timeout")
    assert not worker.calls


@pytest.mark.parametrize("marker", [
    ".git", "pyproject.toml", "uv.toml", "uv.lock", ".venv", ".python-version", ".python-versions",
])
def test_ancestor_workspace_or_external_configuration_is_not_consulted(worker, marker):
    (worker.temp.parent / marker).write_bytes(_PRIVATE.encode())
    _reject(worker, "uv_unsafe_temp")
    assert not worker.calls


def test_rooted_scratch_space_cannot_point_at_the_checkout(worker, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(worker.checkout))
    _reject(worker, "uv_unsafe_temp")
    assert not worker.calls


@pytest.mark.parametrize("phase,code", [
    (1, "uv_check_before_failed"), (2, "uv_upgrade_failed"), (3, "uv_check_after_failed"),
])
def test_nonzero_exit_stops_at_failing_phase_and_never_exposes_logs(worker, phase, code):
    worker.effect = lambda step, cwd: 17 if step == phase else 0
    _reject(worker, code)
    assert len(worker.calls) == phase


@pytest.mark.parametrize("error,reason", [
    (subprocess.TimeoutExpired([_PRIVATE], 10, stderr=_PRIVATE), "uv_timeout"),
    (PermissionError(_PRIVATE), "uv_check_before_failed"),
    (subprocess.CalledProcessError(1, [_PRIVATE], stderr=_PRIVATE), "uv_check_before_failed"),
])
def test_runtime_failures_have_only_safe_fixed_codes(worker, error, reason):
    def fail(step, cwd):
        raise error

    worker.effect = fail
    _reject(worker, reason)
    assert len(worker.calls) == 1


def test_cumulative_deadline_covers_all_three_invocations(worker, monkeypatch):
    clock = SimpleNamespace(now=0)
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=lambda: clock.now))
    worker.effect = lambda step, cwd: setattr(clock, "now", clock.now + 65)
    _reject(worker, "uv_timeout")
    assert [opts["timeout"] for _, opts in worker.calls] == [120, 55]


@pytest.mark.parametrize("step", [1, 2, 3])
@pytest.mark.parametrize("issue", ["write", "replace", "linked", "reparse"])
def test_manifest_must_remain_the_original_file_at_each_step(worker, monkeypatch, step, issue):
    def tamper(index, cwd):
        if index != step:
            return
        path = cwd / "pyproject.toml"
        if issue == "write":
            path.write_bytes(b"[build-system]\n")
        elif issue == "replace":
            fresh = cwd / "other"
            fresh.write_bytes(_MANIFEST)
            fresh.replace(path)
        else:
            _alter_stat(monkeypatch, path, issue)

    worker.effect = tamper
    _reject(worker, "uv_manifest_changed")
    assert len(worker.calls) == step


@pytest.mark.parametrize("step", [1, 3])
def test_check_commands_cannot_write_the_lock(worker, step):
    def tamper(index, cwd):
        if index == step:
            (cwd / "uv.lock").write_bytes(_UPDATED)

    worker.effect = tamper
    _reject(worker, "uv_lock_changed")
    assert len(worker.calls) == step


@pytest.mark.parametrize("issue", ["missing", "empty", "large", "directory", "extra", "linked", "reparse"])
def test_only_a_bounded_ordinary_lock_can_reach_final_check(worker, monkeypatch, issue):
    monkeypatch.setattr(resolver, "_LIMIT", 1024)

    def tamper(step, cwd):
        if step != 2:
            return
        lock = cwd / "uv.lock"
        if issue == "missing":
            lock.unlink()
        elif issue == "empty":
            lock.write_bytes(b"")
        elif issue == "large":
            lock.write_bytes(b"x" * (resolver._LIMIT + 1))
        elif issue == "directory":
            lock.unlink()
            lock.mkdir()
        elif issue == "extra":
            (cwd / "uv.toml").write_bytes(_PRIVATE.encode())
        elif os.name == "posix":
            lock.unlink()
            if issue == "reparse":
                lock.symlink_to(worker.checkout / "uv.lock")
            else:
                os.link(worker.checkout / "uv.lock", lock)
        else:
            _alter_stat(monkeypatch, lock, issue)

    worker.effect = tamper
    _reject(worker, "uv_invalid_output")
    assert len(worker.calls) == 2
