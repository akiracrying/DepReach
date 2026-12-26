"""Synthetic, inert wheel bytes and process doubles only. Never install anything."""
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import offline_install as installer


_PRIVATE = "private-fixture-content"
_NAMES = {"depreach": "depreach-1.0-py3-none-any.whl",
          "some-dep": "Some_Dep-1.0-1-py2.py3-none-any.whl",
          "z-package": "z.package-1.0-cp311-abi3-win_amd64.whl"}
_PARSERS = ("tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript",
            "tree-sitter-php", "tree-sitter-ruby", "tree-sitter-rust")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _write(bundle, raw=None):
    data = raw if raw is not None else json.dumps(bundle.doc).encode()
    (bundle.root / "manifest.json").write_bytes(data)
    bundle.sha = _sha(data)


def _all_parsers(bundle, missing=None):
    del bundle.doc["node"]
    bundle.doc.update(schema_version=2, extras=["node", "php", "ruby", "rust"])
    for name in _PARSERS:
        if name != missing:
            raw = ("inert fixture for " + name).encode()
            filename = name.replace("-", "_") + "-1.0-py3-none-any.whl"
            (bundle.wheels / filename).write_bytes(raw)
            bundle.rows.append(dict(name=name, version="1.0", filename=filename, size=len(raw), sha256=_sha(raw)))
    bundle.rows.sort(key=lambda row: row["name"])
    _write(bundle)


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or external process allowed")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "VIRTUAL_ENV", "HOME", "PATH",
                "PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS",
                "PIP_REQUIREMENT", "PIP_TARGET", "PIP_CONSTRAINT", "HTTPS_PROXY", "NETRC"):
        monkeypatch.setenv(key, _PRIVATE)
    root = tmp_path / "offline bundle"
    wheels = root / "wheels"
    wheels.mkdir(parents=True)
    script = root / "install.py"
    script.write_bytes(b"# installer fixture\n")
    monkeypatch.setattr(installer, "__file__", str(script))
    rows = []
    for name, filename in _NAMES.items():
        raw = ("inert fixture for " + name).encode()
        (wheels / filename).write_bytes(raw)
        rows.append(dict(name=name, version="1.0", filename=filename, size=len(raw), sha256=_sha(raw)))
    doc = dict(schema_version=1, format="depreach.offline", platform=installer.platform_id(),
               node=False, installer_sha256=_sha(script.read_bytes()), wheels=rows)
    target = tmp_path / "installer # test" / "new venv"
    target.parent.mkdir()
    checkout = tmp_path / "project"
    checkout.mkdir()
    (checkout / "pip.conf").write_text(_PRIVATE)
    (checkout / "pip.py").write_text("raise AssertionError()")
    monkeypatch.chdir(checkout)
    calls = []

    def run(command, **opts):
        calls.append((command, opts))
        work = opts["cwd"]
        assert work.parent == target.parent and not work.is_relative_to(target)
        assert not work.is_relative_to(root) and not work.is_relative_to(checkout)
        assert opts["shell"] is False and opts["check"] is False and 0 < opts["timeout"] <= 300
        assert all(opts[key] == subprocess.DEVNULL for key in ("stdin", "stdout", "stderr"))
        assert _PRIVATE not in repr(command) and _PRIVATE not in repr(opts)
        env = opts["env"]
        assert env["PIP_CONFIG_FILE"] == os.devnull
        assert all(not key.startswith("PIP_") or key == "PIP_CONFIG_FILE" for key in env)
        assert not {"VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "NETRC", "HTTPS_PROXY"} & env.keys()
        assert all(Path(env[key]).parent == work for key in ("TMPDIR", "TMP", "TEMP", "HOME",
                                                             "USERPROFILE", "APPDATA", "PATH"))
        assert not list(Path(env["PATH"]).iterdir())
        assert Path(command[0]).is_absolute() and command[1] == "-I"
        python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if len(calls) == 1:
            assert command == [sys.executable, "-I", "-m", "venv", "--copies", str(target)]
            assert target.is_dir() and not list(target.iterdir())
            python.parent.mkdir()
            python.write_bytes(b"fixture interpreter")
        else:
            assert command[0] == str(python)
            assert {"--isolated", "--disable-pip-version-check", "--no-input"} <= set(command)
            if len(calls) == 2:
                assert command[2:4] == ["-m", "pip"]
                assert {"install", "--no-index", "--no-cache-dir", "--no-deps", "--only-binary=:all:",
                        "--require-hashes", "--force-reinstall", "--no-compile"} <= set(command)
                requirements = Path(command[command.index("-r") + 1])
                assert requirements.parent == work
                expected = []
                for row in rows:
                    copy = work / row["filename"]
                    assert not copy.samefile(wheels / row["filename"])
                    assert _sha(copy.read_bytes()) == row["sha256"]
                    expected.append(f"{row['name']} @ {copy.as_uri()} --hash=sha256:{row['sha256']}")
                assert requirements.read_text(encoding="ascii").splitlines() == expected
                assert all("%20" in line and "%23" in line for line in expected)
            else:
                assert len(calls) == 3 and command[-1] == "check"
                assert command[2:4] == ["-S", "-c"] and command[5] == str(target)
                assert "getsitepackages" in command[4] and "addsitedir" not in command[4]
                assert "run_module('pip'" in command[4]
        code = state.effect(len(calls), work, python)
        return subprocess.CompletedProcess(command, code or 0, stdout=_PRIVATE, stderr=_PRIVATE)

    monkeypatch.setattr(subprocess, "run", run)
    state = SimpleNamespace(root=root, wheels=wheels, script=script, doc=doc, rows=rows, calls=calls,
                            target=target, effect=lambda step, work, python: 0)
    _write(state)
    yield state
    assert not list(target.parent.glob("depreach-install-*"))
    assert (checkout / "pip.conf").read_text() == _PRIVATE


def _call(bundle, mode="--check", *args):
    return installer.main(["--sha256", bundle.sha, mode, *args])


def _blocked(bundle, capsys, reason=None):
    for mode in [("--check",), ("--venv", str(bundle.target))]:
        assert _call(bundle, *mode) == 1
        result = capsys.readouterr()
        assert not result.out and _PRIVATE not in result.err and str(bundle.root) not in result.err
        if reason is not None:
            assert result.err == reason + "\n"
        assert not bundle.target.exists() and not bundle.calls


@pytest.mark.parametrize("node", [True, False])
def test_check_reads_authenticated_bundle_without_installing(bundle, node, capsys):
    bundle.doc["node"] = node
    _write(bundle)
    before = {p: p.read_bytes() for p in bundle.root.rglob("*") if p.is_file()}
    assert _call(bundle) == 0 and not bundle.calls
    assert capsys.readouterr().out == "verified\n"
    assert not list(bundle.target.parent.iterdir())
    assert before == {p: p.read_bytes() for p in bundle.root.rglob("*") if p.is_file()}


def test_all_parsers_checks_and_installs_every_authenticated_wheel(bundle, capsys):
    _all_parsers(bundle)
    assert _call(bundle) == 0 and not bundle.calls
    assert capsys.readouterr() == ("verified\n", "")
    assert _call(bundle, "--venv", str(bundle.target)) == 0
    assert capsys.readouterr() == ("installed\n", "")
    assert len(bundle.calls) == 3


@pytest.mark.parametrize("missing", _PARSERS)
def test_all_parsers_requires_engine_and_each_grammar_even_with_matching_hashes(bundle, capsys, missing):
    _all_parsers(bundle, missing)
    _blocked(bundle, capsys, "missing_parser_wheel")


@pytest.mark.parametrize("change", [
    {"schema_version": 1}, {"schema_version": 2.0}, {"schema_version": 3}, {"node": True},
    {"node": False}, {"extras": None}, {"extras": True}, {"extras": {}}, {"extras": []},
    {"extras": "node,php,ruby,rust"}, {"extras": ["node", "php", "rust"]},
    {"extras": ["node", "php", "ruby", "rust", "dev"]}, {"extras": ["node", "php", "ruby", "ruby"]},
    {"extras": ["node", "ruby", "php", "rust"]}, {"extras": ["node", "php", "ruby", ["rust"]]},
])
def test_all_parsers_rejects_mixed_or_noncanonical_profiles(bundle, capsys, change):
    _all_parsers(bundle)
    bundle.doc.update(change)
    _write(bundle)
    _blocked(bundle, capsys, "invalid_manifest")


def test_install_checks_every_staged_wheel_in_an_isolated_new_venv(bundle, capsys):
    assert _call(bundle, "--venv", str(bundle.target)) == 0
    assert capsys.readouterr().out == "installed\n"
    assert len(bundle.calls) == 3 and bundle.target.is_dir()
    assert not bundle.calls[0][1]["cwd"].exists()
    assert _call(bundle, "--venv", str(bundle.target)) == 1
    assert capsys.readouterr().err == "destination_exists\n" and len(bundle.calls) == 3


@pytest.mark.parametrize("args", [
    (), ("--check",), ("--sha256", "H"), ("--sha256", "H", "--venv"),
    ("--sha256", "H", "--check", "--venv", _PRIVATE), ("--sha256", _PRIVATE, "--check"),
    ("--sha256", "H", "--check", "--check"), ("--sha256", "H", "--venv", "a", "--venv", "b"),
    ("--sha256", "H", "--sha256", "H", "--check"), ("--sha", "H", "--check"),
    ("--sha256", "H", "--check", _PRIVATE),
])
def test_unambiguous_cli_requires_trusted_digest_and_one_mode(bundle, args, capsys):
    assert installer.main([bundle.sha if value == "H" else value for value in args]) == 2
    assert capsys.readouterr().err == "invalid_arguments\n" and not bundle.calls


@pytest.mark.parametrize("key", ["python", "implementation", "platform", "machine", "abi", "os", "runtime", "extra"])
def test_platform_match_includes_abi_and_system_runtime_but_no_kernel_version(bundle, key, capsys):
    assert set(bundle.doc["platform"]) == {"python", "implementation", "platform", "machine", "abi", "os", "runtime"}
    bundle.doc["platform"][key] = _PRIVATE
    _write(bundle)
    _blocked(bundle, capsys, "platform_mismatch")


def test_linux_runtime_matches_glibc_and_machine_independently_of_kernel_release(monkeypatch):
    system = SimpleNamespace(machine="x86_64", release="6.1", version="private-build-name")
    runtime = SimpleNamespace(libc="glibc 2.36")
    monkeypatch.setattr(installer, "sys", SimpleNamespace(platform="linux", version_info=sys.version_info,
                                                         implementation=sys.implementation))
    monkeypatch.setattr(installer, "os", SimpleNamespace(environ={}, uname=lambda: system,
                                                        confstr=lambda name: runtime.libc))
    monkeypatch.setattr(installer.sysconfig, "get_platform", lambda: "linux-x86_64")
    monkeypatch.setattr(installer, "EXTENSION_SUFFIXES", [".cpython-311-x86_64-linux-gnu.so", ".so"])
    first = installer.platform_id()
    assert first["runtime"] == "glibc-2.36" and first["abi"] == "cpython-311-x86_64-linux-gnu"
    assert first["machine"] == "x86_64" and "private-build-name" not in repr(first)
    system.release = "6.14"
    assert installer.platform_id() == first
    runtime.libc = "glibc 2.39"
    assert installer.platform_id() != first
    runtime.libc = None
    with pytest.raises(installer._Rejected, match="unsupported_platform"):
        installer.platform_id()


def test_host_override_is_not_allowed_to_masquerade_as_a_matching_platform(bundle, monkeypatch, capsys):
    monkeypatch.setenv("_PYTHON_HOST_PLATFORM", bundle.doc["platform"]["platform"])
    _blocked(bundle, capsys, "unsupported_platform")


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 1.0), ("schema_version", 2),
    ("format", _PRIVATE), ("installer_sha256", None), ("installer_sha256", "A" * 64),
    ("extra", _PRIVATE), ("wheels", []), ("wheels", {}), ("wheels", [None]), ("node", 0), ("node", "true"),
])
def test_manifest_has_strict_keys_and_types(bundle, capsys, field, value):
    bundle.doc[field] = value
    _write(bundle)
    _blocked(bundle, capsys)


@pytest.mark.parametrize("bad", [
    b"[]", b"\xff", b"{", b'{"missing":true}', b'{"node":true,"node":true}',
    b"[" * 1500 + b"]" * 1500, b"{}" + b" " * (1024 * 1024),
])
def test_manifest_requires_bounded_unique_utf8_json(bundle, capsys, bad):
    _write(bundle, bad)
    _blocked(bundle, capsys)


@pytest.mark.parametrize("field,value", [
    ("name", "Some_Dep"), ("name", "some_dep"), ("name", "other"), ("name", 0),
    ("version", "1.1"), ("version", None), ("version", "1.0 --extra-index-url"),
    ("filename", "demo.whl"), ("filename", "Some_Dep-1.0.tar.gz"),
    ("filename", "../Some_Dep-1.0-py3-none-any.whl"), ("filename", "some_dep-1.0-py3-no/ne-any.whl"),
    ("filename", "some_dep-1.0-py3-none-any.whl\n"), ("filename", "some_dep-1.0-py3-none-#tag.whl"),
    ("filename", "some_dep-1.0-py3-none-evil:stream.whl"), ("filename", "https://private.invalid/a.whl"),
    ("size", -1), ("size", 0), ("size", True), ("size", 1.5), ("size", 64 * 1024 * 1024 + 1),
    ("sha256", "A" * 64), ("sha256", 1), ("sha256", "a" * 63), ("url", _PRIVATE),
])
def test_rows_bind_canonical_identity_and_unambiguous_local_filename(bundle, capsys, field, value):
    bundle.rows[1][field] = value
    _write(bundle)
    _blocked(bundle, capsys, "invalid_wheel")


@pytest.mark.parametrize("case", ["missing", "duplicate", "unsorted", "count", "total", "pip"])
def test_single_depreach_sorted_unique_bounded_rows(bundle, monkeypatch, capsys, case):
    if case == "missing":
        bundle.rows.pop(0)
    elif case == "duplicate":
        bundle.rows.insert(0, bundle.rows[0].copy())
    elif case == "unsorted":
        bundle.rows.reverse()
    elif case == "count":
        monkeypatch.setattr(installer, "_MAX_WHEELS", 2)
    elif case == "total":
        monkeypatch.setattr(installer, "_MAX_TOTAL", sum(row["size"] for row in bundle.rows) - 1)
    elif case == "pip":
        bundle.rows[1].update(name="pip", filename="pip-1.0-py3-none-any.whl")
    _write(bundle)
    _blocked(bundle, capsys)


@pytest.mark.parametrize("case", [
    "trusted_digest", "manifest", "installer", "wheel", "size", "missing", "extra", "extra_folder",
    "root_extra", "wrong_case", "hardlink", "reparse_file", "reparse_directory", "linked_ancestor",
])
def test_changes_or_unlisted_content_refuse_both_modes_before_writes(bundle, case, monkeypatch, capsys):
    path = bundle.wheels / _NAMES["depreach"]
    if case == "trusted_digest":
        bundle.sha = "0" * 64
    elif case == "manifest":
        file = bundle.root / "manifest.json"
        file.write_bytes(file.read_bytes() + b"\n")
    elif case == "installer":
        bundle.script.write_bytes(b"X" * bundle.script.stat().st_size)
    elif case == "wheel":
        path.write_bytes(b"X" * path.stat().st_size)
    elif case == "size":
        path.write_bytes(b"")
    elif case == "missing":
        path.unlink()
    elif case == "extra":
        (bundle.wheels / _PRIVATE).write_text(_PRIVATE)
    elif case == "extra_folder":
        (bundle.wheels / _PRIVATE).mkdir()
    elif case == "root_extra":
        (bundle.root / "pip.conf").write_text(_PRIVATE)
    elif case == "wrong_case":
        path.rename(path.with_name("DEP" + path.name[3:]))
    elif case == "hardlink":
        if os.name == "nt":
            # Windows sandboxes may deny the link operation itself.
            _link(monkeypatch, path, hard=True)
        else:
            os.link(path, bundle.root.parent / "copy")
    else:
        target = {"reparse_file": path, "reparse_directory": bundle.wheels,
                  "linked_ancestor": bundle.root.parent}[case]
        _link(monkeypatch, target)
    _blocked(bundle, capsys)


def _link(monkeypatch, path, *, hard=False):
    lstat = Path.lstat

    def fake(item):
        if item == path:
            if hard:
                return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
            return SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return lstat(item)

    monkeypatch.setattr(Path, "lstat", fake)


@pytest.mark.parametrize("case", ["inside", "relative", "existing_dir", "existing_file", "link", "missing", "parent"])
def test_destination_must_be_fresh_absolute_separate_and_unlinked(bundle, monkeypatch, case):
    sentinel = bundle.target.parent / "keep"
    sentinel.write_bytes(b"sentinel")
    target = bundle.target
    if case == "inside":
        target = bundle.root / "new"
    elif case == "relative":
        target = Path("new")
    elif case == "existing_dir":
        target.mkdir()
    elif case == "existing_file":
        target = sentinel
    elif case == "link":
        _link(monkeypatch, target.parent)
    elif case == "missing":
        target = target / "subdirectory"
    elif case == "parent":
        target = target.parent / ".." / "new"
    assert _call(bundle, "--venv", str(target)) == 1
    assert not bundle.calls and sentinel.read_bytes() == b"sentinel"


def test_wheel_replaced_between_verification_and_staging_is_never_passed_to_pip(bundle, monkeypatch, capsys):
    verify = installer._verify

    def replace(root, digest):
        rows = verify(root, digest)
        path = bundle.wheels / rows[-1]["filename"]
        path.write_bytes(b"X" * rows[-1]["size"])
        return rows

    monkeypatch.setattr(installer, "_verify", replace)
    assert _call(bundle, "--venv", str(bundle.target)) == 1
    assert capsys.readouterr().err == "hash_mismatch\n"
    assert not bundle.calls and not list(bundle.target.parent.iterdir())


@pytest.mark.parametrize("step,code", [(1, "venv_failed"), (2, "pip_install_failed"), (3, "pip_check_failed")])
@pytest.mark.parametrize("cause", ["exit", "exception", "timeout"])
def test_process_failures_reveal_no_logs_and_do_not_delete_any_destination(bundle, step, code, cause, capsys):
    sentinel = bundle.target / "keep"

    def effect(index, work, python):
        if index != step:
            return
        sentinel.write_text(_PRIVATE)
        if cause == "exception":
            raise PermissionError(_PRIVATE)
        if cause == "timeout":
            raise subprocess.TimeoutExpired([_PRIVATE], 20, stderr=_PRIVATE)
        return 2

    bundle.effect = effect
    assert _call(bundle, "--venv", str(bundle.target)) == 1
    assert len(bundle.calls) == step and sentinel.read_text() == _PRIVATE
    result = capsys.readouterr()
    assert not result.out and result.err == ("timeout" if cause == "timeout" else code) + "\n"


def test_all_venv_commands_share_one_timeout_budget(bundle, monkeypatch, capsys):
    clock = SimpleNamespace(now=0)
    monkeypatch.setattr(installer, "time", SimpleNamespace(monotonic=lambda: clock.now))
    bundle.effect = lambda *args: setattr(clock, "now", clock.now + 180)
    assert _call(bundle, "--venv", str(bundle.target)) == 1
    assert capsys.readouterr().err == "timeout\n"
    assert [opts["timeout"] for command, opts in bundle.calls] == [300, 120]


@pytest.mark.parametrize("phase", [1, 2])
def test_interpreter_link_or_substitution_cannot_run_a_followup_command(bundle, monkeypatch, phase, capsys):
    def effect(step, work, python):
        if step == phase == 1:
            _link(monkeypatch, python)
        if step == phase == 2:
            replacement = python.parent / "other"
            replacement.write_bytes(b"fixture substitution")
            replacement.replace(python)

    bundle.effect = effect
    assert _call(bundle, "--venv", str(bundle.target)) == 1
    assert capsys.readouterr().err == "unsafe_path\n"
    assert len(bundle.calls) == phase
