"""Verify the Yarn subprocess boundary using scripted outputs and no native runtime."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace

import pytest

from scripts import yarn_lock, yarn_resolver
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def tools(tmp_path, monkeypatch):
    node = tmp_path / ("node.exe" if os.name == "nt" else "node")
    node.write_bytes(b"fixture node")
    node.chmod(0o700)
    cli = tmp_path / "cli.js"
    cli.write_bytes(b"fixture cli")
    monkeypatch.setattr(yarn_resolver, "CLI_SHA256", hashlib.sha256(cli.read_bytes()).hexdigest())
    return node, cli


@pytest.fixture
def selection():
    return ({"name": "private-root", "version": "0.0.0",
             "dependencies": {"private-parent": "^1.0.0", "private-codec": "~1.2.0"}},
            [{"name": "private-parent", "version": "1.0.0", "sha256": "a" * 64, "shasum": "b" * 40,
              "integrity": "sha512-" + "A" * 86 + "==", "dependencies": {"private-codec": "^1.2.0"}},
             {"name": "private-codec", "version": "1.2.1", "sha256": "c" * 64, "shasum": "d" * 40,
              "integrity": "sha512-" + "B" * 85 + "A==", "dependencies": {}}])


def _installed(project):
    raw = (project / "yarn.lock").read_bytes()
    version, lock = yarn_lock._parse(raw)
    assert version == "1"
    assert list(lock) == [("dep-000@^1.0.0",), ("dep-001@^1.2.0", "dep-001@~1.2.0")]
    main = {"dep-000": "^1.0.0", "dep-001": "~1.2.0"}
    assert json.loads((project / "package.json").read_bytes()) == {
        "name": "dep-root", "private": True, "version": "0.0.0", "dependencies": main}
    target = project / "node_modules"
    target.mkdir()
    entries = {}
    for selectors, row in lock.items():
        name = selectors[0].split("@")[0]
        filename = f'{name}-{row["version"]}.tgz'
        path = project / "mirror" / filename
        raw = path.read_bytes()
        digest = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
        assert row["resolved"] == f"https://registry.yarnpkg.com/{name}/-/{filename}#{digest}"
        assert row["integrity"] == "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
        with tarfile.open(path, "r:gz") as archive:
            item, = archive.getmembers()
            assert item.isfile() and item.name == "package/package.json"
            data = archive.extractfile(item).read()
        deps = {"dep-001": "^1.2.0"} if name == "dep-000" else {}
        assert row.get("dependencies", {}) == deps
        assert json.loads(data) == {"name": name, "version": row["version"], "dependencies": deps}
        (target / name).mkdir()
        (target / name / "package.json").write_bytes(data)
        entries.update(dict.fromkeys(selectors, row["resolved"]))
    return {"systemParams": "linux-x64-137", "modulesFolders": ["node_modules"], "flags": ["ignoreScripts"],
            "linkedModules": [], "topLevelPatterns": ["dep-000@^1.0.0", "dep-001@~1.2.0"],
            "lockfileEntries": entries, "files": [], "artifacts": {}}


def _driver(monkeypatch, tools, *, version=b"v24.22.3\n", fault=None, edit=None):
    calls = []

    def invoke(command, *, cwd, env, shell, timeout, stdin, stdout, stderr, check):
        node, cli = tools
        assert not shell and not check and timeout == 30
        assert stdin == stderr == subprocess.DEVNULL and command[0] == str(node)
        assert not {"SECRET", "NODE_OPTIONS", "YARN_PATH", "NODE_PATH", "NPM_TOKEN", "GIT_DIR"} & env.keys()
        assert env["YARN_IGNORE_PATH"] == "1" and env["PATH"] == ""
        assert env["HTTPS_PROXY"] == env["HTTP_PROXY"] == "http://127.0.0.1:1"
        assert all(Path(env[key]).parent == cwd.parent for key in ("HOME", "TEMP", "USERPROFILE", "APPDATA"))
        if command[1:] == ["--version"]:
            stdout.write(version)
            return subprocess.CompletedProcess(command, 0)
        launcher = cwd.parent / "cli.cjs"
        assert launcher.read_bytes() == cli.read_bytes()
        assert stdout == subprocess.DEVNULL
        assert command[1:] == [
            "--no-addons", "--no-global-search-paths", str(launcher), "install", "--no-default-rc",
            "--use-yarnrc", str(cwd / "safe.yarnrc"), "--offline", "--ignore-scripts", "--no-bin-links",
            "--non-interactive", "--frozen-lockfile", "--cache-folder", str(cwd.parent / "cache"),
            "--global-folder", str(cwd.parent / "global"), "--link-folder", str(cwd.parent / "links")]
        assert (cwd / "safe.yarnrc").read_bytes() == b'yarn-offline-mirror "./mirror"\ndisable-self-update-check true\n'
        assert not any((cwd.parent / path).exists() for path in ("cache", "global", "links"))
        for path in cwd.parent.rglob("*"):
            if path.is_file():
                assert not any(value in path.read_bytes() for value in (b"private-", b"a" * 64, b"B" * 85))
        calls.append((cwd, (cwd / "yarn.lock").read_bytes()))
        if fault == "timeout":
            raise subprocess.TimeoutExpired("private_cli", timeout)
        if fault == "launch":
            raise OSError("private_path")
        if fault == "failure":
            return subprocess.CompletedProcess(command, 1)
        if fault == "changed":
            node.write_bytes(b"replacement")
        receipt = _installed(cwd)
        data = edit(cwd, receipt) if edit else None
        (cwd / "node_modules/.yarn-integrity").write_bytes(data if data is not None else json.dumps(receipt).encode())
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", invoke)
    return calls


@pytest.mark.parametrize("version", [b"v22.1.0\n", b"v24.22.3\r\n"])
def test_uses_a_fresh_anonymous_deterministic_selection_each_time(monkeypatch, tools, selection, version):
    for name in ("SECRET", "NODE_OPTIONS", "YARN_PATH", "NODE_PATH", "NPM_TOKEN", "GIT_DIR"):
        monkeypatch.setenv(name, "private-value")
    runtime = yarn_resolver.Runtime.pin(*tools)
    assert runtime.confirm() == tools
    calls = _driver(monkeypatch, tools, version=version)
    for _ in range(2):
        assert yarn_resolver.verify(runtime, *selection) == {
            "node_version": version.decode()[1:].strip(), "yarn_version": "1.22.22"}
    (first, lock), (second, repeated) = calls
    assert first != second and lock == repeated and not first.parent.exists() and not second.parent.exists()


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("change", ["delete", "replace", "same-bytes", "hardlink"])
def test_tool_identity_and_digest_checked_again_before_use(tools, index, change, monkeypatch):
    runtime = yarn_resolver.Runtime.pin(*tools)
    path = tools[index]
    previous = path.stat()
    if change == "delete":
        path.unlink()
    elif change == "replace":
        path.write_bytes(b"x" * previous.st_size)
        os.utime(path, ns=(previous.st_atime_ns, previous.st_mtime_ns))
    elif change == "same-bytes":
        copy = path.with_suffix(".copy")
        copy.write_bytes(path.read_bytes())
        copy.replace(path)
        path.chmod(0o700)
        os.utime(path, ns=(previous.st_atime_ns, previous.st_mtime_ns))
    else:
        if os.name == "nt":
            # Some Windows test environments prohibit creating a second link.
            original = Path.lstat

            def double_link(item):
                result = original(item)
                return SimpleNamespace(st_mode=result.st_mode, st_nlink=2) if item == path else result

            monkeypatch.setattr(Path, "lstat", double_link)
        else:
            path.with_suffix(".copy").hardlink_to(path)
    with pytest.raises(ValueError, match="^yarn_(resolver_path|resolver_changed|cli_mismatch)$"):
        runtime.confirm()


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("case", ["relative", "parent", "directory", "missing", "extra", "name"])
def test_rejects_untrusted_paths(tools, index, case):
    path = tools[index]
    bad = path.with_name("unexpected")
    bad.write_bytes(path.read_bytes())
    bad.chmod(0o700)
    value = {"relative": Path(path.name), "parent": path.parent / ".." / path.parent.name / path.name,
             "directory": path.parent, "missing": path.parent / "private-path", "extra": str(path), "name": bad}[case]
    files = list(tools)
    files[index] = value
    with pytest.raises(ValueError, match="^yarn_resolver_path$"):
        yarn_resolver.Runtime.pin(*files)


def test_cli_digest_is_pinned_before_execution(tools):
    tools[1].write_bytes(b"other bundle")
    with pytest.raises(ValueError, match="^yarn_cli_mismatch$"):
        yarn_resolver.Runtime.pin(*tools)


@pytest.mark.parametrize("marker", ["package.json", "yarn.lock", "node_modules", ".npmrc", ".yarnrc", ".pnp.js"])
def test_rejects_ambient_workspace_around_temporary_project(tools, selection, marker, tmp_path, monkeypatch):
    folder = tmp_path / "scratch"
    folder.mkdir()
    (tmp_path / marker).write_bytes(b"never read")
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(folder))
    with pytest.raises(ValueError, match="^yarn_unsafe_temp$"):
        yarn_resolver.verify(yarn_resolver.Runtime.pin(*tools), *selection)


@pytest.mark.parametrize("case", ["empty", "limit", "missing", "duplicate", "alias", "root", "name", "digest",
                                  "hash", "pin", "cycle", "self", "growth", "sri", "shasum", "legacy", "unknown",
                                  "command", "type", "extra", "script", "unreferenced", "range", "private"])
def test_invalid_input_never_reaches_node(tools, selection, case):
    root, records = selection
    first, last = records
    if case == "empty":
        records.clear()
    elif case == "limit":
        records.extend([last] * 127)
    elif case == "missing":
        records.pop()
    elif case == "duplicate":
        last["name"] = first["name"]
    elif case == "alias":
        root["dependencies"] = {"../private-parent": "1.0.0"}
    elif case == "root":
        root["name"] = first["name"]
    elif case == "name":
        last["name"] = "private-codec-1.2.3/../../other"
    elif case == "digest":
        first["sha256"] = "x" * 64
    elif case == "hash":
        last["sha256"] = first["sha256"]
    elif case == "pin":
        first["version"] = "1.0.0\nscripts: {}"
    elif case == "cycle":
        last["dependencies"] = {"private-parent": "1.0.0"}
    elif case == "self":
        root["dependencies"][root["name"]] = "^1.0.0"
    elif case == "growth":
        records[:] = [dict(first, name=f"p{i}", sha256=f"{i:064x}",
                           dependencies={f"p{j}": "1.0.0" for j in range(i)}) for i in range(46)]
        root["dependencies"] = {"p45": "1.0.0"}
    elif case == "sri":
        last["integrity"] = "sha512-" + "B" * 86 + "=="
    elif case == "shasum":
        last["shasum"] = "private"
    elif case == "legacy":
        first.pop("sha256")
    elif case == "unknown":
        root["dependencies"]["other"] = "^1.0.0"
    elif case == "command":
        root["dependencies"][first["name"]] = "1.0.0\nresolutions: {}"
    elif case == "type":
        root["dependencies"] = [first["name"]]
    elif case == "extra":
        last["scripts"] = {"install": "private-source"}
    elif case == "unreferenced":
        del root["dependencies"][first["name"]]
    elif case == "range":
        first["dependencies"][last["name"]] = ">=1.0.0"
    elif case == "private":
        root["repository"] = "private-url"
    else:
        first["dependencies"][last["name"]] = {"git": "private-host"}
    with pytest.raises(ValueError, match="^yarn_resolver_input$"):
        yarn_resolver.verify(yarn_resolver.Runtime.pin(*tools), root, records)


@pytest.mark.parametrize("version", [b"v23.0.0\n", b"v20.0.0\n", b"v22.1.0-beta\n", b"v24.0.0\nprivate-cli\n",
                                     b"v24.0.0", b"v24.01.2\n", b"v22.0.3.4\n"])
def test_unsupported_node_versions_do_not_launch_yarn(monkeypatch, tools, selection, version):
    calls = _driver(monkeypatch, tools, version=version)
    with pytest.raises(ValueError, match="^yarn_node_version$"):
        yarn_resolver.verify(yarn_resolver.Runtime.pin(*tools), *selection)
    assert not calls


@pytest.mark.parametrize("fault,reason", [("launch", "resolver_input"), ("failure", "resolution_failed"),
                                          ("timeout", "resolver_timeout"), ("changed", "resolver_changed")])
def test_failure_never_retains_a_cache(tools, monkeypatch, selection, fault, reason):
    calls = _driver(monkeypatch, tools, fault=fault)
    with pytest.raises(ValueError, match=f"^yarn_{reason}$"):
        yarn_resolver.verify(yarn_resolver.Runtime.pin(*tools), *selection)
    assert calls and all(not folder.parent.exists() for folder, _ in calls)


@pytest.mark.parametrize("case", ["lock", "manifest", "version", "dependencies", "nested", "extra", "missing",
                                  "receipt", "duplicate", "flags", "linked", "paths", "size", "artifacts",
                                  "roots", "selector", "resolved", "unknown", "invalid"])
def test_installed_packages_and_receipt_must_be_exact(tools, monkeypatch, selection, case):
    def edit(project, receipt):
        modules = project / "node_modules"
        parent = modules / "dep-000"
        manifest = parent / "package.json"
        if case in ("manifest", "lock"):
            path = project / ("yarn.lock" if case == "lock" else "package.json")
            path.write_bytes(path.read_bytes() + b"\n")
        elif case == "version":
            manifest.write_bytes(manifest.read_bytes().replace(b"1.0.0", b"1.0.1"))
        elif case == "dependencies":
            manifest.write_bytes(manifest.read_bytes().replace(b"^1.2.0", b"~1.2.0"))
        elif case == "nested":
            (parent / "node_modules/dep-001").mkdir(parents=True)
        elif case == "extra":
            (modules / "extra").mkdir()
        elif case == "missing":
            manifest.unlink()
        elif case == "receipt":
            return b"{}"
        elif case == "duplicate":
            return json.dumps(receipt).replace('"flags":', '"flags": [], "flags":').encode()
        elif case == "flags":
            receipt["flags"] = []
        elif case == "linked":
            receipt["linkedModules"] = ["dep-000"]
        elif case == "paths":
            receipt["modulesFolders"] = ["../node_modules"]
        elif case == "size":
            return b" " * (1 << 20) + json.dumps(receipt).encode()
        elif case == "artifacts":
            receipt["artifacts"]["dep-000"] = ["index.js"]
        elif case == "roots":
            receipt["topLevelPatterns"].pop()
        elif case == "selector":
            receipt["lockfileEntries"].pop("dep-001@^1.2.0")
        elif case == "resolved":
            receipt["lockfileEntries"]["dep-001@^1.2.0"] = "private-url"
        elif case == "unknown":
            receipt["unknown"] = {}
        else:
            return b"broken"

    _driver(monkeypatch, tools, edit=edit)
    with pytest.raises(ValueError, match="^yarn_resolver_(changed|input|output|path)$"):
        yarn_resolver.verify(yarn_resolver.Runtime.pin(*tools), *selection)
