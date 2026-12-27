"""Check native boundaries with synthetic SDK files and a fully scripted process."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

import pytest

from scripts import pub_resolver
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def sdk(tmp_path):
    base = tmp_path / "sdk/bin"
    (base / "snapshots").mkdir(parents=True)
    suffix = ".exe" if os.name == "nt" else ""
    files = (base / ("dart" + suffix), base / ("dartaotruntime" + suffix),
             base / "snapshots/dartdev_aot.dart.snapshot")
    for path in files:
        path.write_bytes(path.name.encode())
        path.chmod(0o700)
    return files


@pytest.fixture
def selection():
    return ({"name": "private_service", "version": "0.0.0", "sdk": "^3.6.0",
             "dependencies": {"private_parent": "1.0.0"}},
            [{"name": "private_parent", "version": "1.0.0", "sdk": "^3.6.0", "sha256": "a" * 64,
              "dependencies": {"private_codec": ">=1.2.0 <1.3.0"}},
             {"name": "private_codec", "version": "1.2.3", "sdk": "^3.10.0", "sha256": "b" * 64,
              "dependencies": {}}])


def _lock():
    return {"sdks": {"dart": ">=3.10.0 <4.0.0"},
            "packages": {name: {"dependency": scope, "source": "hosted", "version": release,
                                "description": {"name": name, "url": "https://pub.dev", "sha256": digest}}
                         for name, scope, release, digest in (("dep_0", "direct main", "1.0.0", "a" * 64),
                                                              ("dep_1", "transitive", "1.2.3", "b" * 64))}}


def _export():
    def item(name, version, kind, constraints):
        return {"name": name, "version": version, "kind": kind, "source": "root" if kind == "root" else "hosted",
                "dependencies": list(constraints), "directDependencies": list(constraints),
                "dependencyConstraints": constraints}

    return {"root": "root_project", "sdks": [{"name": "Dart", "version": "3.14.5"}], "executables": [],
            "packages": [dict(item("root_project", "0.0.0", "root", {"dep_0": "1.0.0"}), devDependencies=[]),
                         item("dep_0", "1.0.0", "direct", {"dep_1": ">=1.2.0 <1.3.0"}),
                         item("dep_1", "1.2.3", "transitive", {})]}


def _driver(monkeypatch, sdk, *, lock=None, data=None, fault=None):
    calls = []

    def invoke(command, *, cwd, env, shell, timeout, stdin, stdout, stderr, check):
        assert not shell and not check and timeout == 30
        assert stdin == stderr == subprocess.DEVNULL
        assert "PUB_HOSTED_URL" not in env and "DART_VM_OPTIONS" not in env and "SECRET" not in env
        assert env["DART_SUPPRESS_ANALYTICS"] == "true" and env["PATH"] == str(sdk[0].parent)
        if command == [str(sdk[0]), "--version"]:
            stdout.write(b'Dart SDK version: 3.14.5 (stable) (fixture) on "linux_x64"\n')
            return subprocess.CompletedProcess(command, 0)
        calls.append(cwd)
        assert command[:2] == [str(sdk[0]), "pub"]
        cache = Path(env["PUB_CACHE"])
        assert all(Path(env[key]).parent == cwd.parent for key in ("HOME", "TEMP", "USERPROFILE", "PUB_CACHE"))
        assert set(p.name for p in (cache / "hosted/pub.dev").iterdir()) == {"dep_0-1.0.0", "dep_1-1.2.3"}
        for path in cwd.parent.rglob("*"):
            if path.is_file():
                assert b"private_" not in path.read_bytes()
                assert path.name in {"pubspec.yaml", "pubspec.lock", "deps.json", "version.txt"} or path.suffix == ".sha256"
        target = cwd / "pubspec.lock"
        if command[2] == "get":
            assert command[2:] == ["get", "--offline", "--no-example"] and stdout == subprocess.DEVNULL
            assert not target.exists()
            target.write_bytes(json.dumps(lock or _lock()).encode())
            if fault == "timeout":
                raise subprocess.TimeoutExpired("private_cli", timeout)
            if fault == "failure":
                return subprocess.CompletedProcess(command, 1)
            if fault == "launch":
                raise OSError("private_path")
            if fault == "changed":
                sdk[-1].write_bytes(b"replacement")
        else:
            assert command[2:] == ["deps", "--json"]
            if fault == "drift":
                target.write_bytes(target.read_bytes() + b"\n")
            stdout.write(data if data is not None else json.dumps(_export()).encode())
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", invoke)
    return calls


def test_selections_are_anonymous_and_no_cache_is_reused(monkeypatch, sdk, selection):
    for name in ("PUB_HOSTED_URL", "DART_VM_OPTIONS", "SECRET"):
        monkeypatch.setenv(name, "private_value")
    runtime = pub_resolver.Runtime.pin(sdk[0])
    assert runtime.confirm() == sdk
    calls = _driver(monkeypatch, sdk)
    for _ in range(2):
        assert pub_resolver.verify(runtime, *selection) == "3.14.5"
    assert len(calls) == 4 and calls[0] == calls[1] and calls[2] == calls[3] and calls[0] != calls[2]
    assert all(not path.parent.exists() for path in calls)


@pytest.mark.parametrize("index", range(3))
@pytest.mark.parametrize("change", ["delete", "replace"])
def test_sdk_identity_covers_launcher_runner_and_driver(sdk, index, change):
    runtime = pub_resolver.Runtime.pin(sdk[0])
    if change == "delete":
        sdk[index].unlink()
    else:
        previous = sdk[index].stat()
        sdk[index].write_bytes(b"x" * previous.st_size)
        os.utime(sdk[index], ns=(previous.st_atime_ns, previous.st_mtime_ns))
    with pytest.raises(ValueError, match="^pub_resolver_(path|changed)$"):
        runtime.confirm()


@pytest.mark.parametrize("form", ["relative", "parent", "runner", "directory", "missing", "extra"])
def test_invalid_sdk_layout_fails_before_invocation(sdk, form):
    folder = sdk[0].parent
    value = {"relative": Path(sdk[0].name), "parent": folder / ".." / "bin" / sdk[0].name,
             "runner": sdk[1], "directory": folder, "missing": folder / "private_path",
             "extra": str(sdk[0])}[form]
    with pytest.raises(ValueError, match="^pub_resolver_path$"):
        pub_resolver.Runtime.pin(value)


@pytest.mark.parametrize("marker", ["pubspec.yaml", "pubspec_overrides.yaml", ".dart_tool"])
def test_no_ambient_workspace_owns_the_temporary_project(sdk, selection, marker, tmp_path, monkeypatch):
    folder = tmp_path / "scratch"
    folder.mkdir()
    (tmp_path / marker).write_bytes(b"never read")
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(folder))
    with pytest.raises(ValueError, match="^pub_unsafe_temp$"):
        pub_resolver.verify(pub_resolver.Runtime.pin(sdk[0]), *selection)


@pytest.mark.parametrize("case", ["empty", "limit", "missing", "duplicate", "alias", "root", "name", "digest",
                                  "hash", "pin", "cycle", "self", "growth", "sdk", "legacy", "intersection",
                                  "unknown", "command", "type", "extra", "script"])
def test_invalid_input_never_reaches_dart(sdk, selection, case):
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
        root["dependencies"] = {"../private_parent": "1.0.0"}
    elif case == "root":
        root["name"] = first["name"]
    elif case == "name":
        last["name"] = "private_codec-1.2.3/../../other"
    elif case == "digest":
        first["sha256"] = "x" * 64
    elif case == "hash":
        last["sha256"] = first["sha256"]
    elif case == "pin":
        first["version"] = "1.0.0\nexecutables: {}"
    elif case == "cycle":
        last["dependencies"] = {"private_parent": "1.0.0"}
    elif case == "self":
        root["dependencies"][root["name"]] = "^1.0.0"
    elif case == "growth":
        records[:] = [dict(first, name=f"p{i}", sha256=f"{i:064x}",
                           dependencies={f"p{j}": "1.0.0" for j in range(i)}) for i in range(46)]
        root["dependencies"] = {"p45": "1.0.0"}
    elif case == "sdk":
        root["sdk"] = {"path": "private_input"}
    elif case == "legacy":
        root["sdk"] = ">=2.19.0 <3.0.0"
    elif case == "intersection":
        first["sdk"] = "3.6.0"
    elif case == "unknown":
        root["dependencies"]["other"] = "^1.0.0"
    elif case == "command":
        root["dependencies"][first["name"]] = "1.0.0\ndependency_overrides: {}"
    elif case == "type":
        root["dependencies"] = [first["name"]]
    elif case == "extra":
        last["hooks"] = ["private_source"]
    else:
        first["dependencies"][last["name"]] = {"git": "private_host"}
    with pytest.raises(ValueError, match="^pub_[a-z_]+$"):
        pub_resolver.verify(pub_resolver.Runtime.pin(sdk[0]), root, records)


@pytest.mark.parametrize("fault", ["drift", "timeout", "failure", "launch", "changed"])
def test_failed_resolution_or_input_drift_never_leaves_a_cache(sdk, selection, monkeypatch, fault):
    calls = _driver(monkeypatch, sdk, fault=fault)
    with pytest.raises(ValueError, match="^pub_[a-z_]+$"):
        pub_resolver.verify(pub_resolver.Runtime.pin(sdk[0]), *selection)
    assert calls and all(not folder.parent.exists() for folder in calls)


@pytest.mark.parametrize("case", ["hash", "version", "origin", "sdk", "entry", "role", "extra", "parent", "name",
                                  "scope", "source", "direct", "orders", "duplicates", "constraint", "missing",
                                  "sdk_changed", "driver", "side_effect", "size", "malformed", "repeated"])
def test_lock_and_export_must_both_match_the_reviewed_solution(sdk, selection, monkeypatch, case):
    lock, deps = _lock(), _export()
    record = lock["packages"]["dep_1"]
    parent, leaf = deps["packages"][1:]
    raw = None
    if case == "hash":
        record["description"]["sha256"] = "f" * 64
    elif case == "version":
        record["version"] = "1.2.2"
    elif case == "origin":
        record["description"]["url"] = "https://private.invalid"
    elif case == "sdk":
        lock["sdks"]["dart"] = ">=3.6.0 <4.0.0"
    elif case == "entry":
        deps["root"] = "other"
    elif case == "role":
        record["dependency"] = "direct main"
    elif case == "extra":
        lock["unexpected"] = True
    elif case == "parent":
        parent["dependencies"] = []
    elif case == "name":
        leaf["name"] = parent["name"]
    elif case == "scope":
        leaf["kind"] = "direct"
    elif case == "source":
        leaf["source"] = "git"
    elif case == "direct":
        parent["directDependencies"] = []
    elif case == "orders":
        leaf["version"] = "1.2.2"
    elif case == "duplicates":
        parent["dependencies"] *= 2
    elif case == "constraint":
        parent["dependencyConstraints"]["dep_1"] = "1.2.3"
    elif case == "missing":
        deps["packages"].pop()
    elif case == "sdk_changed":
        deps["sdks"][0]["version"] = "3.14.6"
    elif case == "driver":
        deps["sdks"].append({"name": "Flutter", "version": "3.14.5"})
    elif case == "side_effect":
        deps["executables"] = ["anything"]
    elif case == "size":
        raw = b" " * (1 << 20) + json.dumps(deps).encode()
    elif case == "malformed":
        raw = b'[{"unexpected":'
    else:
        raw = json.dumps(deps).replace('"root":', '"root": "extra", "root":', 1).encode()
    _driver(monkeypatch, sdk, lock=lock, data=raw or json.dumps(deps).encode())
    with pytest.raises(ValueError, match="^pub_[a-z_]+$"):
        pub_resolver.verify(pub_resolver.Runtime.pin(sdk[0]), *selection)
