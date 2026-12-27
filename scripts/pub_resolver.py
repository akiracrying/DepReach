"""Reproduce an approved public Pub graph in an empty, metadata-only SDK cache."""
from dataclasses import dataclass
from graphlib import TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from scripts import pub_lock, pub_packages
from scripts.ci_data import _unique
from scripts.discovery import check_path, declaration_bytes


_MAX_OUTPUT = 1 << 20
_ROOT = "root_project"


class _Rejected(ValueError):
    """Report only a fixed reason, never paths, metadata or Dart output."""


def _check(ok, reason="pub_resolver_input"):
    if not ok:
        raise _Rejected(reason)


def _local(path):
    _check(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
           and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
           and not any(":" in part for part in path.parts[1:]), "pub_resolver_path")
    check_path(path)


def _identity(path):
    check_path(path)
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0, "pub_resolver_path")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@dataclass(frozen=True)
class Runtime:
    """Bind the absolute SDK launcher and its adjacent AOT runner and Pub driver."""
    binary: Path
    identities: tuple

    @property
    def _files(self):
        folder = self.binary.parent
        runner = "dartaotruntime.exe" if os.name == "nt" else "dartaotruntime"
        return self.binary, folder / runner, folder / "snapshots/dartdev_aot.dart.snapshot"

    @classmethod
    def pin(cls, path):
        try:
            _local(path)
            _check(path.name == ("dart.exe" if os.name == "nt" else "dart"), "pub_resolver_path")
            files = cls(path, ())._files
            states = tuple(map(_identity, files))
            _check(all(os.access(p, os.X_OK) for p in files[:2]), "pub_resolver_path")
            digests = [hashlib.sha256(declaration_bytes(p, 128 << 20)).hexdigest() for p in files]
            _check(states == tuple(map(_identity, files)), "pub_resolver_changed")
            return cls(path, tuple(zip(states, digests)))
        except _Rejected:
            raise
        except (ValueError, RuntimeError, OSError):
            raise _Rejected("pub_resolver_path") from None

    def confirm(self):
        _check(self == Runtime.pin(self.binary), "pub_resolver_changed")
        return self._files


def sdk_constraint(root, records):
    """Compute Pub's lock entry for explicit Dart 3+ SDK constraints."""
    try:
        # Legacy SDK ranges can be automatically widened by Pub.
        limits = [pub_packages.bounds(row["sdk"]) for row in [root, *records]]
        _check(all(start[0] >= 3 for start, _ in limits))
        lower = max(start for start, _ in limits)
        version = ".".join(map(str, lower))
        _check(all(pub_packages.satisfies(version, row["sdk"]) for row in [root, *records]))
        if any(end is None for _, end in limits):
            return version
        upper = min(end for _, end in limits)
        return f">={version} <" + ".".join(map(str, upper))
    except (ValueError, TypeError, KeyError):
        raise _Rejected("pub_sdk_constraint") from None


def _problem(root, records):
    """Use disposable names throughout. No supplied name or specification becomes a path."""
    _check(type(records) is list and 1 <= len(records) <= 128 and type(root) is dict)
    fields = {"name", "version", "sdk", "dependencies"}
    _check(root.keys() == fields and pub_packages.valid_name(root["name"])
           and pub_packages.valid_version(root["version"]) and root["dependencies"])
    aliases, hashes = {}, set()
    for row in records:
        _check(type(row) is dict and row.keys() == fields | {"sha256"})
        name, digest = row["name"], row["sha256"]
        _check(pub_packages.valid_name(name) and name not in aliases and name != root["name"]
               and pub_packages.valid_version(row["version"])
               and type(digest) is str and re.fullmatch("[a-f0-9]{64}", digest) and digest not in hashes)
        aliases[name] = f"dep_{len(aliases)}"
        hashes.add(digest)

    expected_sdk = sdk_constraint(root, records)
    packages, graph = {}, {}
    remaining = 1024
    for row in [root, *records]:
        name, deps = aliases.get(row["name"], _ROOT), row["dependencies"]
        _check(type(deps) is dict and len(deps) <= remaining and deps.keys() <= aliases.keys())
        remaining -= len(deps)
        for value in deps.values():
            pub_packages.validate_requirement(value)
        graph[name] = {aliases[key]: value for key, value in deps.items()}
        packages[name] = dict(row, name=name, dependencies=graph[name])
    TopologicalSorter(graph).prepare()
    return packages, expected_sdk


def _environment(private):
    home, temp, cache = (private / name for name in ("home", "tmp", "cache"))
    for directory in (home, temp, cache):
        directory.mkdir(mode=0o700)
    env = dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                         "XDG_CACHE_HOME"), str(home))
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), LANG="C.UTF-8", DART_SUPPRESS_ANALYTICS="true",
               CI="true", PUB_ENVIRONMENT="bot", PUB_CACHE=str(cache),
               https_proxy="http://127.0.0.1:1", http_proxy="http://127.0.0.1:1")
    if os.name == "nt":
        system = os.environ["SystemRoot"]
        env.update(SystemRoot=system, SystemDrive=os.environ.get("SystemDrive") or Path(system).drive)
    return env


def _populate(project, cache, packages):
    hashes = cache / "hosted-hashes/pub.dev"
    hashes.mkdir(parents=True)
    for name, row in packages.items():
        folder = project
        if name != _ROOT:
            key = name + "-" + row["version"]
            folder = cache / "hosted/pub.dev" / key
            (hashes / (key + ".sha256")).write_bytes(row["sha256"].encode("ascii"))
        folder.mkdir(parents=True)
        manifest = {"name": name, "version": row["version"], "environment": {"sdk": row["sdk"]},
                    "dependencies": row["dependencies"]}
        (folder / "pubspec.yaml").write_bytes(json.dumps(manifest, sort_keys=True).encode("ascii"))


def _read(path):
    state = _identity(path)
    data = declaration_bytes(path, _MAX_OUTPUT)
    _check(_identity(path) == state, "pub_resolver_changed")
    return data


def _result(raw, output, packages, sdk, version):
    code = "pub_resolver_output"
    main = packages[_ROOT]["dependencies"]
    locked = {name: {"dependency": "direct main" if name in main else "transitive",
                     "description": {"name": name, "sha256": row["sha256"], "url": "https://pub.dev"},
                     "source": "hosted", "version": row["version"]}
              for name, row in packages.items() if name != _ROOT}
    _check(pub_lock._parse(raw.decode("utf-8")) == {"packages": locked, "sdks": {"dart": sdk}}, code)
    data = json.loads(output.decode("utf-8"), object_pairs_hook=_unique)
    _check(type(data) is dict and data.keys() == {"root", "packages", "sdks", "executables"}
           and data["root"] == _ROOT and data["executables"] == []
           and type(data["sdks"]) is list and len(data["sdks"]) == 1
           and type(data["packages"]) is list and len(data["packages"]) == len(packages), code)
    _check(data["sdks"] == [{"name": "Dart", "version": version}], code)
    seen = set()
    for item in data["packages"]:
        name = item["name"]
        _check(name in packages and name not in seen, code)
        seen.add(name)
        row = packages[name]
        links = row["dependencies"]
        expected = {"name": name, "version": row["version"], "source": "hosted",
                    "kind": "direct" if name in main else "transitive", "dependencyConstraints": links}
        if name == _ROOT:
            expected.update(source="root", kind="root", devDependencies=[])
        for field in ("dependencies", "directDependencies"):
            values = item[field]
            _check(type(values) is list and len(values) == len(links) and set(values) == links.keys(), code)
            expected[field] = values
        _check(item == expected and pub_packages.satisfies(version, row["sdk"]), code)
        _check(all(pub_packages.satisfies(packages[key]["version"], spec) for key, spec in links.items()), code)
    return version


def _run(runtime, project, env, args, output):
    binary, *_ = runtime.confirm()
    result = subprocess.run([str(binary), *args], cwd=project, env=env, shell=False, timeout=30,
                            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, check=False)
    runtime.confirm()
    _check(result.returncode == 0, "pub_resolution_failed")


def verify(dart: Runtime, root: dict, records: list[dict]) -> str:
    """Rebuild a fresh lock with one available release per package, then verify every edge."""
    try:
        _check(type(dart) is Runtime)
        packages, sdk = _problem(root, records)
        base = Path(tempfile.gettempdir())
        _local(base)
        for folder in (base, *base.parents):
            for marker in ("pubspec.yaml", "pubspec_overrides.yaml", ".dart_tool"):
                try:
                    (folder / marker).lstat()
                except FileNotFoundError:
                    continue
                raise _Rejected("pub_unsafe_temp")
        with tempfile.TemporaryDirectory(prefix="depreach-pub-", dir=base) as directory:
            private = Path(directory)
            env = _environment(private)
            env.update(PATH=str(dart.binary.parent))
            # Reject incompatible SDKs before Pub can try to suggest a replacement.
            probe = private / "version.txt"
            with probe.open("xb") as stream:
                _run(dart, private, env, ["--version"], stream)
            match = re.fullmatch(r"Dart SDK version: ([0-9.]+) \(stable\) [^\r\n]{1,256}\r?\n",
                                 _read(probe).decode("ascii"))
            _check(match and pub_packages.satisfies(match[1], sdk), "pub_sdk_constraint")
            project = private / "project"
            _populate(project, private / "cache", packages)
            _run(dart, project, env, ["pub", "get", "--offline", "--no-example"], subprocess.DEVNULL)
            target = project / "pubspec.lock"
            raw = _read(target)
            # Pub deps has no offline switch. Read the populated graph with
            # no example projects, no remote credentials and a closed proxy.
            output = private / "deps.json"
            with output.open("xb") as stream:
                _run(dart, project, env, ["pub", "deps", "--json"], stream)
            _check(_read(target) == raw, "pub_resolver_changed")
            return _result(raw, _read(output), packages, sdk, match[1])
    except _Rejected:
        raise
    except subprocess.TimeoutExpired:
        raise _Rejected("pub_resolver_timeout") from None
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError,
            OverflowError, IndexError):
        raise _Rejected("pub_resolver_input") from None
