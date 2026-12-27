"""Replay a Yarn Classic selection using only inert anonymous packages in a fresh mirror."""
import base64
from dataclasses import dataclass
from graphlib import TopologicalSorter
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

from scripts import yarn_packages
from scripts.ci_data import _unique
from scripts.discovery import check_path, declaration_bytes, declaration_digest


# Standalone webpack bundle from yarn@1.22.22, package/lib/cli.js.
CLI_SHA256 = "443ed69e76443b89afddccfc9faec1ff16eb5e500979cc079c696dec4c3d94ee"
_ROOT = "dep-root"


class _Rejected(ValueError):
    """Report only a fixed failure code without paths, names or process output."""


def _check(ok, code="yarn_resolver_input"):
    if not ok:
        raise _Rejected(code)


def _local(path):
    _check(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
           and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
           and not any(":" in part for part in path.parts[1:]), "yarn_resolver_path")
    check_path(path)


def _identity(path, limit):
    _local(path)
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit, "yarn_resolver_path")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@dataclass(frozen=True)
class Runtime:
    """Bind the operator-selected Node binary and the supported Yarn distribution."""
    node: Path
    cli: Path
    identities: tuple

    @classmethod
    def pin(cls, node, cli):
        try:
            files = ((node, 192 << 20), (cli, 8 << 20))
            states = tuple(_identity(*item) for item in files)
            _check(node.name.lower() == "node.exe" if os.name == "nt" else node.name == "node",
                   "yarn_resolver_path")
            _check(cli.name == "cli.js" and os.access(node, os.X_OK), "yarn_resolver_path")
            hashes = tuple(declaration_digest(path, state[2], expected_file=state[:2])
                           for (path, _), state in zip(files, states))
            _check(hashes[1] == CLI_SHA256, "yarn_cli_mismatch")
            _check(states == tuple(_identity(*item) for item in files), "yarn_resolver_changed")
            return cls(node, cli, tuple(zip(states, hashes)))
        except _Rejected:
            raise
        except (ValueError, RuntimeError, OSError):
            raise _Rejected("yarn_resolver_path") from None

    def confirm(self):
        _check(self == Runtime.pin(self.node, self.cli), "yarn_resolver_changed")
        return self.node, self.cli


def _problem(root, records):
    """Map the whole closed graph to disposable names before touching the filesystem."""
    fields = {"name", "version", "dependencies"}
    _check(type(records) is list and 1 <= len(records) <= 128 and type(root) is dict and root.keys() == fields
           and yarn_packages.valid_name(root["name"]) and yarn_packages.valid_version(root["version"])
           and root["dependencies"])
    aliases, hashes = {}, set()
    for row in records:
        _check(type(row) is dict and row.keys() == fields | {"sha256", "shasum", "integrity"})
        name, digest, integrity = row["name"], row["sha256"], row["integrity"]
        _check(yarn_packages.valid_name(name) and name not in aliases and name != root["name"]
               and yarn_packages.valid_version(row["version"])
               and type(digest) is str and re.fullmatch("[a-f0-9]{64}", digest) and digest not in hashes
               and type(row["shasum"]) is str and re.fullmatch("[a-f0-9]{40}", row["shasum"])
               and type(integrity) is str and re.fullmatch(r"sha512-[A-Za-z0-9+/]{85}[AQgw]==", integrity))
        aliases[name] = f"dep-{len(aliases):03}"
        hashes.add(digest)

    packages, graph = {}, {}
    remaining = 1024
    for row in [root, *records]:
        name, deps = aliases.get(row["name"], _ROOT), row["dependencies"]
        _check(type(deps) is dict and len(deps) <= remaining and deps.keys() <= aliases.keys()
               and all(yarn_packages.valid_range(value) for value in deps.values()))
        remaining -= len(deps)
        graph[name] = {aliases[key]: value for key, value in deps.items()}
        packages[name] = {"name": name, "version": row["version"], "dependencies": graph[name]}
    TopologicalSorter(graph).prepare()
    # In a DAG every package must have an incoming edge from this closed selection.
    _check({child for deps in graph.values() for child in deps} == set(aliases.values()))
    packages[_ROOT]["private"] = True
    return packages


def _environment(private):
    home, temp = private / "home", private / "tmp"
    home.mkdir(mode=0o700)
    temp.mkdir(mode=0o700)
    env = dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                         "XDG_CACHE_HOME"), str(home))
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), LANG="C.UTF-8", PATH="", CI="true",
               YARN_IGNORE_PATH="1", HTTPS_PROXY="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return env


def _archive(data):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            item = tarfile.TarInfo("package/package.json")
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return out.getvalue()


def _populate(project, packages):
    mirror = project / "mirror"
    mirror.mkdir()
    (project / "safe.yarnrc").write_bytes(b'yarn-offline-mirror "./mirror"\ndisable-self-update-check true\n')
    manifests = {name: json.dumps(row, sort_keys=True).encode("ascii") for name, row in packages.items()}
    (project / "package.json").write_bytes(manifests[_ROOT])
    selectors = {name: set() for name in packages}
    for row in packages.values():
        for child, spec in row["dependencies"].items():
            selectors[child].add(f"{child}@{spec}")
    entries = {}
    lock = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n"
    for name in sorted(packages.keys() - {_ROOT}):
        version = packages[name]["version"]
        blob = _archive(manifests[name])
        filename = f"{name}-{version}.tgz"
        (mirror / filename).write_bytes(blob)
        # The URL fragment is a Yarn Classic compatibility field on generated bytes.
        fragment = hashlib.sha1(blob, usedforsecurity=False).hexdigest()
        resolved = f"https://registry.yarnpkg.com/{name}/-/{filename}#{fragment}"
        integrity = base64.b64encode(hashlib.sha512(blob).digest()).decode("ascii")
        entries.update(dict.fromkeys(selectors[name], resolved))
        lock += (f'\n{", ".join(sorted(selectors[name]))}:\n  version "{version}"\n'
                 f'  resolved "{resolved}"\n  integrity sha512-{integrity}\n')
        if deps := packages[name]["dependencies"]:
            lock += "  dependencies:\n" + "".join(f'    {key} "{spec}"\n' for key, spec in sorted(deps.items()))
    raw = lock.encode("ascii")
    (project / "yarn.lock").write_bytes(raw)
    patterns = sorted(f"{key}@{spec}" for key, spec in packages[_ROOT]["dependencies"].items())
    return manifests, raw, entries, patterns


def _read(path):
    state = _identity(path, 1 << 20)
    raw = declaration_bytes(path, 1 << 20)
    _check(_identity(path, 1 << 20) == state, "yarn_resolver_changed")
    return raw


def _contents(folder, expected):
    check_path(folder)
    remaining = set(expected)
    with os.scandir(folder) as children:
        for item in children:
            _check(item.name in remaining, "yarn_resolver_output")
            remaining.remove(item.name)
    _check(not remaining, "yarn_resolver_output")


def _result(project, manifests, lock, entries, patterns):
    _check(_read(project / "package.json") == manifests[_ROOT] and _read(project / "yarn.lock") == lock,
           "yarn_resolver_changed")
    installed = project / "node_modules"
    names = manifests.keys() - {_ROOT}
    _contents(installed, names | {".yarn-integrity"})
    for name in names:
        _contents(installed / name, {"package.json"})
        _check(_read(installed / name / "package.json") == manifests[name], "yarn_resolver_output")
    data = json.loads(_read(installed / ".yarn-integrity").decode("utf-8"), object_pairs_hook=_unique)
    _check(type(data) is dict and type(data.get("systemParams")) is str
           and re.fullmatch("[a-z0-9_-]{1,64}", data["systemParams"])
           and data == {"systemParams": data["systemParams"], "modulesFolders": ["node_modules"],
                        "flags": ["ignoreScripts"], "linkedModules": [], "topLevelPatterns": patterns,
                        "lockfileEntries": entries, "files": [], "artifacts": {}}, "yarn_resolver_output")


def _run(runtime, project, env, args, output):
    node, _ = runtime.confirm()
    result = subprocess.run([str(node), *args], cwd=project, env=env, shell=False, timeout=30,
                            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, check=False)
    runtime.confirm()
    _check(result.returncode == 0, "yarn_resolution_failed")


def verify(runtime: Runtime, root: dict, records: list[dict]) -> dict:
    """Require a frozen offline install with exactly the selected packages and descriptors."""
    try:
        _check(type(runtime) is Runtime)
        packages = _problem(root, records)
        base = Path(tempfile.gettempdir())
        _local(base)
        for folder in (base, *base.parents):
            for marker in ("package.json", "yarn.lock", "node_modules", ".yarnrc", ".npmrc", ".pnp.js"):
                try:
                    (folder / marker).lstat()
                except FileNotFoundError:
                    continue
                raise _Rejected("yarn_unsafe_temp")
        with tempfile.TemporaryDirectory(prefix="depreach-yarn-", dir=base) as directory:
            private = Path(directory)
            env = _environment(private)
            project = private / "project"
            project.mkdir()
            probe = private / "version.txt"
            with probe.open("xb") as stream:
                _run(runtime, project, env, ["--version"], stream)
            match = re.fullmatch(rb"v((?:22|24)(?:\.(?:0|[1-9][0-9]{0,5})){2})\r?\n", _read(probe))
            _check(match, "yarn_node_version")
            # Run a pinned private CommonJS copy outside the operator's package scope.
            bundle = declaration_bytes(runtime.cli, 8 << 20)
            _check(hashlib.sha256(bundle).hexdigest() == CLI_SHA256, "yarn_cli_mismatch")
            launcher = private / "cli.cjs"
            launcher.write_bytes(bundle)
            expected = _populate(project, packages)
            args = ["--no-addons", "--no-global-search-paths", str(launcher), "install", "--no-default-rc",
                    "--use-yarnrc", str(project / "safe.yarnrc"), "--offline", "--ignore-scripts",
                    "--no-bin-links", "--non-interactive", "--frozen-lockfile", "--cache-folder",
                    str(private / "cache"), "--global-folder", str(private / "global"),
                    "--link-folder", str(private / "links")]
            _run(runtime, project, env, args, subprocess.DEVNULL)
            _result(project, *expected)
            return {"node_version": match[1].decode("ascii"), "yarn_version": "1.22.22"}
    except _Rejected:
        raise
    except subprocess.TimeoutExpired:
        raise _Rejected("yarn_resolver_timeout") from None
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError,
            OverflowError, IndexError):
        raise _Rejected("yarn_resolver_input") from None
