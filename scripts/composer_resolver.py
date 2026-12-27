"""Reproduce a closed dependency selection in a fresh, metadata-only Composer project.

The caller supplies trusted PHP and Composer installations outside the checkout.
Only anonymous names and validated version expressions enter the native solver.
No package contents, project config, install hooks or client credentials are used.
"""
from graphlib import TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from scripts import composer_graph
from scripts.discovery import check_path, declaration_bytes


PHAR_SHA256 = "564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de"  # Composer 2.11.4
_LIMIT = 128
_DISABLED = ("exec,system,shell_exec,passthru,popen,proc_open,pcntl_exec,fsockopen,pfsockopen,"
             "stream_socket_client,socket_connect,curl_exec,curl_multi_exec")


class _Rejected(ValueError):
    pass


def _check(condition, code="composer_resolver_input"):
    if not condition:
        raise _Rejected(code)


def _problem(root, records):
    _check(type(root) is dict and root.keys() == {"require", "require-dev"}
           and type(records) is list and 1 <= len(records) <= _LIMIT)
    names = set()
    for row in records:
        _check(type(row) is dict and row.keys() == {"name", "version", "scope", "require"})
        name, version = row["name"], row["version"]
        _check(composer_graph._name(name) == name and name not in names and row["scope"] in ("runtime", "dev"))
        _check(type(version) is str and composer_graph._VERSION.fullmatch(version) and not version.startswith("v"))
        names.add(name)
    aliases = {name: f"depreach/p{i}" for i, name in enumerate(sorted(names))}

    def links(values):
        _check(type(values) is dict and len(values) <= _LIMIT)
        for key, spec in values.items():
            _check(type(key) is str and key in names and type(spec) is str and len(spec) <= 256
                   and (spec == "*" or composer_graph._VERSION.fullmatch(spec)
                        or composer_graph._NEXT.fullmatch(spec) or composer_graph._WILDCARD.fullmatch(spec)))
        return {aliases[key]: values[key] for key in sorted(values)}

    direct, dev = links(root["require"]), links(root["require-dev"])
    _check((direct or dev) and not direct.keys() & dev.keys())
    packages, expected, graph = [], {"packages": {}, "packages-dev": {}}, {}
    for row in sorted(records, key=lambda item: item["name"]):
        name, requirements = aliases[row["name"]], links(row["require"])
        package = {"name": name, "version": row["version"], "type": "library"}
        if requirements:
            package["require"] = requirements
        packages.append(package)
        section = "packages" if row["scope"] == "runtime" else "packages-dev"
        expected[section][name] = package
        graph[name] = requirements
    TopologicalSorter(graph).prepare()
    manifest = {
        "name": "depreach/root", "version": "1.0.0", "require": direct, "require-dev": dev,
        "repositories": [{"packagist.org": False}, {"type": "package", "package": packages}],
        "config": {"allow-plugins": False, "use-parent-dir": False},
    }
    return json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("ascii"), expected


def _local(path):
    _check(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
           and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
           and not any(":" in part for part in path.parts[1:]), "composer_resolver_path")


def _identity(path):
    check_path(path)
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "composer_resolver_path")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _tools(php, phar):
    _local(php)
    _local(phar)
    # Ubuntu commonly provides /usr/bin/php through update-alternatives.
    if os.name == "posix" and php == Path("/usr/bin/php"):
        php = php.resolve(strict=True)
    name = r"php\.exe" if os.name == "nt" else r"php(?:[0-9]+\.[0-9]+)?"
    _check(re.fullmatch(name, php.name) and os.access(php, os.X_OK)
           and phar.suffix == ".phar", "composer_resolver_path")
    state = _identity(php), _identity(phar)
    raw = declaration_bytes(phar, 8 << 20)
    _check(hashlib.sha256(raw).hexdigest() == PHAR_SHA256, "composer_phar_digest")
    return php, state


def _environment(private):
    home, temp, empty = (private / name for name in ("home", "tmp", "bin"))
    for directory in (home, temp, empty):
        directory.mkdir(mode=0o700)
    env = dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME",
                         "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "COMPOSER_HOME"), str(home))
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), PATH=str(empty), COMPOSER_DISABLE_NETWORK="1",
               COMPOSER_NO_INTERACTION="1", COMPOSER_ROOT_VERSION="1.0.0", COMPOSER_MEMORY_LIMIT="256M")
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return env


def _command(php, phar):
    # Ignore both project and user ini files. Load only distribution modules
    # from the trusted interpreter as needed by the standalone PHAR.
    modules = (["-d", f"extension_dir={php.parent / 'ext'}", "-d", "extension=openssl"]
               if os.name == "nt" else ["-d", "extension=phar", "-d", "extension=iconv",
                                         "-d", "extension=ctype", "-d", "extension=tokenizer"])
    return [str(php), "-n", *modules, "-d", "allow_url_fopen=0", "-d", "memory_limit=256M",
            "-d", "disable_functions=" + _DISABLED, str(phar), "update", "--no-install", "--no-plugins",
            "--no-scripts", "--no-audit", "--no-interaction", "--no-progress", "--no-cache"]


def _check_lock(raw, expected):
    code = "composer_resolver_output"
    try:
        lock = composer_graph._parse(raw)
    except ValueError:
        raise _Rejected(code) from None
    _check(lock.keys() <= composer_graph._LOCK_KEYS and lock.get("aliases") == []
           and lock.get("platform") == {} and lock.get("platform-dev") == {}
           and lock.get("minimum-stability") == "stable" and lock.get("stability-flags") == {}
           and lock.get("prefer-stable") is False and lock.get("prefer-lowest") is False, code)
    for section, packages in expected.items():
        rows = lock.get(section)
        _check(type(rows) is list and len(rows) == len(packages), code)
        seen = set()
        for row in rows:
            _check(type(row) is dict and type(row.get("name")) is str
                   and row["name"] not in seen and row == packages.get(row["name"]), code)
            seen.add(row["name"])


def verify(php: Path, phar: Path, root: dict, records: list[dict]) -> None:
    """Require the native solver to reproduce every version, constraint and scope."""
    try:
        manifest, expected = _problem(root, records)
        binary, state = _tools(php, phar)
        base = Path(tempfile.gettempdir())
        _local(base)
        check_path(base)
        for folder in (base, *base.parents):
            for marker in ("composer.json", "composer.lock", "auth.json", "vendor", ".git"):
                try:
                    (folder / marker).lstat()
                except FileNotFoundError:
                    continue
                raise _Rejected("composer_unsafe_temp")
        with tempfile.TemporaryDirectory(prefix="depreach-composer-", dir=base) as directory:
            private = Path(directory)
            project = private / "project"
            project.mkdir(mode=0o700)
            source, output = project / "composer.json", project / "composer.lock"
            source.write_bytes(manifest)
            original = _identity(source)
            env = _environment(private)
            _check(state == (_identity(binary), _identity(phar)), "composer_resolver_changed")
            result = subprocess.run(_command(binary, phar), cwd=project, env=env, shell=False, check=False,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=30)
            _check(result.returncode == 0, "composer_resolution_failed")
            _check((binary, state) == _tools(php, phar) and original == _identity(source)
                   and declaration_bytes(source, 1 << 20) == manifest, "composer_resolver_changed")
            _check({p.name for p in project.iterdir()} == {"composer.json", "composer.lock"},
                   "composer_resolver_output")
            _identity(output)
            _check_lock(declaration_bytes(output, 1 << 20), expected)
    except _Rejected:
        raise
    except subprocess.TimeoutExpired:
        raise _Rejected("composer_resolver_timeout") from None
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError):
        raise _Rejected("composer_resolver_input") from None
