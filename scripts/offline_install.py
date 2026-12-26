"""Standalone install.py copied from a trusted DepReach wheel. Standard library only.

Authenticate this script independently *before* running it with Python -I.
The supplied manifest digest authenticates the exact wheel set, whose metadata,
compatibility tags and dependency closure were checked by the bundle builder.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import stat
import struct
import subprocess
import sys
import sysconfig
import tempfile
import time
import zipfile
from contextlib import contextmanager
from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path


_MIB = 1024 * 1024
_MAX_WHEELS = 256
_MAX_WHEEL = 64 * _MIB
_MAX_TOTAL = 512 * _MIB
_MAX_ARCHIVE = _MAX_TOTAL + 3 * _MIB
_LOCAL_HEADER = struct.Struct("<4s5H3I2H")
_SHA = re.compile(r"[a-f0-9]{64}")
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_VERSION = re.compile(r"(?:[0-9]+!)?[0-9][A-Za-z0-9_.+]*")
_TAG = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*")
PARSER_EXTRAS = ("node", "php", "ruby", "rust")
_PARSER_WHEELS = {"tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript",
                  "tree-sitter-php", "tree-sitter-ruby", "tree-sitter-rust"}
_KEYS = {"schema_version", "format", "platform", "installer_sha256", "wheels"}
_WHEEL_KEYS = {"name", "version", "filename", "sha256", "size"}


class _Rejected(Exception):
    """Only fixed diagnostic codes cross the CLI boundary."""


def _require(condition, code):
    if not condition:
        raise _Rejected(code)


def platform_id() -> dict:
    """Match the exact interpreter, extension ABI, platform and system runtime."""
    code = "unsupported_platform"
    _require(sys.version_info >= (3, 10) and sys.version_info.releaselevel == "final"
             and EXTENSION_SUFFIXES and "_PYTHON_HOST_PLATFORM" not in os.environ, code)
    target = sysconfig.get_platform()
    if sys.platform == "linux":
        libc = os.confstr("CS_GNU_LIBC_VERSION")
        _require(libc and re.fullmatch(r"glibc [0-9]+\.[0-9]+", libc), code)
        runtime = libc.replace(" ", "-")
    elif sys.platform == "win32":
        runtime = "windows-%d.%d" % sys.getwindowsversion()[:2]
    elif sys.platform == "darwin":
        version = platform.mac_ver()[0]
        _require(re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", version), code)
        runtime = "macos-" + version
    else:
        raise _Rejected(code)
    machine = target.removeprefix("win-") if sys.platform == "win32" else os.uname().machine
    result = {
        "python": "%d.%d.%d" % sys.version_info[:3], "implementation": sys.implementation.name,
        "platform": target, "machine": machine.lower(), "os": sys.platform, "runtime": runtime,
        "abi": EXTENSION_SUFFIXES[0].lstrip(".").rsplit(".", 1)[0],
    }
    _require(all(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value) for value in result.values()), code)
    return result


def _safe_path(path):
    code = "unsafe_path"
    _require(path.is_absolute() and not str(path).startswith(("\\\\", "//"))
             and str(path).isprintable() and ".." not in path.parts, code)
    for part in path.parts[1:]:
        _require(":" not in part and not part.endswith((" ", "."))
                 and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", part), code)


def _ordinary(path, *, directory=False):
    _safe_path(path)
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        _require(not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
                 and (stat.S_ISDIR(info.st_mode) if directory or entry != path
                      else stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "unsafe_path")
    return info


def _exact(folder, names):
    _ordinary(folder, directory=True)
    expected = set(names)
    with os.scandir(folder) as listing:
        for entry in listing:
            _require(entry.name in expected, "bundle_contents")
            expected.remove(entry.name)
    _require(not expected, "bundle_contents")


def _verified(path, digest, *, size=None, output=None, limit=None):
    """Hash a bounded regular file, optionally staging those very bytes for pip."""
    before = _ordinary(path)
    if limit is None:
        limit = _MIB if size is None else _MAX_WHEEL
    _require(0 < before.st_size <= limit
             and (size is None or before.st_size == size), "size_mismatch")
    result = bytearray()
    sha = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _require(os.path.samestat(before, os.fstat(stream.fileno())), "unsafe_path")
        remaining = before.st_size
        while remaining:
            data = stream.read(min(_MIB, remaining))
            _require(data, "size_mismatch")
            remaining -= len(data)
            sha.update(data)
            if output is not None:
                output.write(data)
            elif size is None:
                result.extend(data)
        _require(not stream.read(1), "size_mismatch")
    after = _ordinary(path)
    _require(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns
             and before.st_size == after.st_size and sha.hexdigest() == digest, "hash_mismatch")
    return result


def _unique(items):
    result = {}
    for key, value in items:
        _require(key not in result, "invalid_manifest")
        result[key] = value
    return result


def _wheel(row, previous):
    code = "invalid_wheel"
    _require(isinstance(row, dict) and row.keys() == _WHEEL_KEYS
             and type(row["size"]) is int and 0 < row["size"] <= _MAX_WHEEL
             and all(isinstance(row[k], str) for k in ("name", "version", "filename", "sha256"))
             and _SHA.fullmatch(row["sha256"]), code)
    name, version, filename = row["name"], row["version"], row["filename"]
    _require(previous < name and name != "pip" and _NAME.fullmatch(name) and _VERSION.fullmatch(version)
             and filename.endswith(".whl") and len(filename) <= 255, code)
    fields = filename[:-4].split("-")
    _require(len(fields) in (5, 6) and re.fullmatch(r"[A-Za-z0-9]+(?:[._]+[A-Za-z0-9]+)*", fields[0])
             and re.sub(r"[._]+", "-", fields[0]).lower() == name and fields[1] == version
             and (len(fields) == 5 or re.fullmatch(r"[0-9][A-Za-z0-9_]*", fields[2]))
             and all(_TAG.fullmatch(tag) for tag in fields[-3:]), code)


def _verify(root, digest):
    _exact(root, ("install.py", "manifest.json", "wheels"))
    raw = _verified(root / "manifest.json", digest)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise _Rejected("invalid_manifest") from None
    _require(isinstance(doc, dict) and type(doc.get("schema_version")) is int, "invalid_manifest")
    if doc["schema_version"] == 1:
        _require(doc.keys() == _KEYS | {"node"} and type(doc["node"]) is bool, "invalid_manifest")
    else:
        _require(doc["schema_version"] == 2 and doc.keys() == _KEYS | {"extras"}
                 and doc["extras"] == list(PARSER_EXTRAS), "invalid_manifest")
    _require(doc["format"] == "depreach.offline" and isinstance(doc["installer_sha256"], str)
             and _SHA.fullmatch(doc["installer_sha256"]) and isinstance(doc["wheels"], list)
             and 0 < len(doc["wheels"]) <= _MAX_WHEELS, "invalid_manifest")
    _verified(root / "install.py", doc["installer_sha256"])
    _require(doc["platform"] == platform_id(), "platform_mismatch")
    rows = doc["wheels"]
    previous, total = "", 0
    for row in rows:
        _wheel(row, previous)
        previous = row["name"]
        total += row["size"]
        _require(total <= _MAX_TOTAL, "size_limit")
    _require(sum(row["name"] == "depreach" for row in rows) == 1, "missing_depreach")
    if doc["schema_version"] == 2:
        _require(_PARSER_WHEELS <= {row["name"] for row in rows}, "missing_parser_wheel")
    folder = root / "wheels"
    _exact(folder, (row["filename"] for row in rows))
    for row in rows:
        _verified(folder / row["filename"], row["sha256"], size=row["size"])
    return rows


def _archive_directory(stream):
    """Bound the central directory before zipfile materializes entries. No ZIP64 or comments."""
    code = "invalid_archive"
    end = struct.Struct("<4s4H2LH")
    length = stream.seek(0, os.SEEK_END)
    _require(length > end.size + 20, code)
    stream.seek(-end.size, os.SEEK_END)
    signature, disk, first, count, total, size, offset, comment = end.unpack(stream.read(end.size))
    _require(signature == b"PK\x05\x06" and not disk and not first and not comment
             and 3 <= count == total <= _MAX_WHEELS + 2 and 0 < size <= _MIB
             and offset + size + end.size == length, code)
    stream.seek(-end.size - 20, os.SEEK_END)
    _require(stream.read(4) != b"PK\x06\x07", code)
    return count, offset


def _stage_archive(stream, root):
    """Copy only bounded regular files to fixed destinations. Archive code is never imported."""
    count, end = _archive_directory(stream)
    code = "invalid_archive"
    names = set()
    offset = 0
    manifest_sha = None
    with zipfile.ZipFile(stream, "r", allowZip64=False) as archive:
        files = archive.infolist()
        _require(len(files) == count and not archive.comment, code)
        (root / "wheels").mkdir(mode=0o700)
        for info in sorted(files, key=lambda entry: entry.header_offset):
            name = info.orig_filename
            mode = info.external_attr >> 16
            _require(name == info.filename and name.isascii() and name.lower() not in names
                     and not info.flag_bits and not info.extra and not info.comment and not info.volume
                     and not info.external_attr & 0x410 and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                     and info.compress_type == zipfile.ZIP_STORED and info.file_size == info.compress_size
                     and info.header_offset == offset, code)
            names.add(name.lower())
            if name in ("depreach/manifest.json", "depreach/install.py"):
                destination = root / name.split("/")[1]
                _require(0 < info.file_size <= _MIB, code)
            else:
                match = re.fullmatch(r"depreach/wheels/([a-zA-Z0-9][a-zA-Z0-9_.!+-]{0,250}\.whl)", name)
                _require(match and 0 < info.file_size <= _MAX_WHEEL, code)
                destination = root / "wheels" / match[1]
                _safe_path(destination)
            # Only the builder's contiguous, uncompressed layout is supported.
            stream.seek(offset)
            local = _LOCAL_HEADER.unpack(stream.read(_LOCAL_HEADER.size))
            _require(local[:4] == (b"PK\x03\x04", info.extract_version, 0, zipfile.ZIP_STORED)
                     and local[6:] == (info.CRC, info.compress_size, info.file_size, len(name), 0)
                     and stream.read(len(name)) == name.encode("ascii"), code)
            offset += _LOCAL_HEADER.size + len(name) + info.file_size
            _require(offset <= end, code)
            manifest = hashlib.sha256() if name == "depreach/manifest.json" else None
            with archive.open(info) as source, destination.open("xb") as target:
                size = 0
                while block := source.read(_MIB):
                    size += len(block)
                    _require(size <= info.file_size, code)
                    if manifest is not None:
                        manifest.update(block)
                    target.write(block)
                _require(size == info.file_size, code)
            if manifest is not None:
                manifest_sha = manifest.hexdigest()
        _require(offset == end, code)
    _require(manifest_sha and "depreach/install.py" in names, code)
    return manifest_sha


@contextmanager
def _archive(path, digest):
    """Authenticate one private snapshot before parsing any ZIP structure."""
    _require(".." not in path.parts, "unsafe_path")
    with tempfile.TemporaryDirectory(prefix="depreach-zip-") as directory:
        root = Path(directory).absolute()
        _ordinary(root, directory=True)
        with tempfile.TemporaryFile(dir=root) as snapshot:
            _verified(path.absolute(), digest, output=snapshot, limit=_MAX_ARCHIVE)
            try:
                manifest_sha = _stage_archive(snapshot, root)
            except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, RuntimeError,
                    NotImplementedError, ValueError, struct.error):
                raise _Rejected("invalid_archive") from None
        yield root, _verify(root, manifest_sha)


def _environment(work):
    home, temp, empty = (work / name for name in ("home", "tmp", "bin"))
    for path in (home, temp, empty):
        path.mkdir(mode=0o700)
    env = {key: str(home) for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
                                      "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")}
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), PATH=str(empty),
               PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", PIP_CONFIG_FILE=os.devnull)
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return env


# -S prevents sitecustomize and .pth execution after installation. Python <3.14
# also skips venv prefix detection with -S, so supply the prefix explicitly.
_PIP_CHECK = """import os, runpy, site, sys
sys.prefix = sys.exec_prefix = sys.argv.pop(1)
sys.path.extend(p for p in site.getsitepackages([sys.prefix]) if os.path.basename(p) == 'site-packages')
runpy.run_module('pip', run_name='__main__', alter_sys=True)
"""


def _install(root, rows, target):
    _safe_path(target)
    _ordinary(target.parent, directory=True)
    _require(not target.is_relative_to(root) and os.pathsep not in str(target), "invalid_destination")
    try:
        target.lstat()
    except FileNotFoundError:
        pass
    else:
        raise _Rejected("destination_exists")
    _require(sys.executable and Path(sys.executable).is_absolute(), "invalid_interpreter")
    with tempfile.TemporaryDirectory(prefix="depreach-install-", dir=target.parent) as scratch:
        work = Path(scratch)
        env = _environment(work)
        requirements = work / "requirements.txt"
        with requirements.open("x", encoding="ascii", newline="\n") as lines:
            for row in rows:
                copy = work / row["filename"]
                with copy.open("xb") as stream:
                    _verified(root / "wheels" / copy.name, row["sha256"], size=row["size"], output=stream)
                lines.write(f"{row['name']} @ {copy.as_uri()} --hash=sha256:{row['sha256']}\n")

        # Claim a fresh path atomically. Never recursively delete an environment,
        # even if a command fails or its location has since been replaced.
        target.mkdir(mode=0o700)
        original = _ordinary(target, directory=True)
        deadline = time.monotonic() + 300

        def run(command, code):
            _require(os.path.samestat(original, _ordinary(target, directory=True)), "unsafe_path")
            timeout = deadline - time.monotonic()
            _require(timeout > 0, "timeout")
            try:
                result = subprocess.run(command, cwd=work, env=env, shell=False, check=False,
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=timeout)
            except subprocess.TimeoutExpired:
                raise _Rejected("timeout") from None
            except (OSError, subprocess.SubprocessError):
                raise _Rejected(code) from None
            _require(result.returncode == 0, code)
            _require(os.path.samestat(original, _ordinary(target, directory=True)), "unsafe_path")

        run([sys.executable, "-I", "-m", "venv", "--copies", str(target)], "venv_failed")
        python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        executable = _ordinary(python)
        flags = ["--isolated", "--disable-pip-version-check", "--no-input"]
        run([str(python), "-I", "-m", "pip", *flags, "install", "--no-index", "--no-cache-dir",
             "--no-deps", "--only-binary=:all:", "--require-hashes", "--force-reinstall",
             "--no-compile", "-r", str(requirements)], "pip_install_failed")
        _require(os.path.samestat(executable, _ordinary(python)), "unsafe_path")
        run([str(python), "-I", "-S", "-c", _PIP_CHECK, str(target), *flags, "check"], "pip_check_failed")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _Rejected("invalid_arguments")


def main(argv=None) -> int:
    parser = _Parser(prog="install.py", allow_abbrev=False)
    parser.add_argument("--archive", type=Path, action="append", help="Portable ZIP from the offline builder")
    parser.add_argument("--sha256", required=True, action="append",
                        help="Trusted SHA-256 of the entire ZIP or, for a directory, of manifest.json")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="count")
    mode.add_argument("--venv", action="append", metavar="ABSOLUTE_NEW_DIRECTORY")
    try:
        args = parser.parse_args(argv)
        _require(len(args.sha256) == 1 and _SHA.fullmatch(args.sha256[0])
                 and (not args.archive or len(args.archive) == 1)
                 and (args.check == 1 or (args.venv and len(args.venv) == 1)), "invalid_arguments")
        if args.archive:
            with _archive(args.archive[0], args.sha256[0]) as (root, rows):
                if args.venv:
                    _install(root, rows, Path(args.venv[0]))
        else:
            script = Path(__file__)
            _require(script.name == "install.py", "unexpected_installer")
            rows = _verify(script.parent, args.sha256[0])
            if args.venv:
                _install(script.parent, rows, Path(args.venv[0]))
        print("verified" if args.check else "installed")
        return 0
    except _Rejected as error:
        print(str(error), file=sys.stderr)
        return 2 if str(error) == "invalid_arguments" else 1
    except (OSError, ValueError, KeyError, OverflowError):
        print("io_error", file=sys.stderr)
        return 1


if __name__ == "__main__":
    if not sys.flags.isolated:
        sys.exit("isolated_python_required")
    sys.exit(main())
