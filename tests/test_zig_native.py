"""Compare authored inert archives with Zig's local package cache, without a build."""
import gzip
import io
import os
from pathlib import Path
import subprocess
import tarfile
import zlib

import pytest

from scripts import zig_archive, zig_manifest


_ZIG = Path(os.environ.get("DEPREACH_ZIG_BINARY", ""))
pytestmark = pytest.mark.skipif(not _ZIG.is_absolute(), reason="requires explicitly provisioned Zig 0.15.2")
_COMMIT = "e" * 40


def _archive(*, name="demo", paths='"build.zig.zon", "src"', fingerprint=True, crlf=False,
             wrapper="demo-1", content=b"one", other=b"two", reverse=False, global_comment=False,
             directories=False, long_path=False):
    fp = zlib.crc32(name.encode()) << 32 | 0x12345678
    fields = f".fingerprint=0x{fp:016x}," if fingerprint else ""
    literal = f'@"{name}"' if "-" in name else name
    zon = (f'.{{ .name=.{literal}, .version="1.0.0", {fields}\n'
           f'.dependencies=.{{}}, .paths=.{{{paths}}},\n}}\n')
    if crlf:
        zon = zon.replace("\n", "\r\n")
    nested = "src/" + ("lib" * 29 if long_path else "lib") + "/entry.txt"
    files = [("src/info.txt", content), ("build.zig.zon", zon.encode()), (nested, b"three"),
             ("src2/info.txt", other), ("README.md", b""), ("a.txt", "π".encode())]
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        if global_comment:
            row = tarfile.TarInfo("pax_global_header")
            row.type = b"g"
            body = f"52 comment={_COMMIT}\n".encode()
            row.size = len(body)
            tar.addfile(row, io.BytesIO(body))
        if directories:
            for path in (wrapper, wrapper + "/src", wrapper + "/src/lib", wrapper + "/empty"):
                row = tarfile.TarInfo(path)
                row.type = tarfile.DIRTYPE
                row.mode = 0o775
                tar.addfile(row)
        for path, body in reversed(files) if reverse else files:
            row = tarfile.TarInfo(f"{wrapper}/{path}")
            row.size = len(body)
            tar.addfile(row, io.BytesIO(body))
    return gzip.compress(stream.getvalue(), mtime=0)


def _fetch(folder, data, *, success=True):
    folder.mkdir()
    local = folder / "authored.tar.gz"
    local.write_bytes(data)
    cache = folder / "cache"
    for subdir in ("tmp", "p"):
        (cache / subdir).mkdir(parents=True)
    env = {"HOME": str(folder), "USERPROFILE": str(folder), "PATH": "", "NO_COLOR": "1"}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    result = subprocess.run([_ZIG, "fetch", local.name, "--global-cache-dir", cache.name],
                            cwd=folder, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    if not success:
        assert result.returncode and b"build.zig.zon" in result.stderr
        return None
    assert result.returncode == 0, result.stderr.decode(errors="replace")[:400]
    package, = (cache / "p").iterdir()
    assert package.is_dir() and package.name.encode() in result.stdout + result.stderr
    return package


@pytest.mark.parametrize("options", [
    {}, {"paths": '""'}, {"paths": '"build.zig.zon"'}, {"paths": '"src/info.txt", "build.zig.zon"'},
    {"paths": '"build.zig.zon", "src/lib", "README.md", "a.txt"'}, {"crlf": True}, {"name": "_sample"},
    {"content": bytes(range(256)) * 300}, {"directories": True, "global_comment": True}, {"long_path": True},
])
def test_frozen_local_archive_matches_native_token(tmp_path, options):
    version = subprocess.run([_ZIG, "version"], capture_output=True, timeout=15, check=True)
    assert version.stdout.strip() == b"0.15.2"
    raw = _archive(**options)
    native = _fetch(tmp_path / "input", raw)
    manifest, token, _ = zig_archive.inspect(raw, _COMMIT)
    assert token == native.name
    total = sum(path.stat().st_size for path in native.rglob("*") if path.is_file())
    assert zig_manifest.identity(token) == (manifest["name"], "1.0.0", manifest["fingerprint"], total)


@pytest.mark.parametrize("change,equal", [
    ({"content": b"two"}, False), ({"other": b"modified"}, True),
    ({"wrapper": "renamed"}, True), ({"reverse": True}, True),
])
def test_distinguish_selected_content_from_transport_bytes(tmp_path, change, equal):
    first, second = _archive(), _archive(**change)
    assert first != second
    native = [_fetch(tmp_path / str(index), data).name for index, data in enumerate((first, second))]
    assert (native[0] == native[1]) is equal
    assert native == [zig_archive.inspect(data, _COMMIT)[1] for data in (first, second)]


@pytest.mark.parametrize("options,accepted", [
    ({"paths": ""}, False), ({"name": "dash-name"}, False), ({"fingerprint": False}, True),
    ({"paths": '"src"'}, True),
])
def test_refuse_ambiguous_or_unbound_manifest(tmp_path, options, accepted):
    raw = _archive(**options)
    native = _fetch(tmp_path / "input", raw, success=accepted)
    if "fingerprint" in options:
        assert native.name.startswith("demo-1.0.0-AAAAA")
    elif accepted:
        assert not (native / "build.zig.zon").exists()
    with pytest.raises(ValueError):
        zig_archive.inspect(raw, _COMMIT)
