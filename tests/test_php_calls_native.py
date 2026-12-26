"""Compare direct PHP calls with an isolated interpreter on fixed, authored programs."""
import hashlib
import os
from pathlib import Path
import subprocess

import pytest

from scripts import build_calls


_PHP = Path(os.environ.get("DEPREACH_PHP_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _PHP.is_absolute(), reason="requires an explicitly provisioned PHP CLI")
_APP = rb"""<?php
namespace App;
final class Entry {
    public static function run() { return \Demo\Bridge::route(); }
}
"""
_BRIDGE = rb"""<?php
namespace Demo;
use Demo\Codec as Alias;
final class Bridge {
    public static function route() {
        %s
    }
    %s
}
"""
_CODEC = rb"""<?php
namespace Demo;
final class Codec {
    public static function decode() { return 'decode'; }
    public static function skip() { return 'skip'; }
    %s
}
"""
_MAGIC = b"""private static function hidden() { return self::skip(); }
    public static function __callStatic($name, $args) { return self::decode(); }"""
_ROUTES = {
    "alias": b"return aLias::DECODE();",
    "helper": b"return self::helper();",
    "absolute": rb"return \Demo\Codec::skip();",
    "inactive": b"if (false) { return Alias::decode(); } return Alias::skip();",
    "dead": b"return Alias::skip(); Alias::decode();",
    "variable": b"$name = 'decode'; return Alias::$name();",
    "include": b"$file = 'included.php'; return include $file;",
    "magic": b"return Alias::hidden();",
    "signature": b"return Alias::decode('abc');",
    "throw": b"self::stop(); return Alias::decode();",
    "return_type": b"self::stop(); return Alias::decode();",
    "generator": b"return Alias::decode(); yield 1;",
    "callable": b"return Alias::decode(...);",
}


def _fixture(directory, case):
    # No external package, autoloader or scan input is used by this oracle.
    helper = b"private static function helper() { return Codec::decode(); }"
    if case == "throw":
        helper = rb"private static function stop() { throw new \RuntimeException; }"
    if case == "return_type":
        helper = b"private static function stop(): int { return 'abc'; }"
    bridge = _BRIDGE % (_ROUTES[case], helper)
    codec = _CODEC % (_MAGIC if case == "magic" else b"")
    if case == "signature":
        codec = codec.replace(b"decode()", b"decode(int $input)")
    classes = {
        r"App\Entry": ("root", _APP),
        r"Demo\Bridge": ("pkg:composer/demo/bridge@1.0.0", bridge),
        r"Demo\Codec": ("pkg:composer/demo/codec@1.2.3", codec),
    }
    files = {}
    for name, (purl, source) in classes.items():
        (directory / (name.split("\\")[-1] + ".php")).write_bytes(source)
        files[name] = {"purl": purl, "source": source, "sha256": hashlib.sha256(source).hexdigest()}
    (directory / "included.php").write_bytes(rb"<?php return \Demo\Codec::decode();")
    (directory / "oracle.php").write_bytes(rb"""<?php
require 'Entry.php';
require 'Bridge.php';
require 'Codec.php';
try {
    $result = \App\Entry::run();
    echo is_object($result) ? get_class($result) : $result;
} catch (Throwable $err) {
    echo get_class($err);
}
""")
    env = {"LANG": "C", "HOME": str(directory), "PATH": str(_PHP.parent),
           **{key: os.environ[key] for key in ("SystemRoot", "SystemDrive") if key in os.environ}}
    run = subprocess.run([_PHP, "-n", "-d", "allow_url_fopen=0", "-d", "open_basedir=.", "oracle.php"],
                         cwd=directory, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    assert run.returncode == 0, (run.stdout, run.stderr)
    return files, run.stdout.decode()


@pytest.mark.parametrize("case,expected", [
    ("alias", "decode"), ("helper", "decode"), ("absolute", "skip"), ("inactive", "skip"), ("dead", "skip"),
])
def test_direct_paths_agree_with_php(tmp_path, case, expected):
    pytest.importorskip("tree_sitter_php")
    from scripts.php_calls import analyze

    files, actual = _fixture(tmp_path, case)
    assert actual == expected
    nodes = analyze(files)
    visited, gaps = build_calls.walk(r"App\Entry::run", lambda key: (nodes[key]["calls"], nodes[key]["gaps"]))
    target = r"Demo\Codec::" + actual
    assert not gaps
    assert {key for key in visited if key.startswith("Demo\\Codec::")} == {target}
    path = [(r"App\Entry::run", 4), (r"Demo\Bridge::route", 6)]
    if case == "helper":
        path.append((r"Demo\Bridge::helper", 8))
    assert list(build_calls.trace(visited, target)) == [*path, (target, None)]


@pytest.mark.parametrize("case", ["variable", "include", "magic"])
def test_dynamic_php_dispatch_cannot_support_a_negative(tmp_path, case):
    pytest.importorskip("tree_sitter_php")
    from scripts.php_calls import analyze

    files, actual = _fixture(tmp_path, case)
    assert actual == "decode"
    nodes = analyze(files)
    visited, gaps = build_calls.walk(r"App\Entry::run", lambda key: (nodes[key]["calls"], nodes[key]["gaps"]))
    assert r"Demo\Bridge::route" in visited and gaps
    assert not any(key.startswith("Demo\\Codec::") for key in visited)


@pytest.mark.parametrize("case,expected", [
    ("signature", "TypeError"), ("throw", "RuntimeException"), ("return_type", "TypeError"),
    ("generator", "Generator"), ("callable", "Closure"),
])
def test_call_text_does_not_establish_entry_into_the_method_body(tmp_path, case, expected):
    pytest.importorskip("tree_sitter_php")
    from scripts.php_calls import analyze

    files, actual = _fixture(tmp_path, case)
    assert actual == expected
    nodes = analyze(files)
    visited, gaps = build_calls.walk(r"App\Entry::run", lambda key: (nodes[key]["calls"], nodes[key]["gaps"]))
    assert r"Demo\Codec::decode" not in visited
    if case in {"signature", "generator", "callable"}:
        assert gaps
