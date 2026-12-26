"""Compare direct Rust calls with rustc on authored inputs without running the binary."""
import os
from pathlib import Path
import re
import subprocess

import pytest


_RUSTC = Path(os.environ.get("DEPREACH_RUSTC_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _RUSTC.is_absolute(), reason="requires an explicitly provisioned rustc")
_CODEC = "pkg:cargo/codec@1.2.3"
_BRIDGE = "pkg:cargo/bridge@1.0.0"
_APP = b"fn main() { renamed_bridge::route(); }\n"
_LEAF = b"pub fn decode() {}\npub fn skip() {}\n"
_FEATURE = b"""use renamed_codec::decode as unpack;
#[cfg(feature = "decode")]
pub fn route() { unpack(); }
#[cfg(not(feature = "decode"))]
pub fn route() { renamed_codec::skip(); }
"""
_MACRO = b"""macro_rules! invoke { () => { renamed_codec::decode() }; }
pub fn route() { invoke!(); }
"""
_SHADOW = b"""use renamed_codec::decode as unpack;
pub fn route() { let unpack = renamed_codec::skip; unpack(); }
"""


def _compile(directory, name, source, *options):
    env = {
        "PATH": str(_RUSTC.parent), "LANG": "C.UTF-8",
        **{key: str(directory) for key in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR")},
        **{key: os.environ[key] for key in ("SystemRoot", "SystemDrive") if key in os.environ},
    }
    path = directory / f"{name}.rs"
    path.write_bytes(source)
    # Emit library archives for --extern. The binary crate stops at MIR.
    emit = ["--emit=mir"] if name == "app" else ["--crate-type=rlib", "--emit=mir,link"]
    run = subprocess.run([_RUSTC, path, "--edition=2021", "-L", "dependency=.", *emit, *options],
                         cwd=directory, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert run.returncode == 0, run.stderr.decode(errors="replace")
    return (directory / f"{name}.mir").read_text(encoding="utf-8")


@pytest.mark.parametrize("bridge,enabled,expected,line", [
    pytest.param(_FEATURE, True, "decode", 3, id="enabled-alias"),
    pytest.param(_FEATURE, False, "skip", 5, id="disabled-alias"),
    pytest.param(_MACRO, False, "decode", None, id="macro-gap"),
    pytest.param(_SHADOW, False, "skip", None, id="shadowed-alias-gap"),
])
def test_approved_calls_against_compiler(tmp_path, bridge, enabled, expected, line):
    pytest.importorskip("tree_sitter_rust")
    from scripts.rust_calls import analyze

    _compile(tmp_path, "codec", _LEAF)
    cfg = ["--cfg", 'feature="decode"'] if enabled else []
    route = _compile(tmp_path, "bridge", bridge, "--extern", "renamed_codec=libcodec.rlib", *cfg)
    entry = _compile(tmp_path, "app", _APP, "--extern", "renamed_bridge=libbridge.rlib")
    # rustc can omit the crate prefix in the textual MIR of these single-call bodies.
    assert re.search(r"\broute\(\) ->", entry)
    assert re.findall(r"\b(decode|skip)\(\) ->", route) == [expected]
    nodes = analyze({
        "root": {"source": _APP, "features": frozenset(), "aliases": {"renamed_bridge": _BRIDGE}},
        _BRIDGE: {"source": bridge, "features": frozenset(["decode"] if enabled else []),
                  "aliases": {"renamed_codec": _CODEC}},
        _CODEC: {"source": _LEAF, "features": frozenset(), "aliases": {}},
    })
    main = nodes["root", "main"]
    assert main["calls"] == [((_BRIDGE, "route"), 1)] and not main["gaps"]
    body = nodes[_BRIDGE, "route"]
    if line is None:
        assert body["gaps"] and not body["calls"]
    else:
        assert body["calls"] == [((_CODEC, expected), line)] and not body["gaps"]


@pytest.mark.parametrize("dispatch", ["generic", "drop"])
def test_implicit_and_trait_dispatch_do_not_settle_the_free_function(tmp_path, dispatch):
    pytest.importorskip("tree_sitter_rust")
    from scripts import build_calls, rust_calls

    if dispatch == "generic":
        bridge = b"""pub trait Run { fn route(); }
impl Run for () { fn route() {} }
pub fn route() {}
"""
        app = b"""use renamed_bridge::Run;
fn via<renamed_bridge: Run>() { renamed_bridge::route(); }
fn main() { via::<()>(); }
"""
    else:
        bridge = b"""pub struct Trigger;
impl Drop for Trigger { fn drop(&mut self) { route(); } }
pub fn route() {}
"""
        app = b"fn main() { let _ = renamed_bridge::Trigger; }"
    lib = _compile(tmp_path, "bridge", bridge)
    entry = _compile(tmp_path, "app", app, "--extern", "renamed_bridge=libbridge.rlib")
    if dispatch == "generic":
        assert re.search(r"<renamed_bridge as (?:bridge::)?Run>::route\(\) ->", entry)
    else:
        assert "drop(" in entry and re.search(r"\broute\(\) ->", lib)
    nodes = rust_calls.analyze({
        "root": {"source": app, "features": frozenset(), "aliases": {"renamed_bridge": _BRIDGE}},
        _BRIDGE: {"source": bridge, "features": frozenset(), "aliases": {}},
    })
    visited, gaps = build_calls.walk(("root", "main"), lambda key: (nodes[key]["calls"], nodes[key]["gaps"]))
    assert (_BRIDGE, "route") not in visited
    assert gaps
