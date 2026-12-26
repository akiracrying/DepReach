"""Compare modeled calls with TracePoint on fixed, authored programs only."""
import hashlib
import os
from pathlib import Path
import subprocess

import pytest

from scripts import build_calls


_RUBY = Path(os.environ.get("DEPREACH_RUBY_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _RUBY.is_absolute(), reason="requires an explicitly provisioned Ruby CLI")
_APP = b"""class App
  def self.run
    Bridge.route
  end
end
"""
_BRIDGE = b"""module Bridge
  def self.route
    %s
  end
  def self.helper
    %s
  end
end
"""
_CODEC = b"""class Codec
  def self.decode
    :decoded
  end
  def self.skip
    :skipped
  end
end
"""
_SHADOW = b"""class Bridge::Codec
  def self.decode
    :shadow
  end
end
"""
_ROUTES = {
    "direct": b"Codec.decode",
    "absolute": b"::Codec.decode()",
    "helper": b"self.helper()",
    "inactive": b"if false then Codec.decode end; Codec.skip",
    "unless_nil": b"unless nil then Codec.skip else Codec.decode end",
    "dead": b"return Codec.skip; Codec.decode",
    "send": b"Codec.send(:decode)",
    "block": b"[1].each { Codec.decode }",
    "load": b"require_relative 'extension'",
    "argument": b"Codec.decode(1)",
    "exception": b"self.helper; Codec.decode",
    "shadow": b"Codec.decode",
    "qualified": b"::Codec.decode",
}
_ORACLE = b"""require_relative 'app'
require_relative 'bridge'
require_relative 'codec'
%s
trace = TracePoint.new(:call) do |event|
  if event.self.is_a?(Module) && %%w[App Bridge Codec Bridge::Codec].include?(event.self.name)
    puts "#{event.self.name}.#{event.method_id}"
  end
end
begin
  trace.enable { App.run }
rescue ArgumentError, RuntimeError => error
  puts error.class.name
end
"""


def _fixture(directory, case):
    helper = b"raise 'stop'" if case == "exception" else b"Codec.decode"
    classes = {
        "App": ("root", "app.rb", _APP),
        "Bridge": ("pkg:gem/demo-bridge@1.0.0", "bridge.rb", _BRIDGE % (_ROUTES[case], helper)),
        "Codec": ("pkg:gem/demo-codec@1.2.3", "codec.rb", _CODEC),
    }
    shadow = case in {"shadow", "qualified"}
    if shadow:
        classes["Bridge::Codec"] = ("pkg:gem/demo-bridge@1.0.0", "nested.rb", _SHADOW)
    files = {}
    for owner, (purl, name, source) in classes.items():
        (directory / name).write_bytes(source)
        files[owner] = {"purl": purl, "source": source, "sha256": hashlib.sha256(source).hexdigest()}
    (directory / "extension.rb").write_bytes(b"Codec.decode\n")
    (directory / "oracle.rb").write_bytes(_ORACLE % (b"require_relative 'nested'" if shadow else b""))
    env = {"LANG": "C", "HOME": str(directory), "PATH": str(_RUBY.parent),
           **{key: os.environ[key] for key in ("SystemRoot", "SystemDrive") if key in os.environ}}
    run = subprocess.run([_RUBY, "--disable-gems", "oracle.rb"], cwd=directory, env=env,
                         stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    assert run.returncode == 0, (run.stdout, run.stderr)
    return files, run.stdout.decode().splitlines()


def _walk(files):
    pytest.importorskip("tree_sitter_ruby")
    from scripts.ruby_calls import analyze

    nodes = analyze(files)
    return build_calls.walk("App.run", lambda key: (nodes[key]["calls"], nodes[key]["gaps"]))


@pytest.mark.parametrize("case", ["direct", "absolute", "helper", "inactive", "unless_nil", "dead", "qualified"])
def test_direct_path_matches_ruby_trace(tmp_path, case):
    files, actual = _fixture(tmp_path, case)
    target = "Codec.skip" if case in {"dead", "inactive", "unless_nil"} else "Codec.decode"
    path = [("App.run", 3), ("Bridge.route", 3)]
    if case == "helper":
        path.append(("Bridge.helper", 6))
    path.append((target, None))
    assert actual == [name for name, _ in path]
    visited, gaps = _walk(files)
    assert not gaps and set(visited) == set(actual)
    assert list(build_calls.trace(visited, target)) == path


@pytest.mark.parametrize("case", ["send", "block", "load"])
def test_runtime_dispatch_reaches_unmodeled_target(tmp_path, case):
    files, actual = _fixture(tmp_path, case)
    assert actual == ["App.run", "Bridge.route", "Codec.decode"]
    visited, gaps = _walk(files)
    assert gaps and "Bridge.route" in visited and "Codec.decode" not in visited


@pytest.mark.parametrize("case,ending", [
    ("shadow", "Bridge::Codec.decode"), ("argument", "ArgumentError"), ("exception", "RuntimeError"),
])
def test_text_alone_does_not_establish_a_call_to_the_top_level_gem(tmp_path, case, ending):
    files, actual = _fixture(tmp_path, case)
    assert actual[:2] == ["App.run", "Bridge.route"] and actual[-1] == ending and "Codec.decode" not in actual
    visited, gaps = _walk(files)
    assert "Codec.decode" not in visited
    assert gaps or case == "shadow" and ending in visited
