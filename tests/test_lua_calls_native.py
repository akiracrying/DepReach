"""Check authored module syntax and search order without invoking the loaded chunks."""
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci
from tests.lua_calls_example import build, read, seal, write


_LUA = Path(os.environ.get("DEPREACH_LUA_BINARY", ""))
pytestmark = pytest.mark.skipif(not _LUA.is_absolute(), reason="requires explicitly provisioned Lua 5.4.9")
_CHECK = """
assert(_VERSION == "Lua 5.4")
local path = "?.lua;?/init.lua"
for _, name in ipairs({"main", "gateway", "team.codec"}) do
    local file = assert(package.searchpath(name, path))
    local chunk = loadfile(file, "t", {})
    print(file, chunk and "valid" or "invalid")
end
"""


@pytest.mark.parametrize("change", ["reachable", "unused", "duplicate", "break", "goto nowhere", "return 1 2"])
def test_lua_search_and_load(tmp_path, change, monkeypatch):
    invalid = change in {"break", "goto nowhere", "return 1 2"}
    example = build(tmp_path, mode="reachable" if invalid else change)
    data = read(example.sources)
    if invalid:
        gateway = data["packages"][0]
        gateway["source"] = gateway["source"].replace("return M", f"function M.unused() {change} end\nreturn M")
        write(example.sources, data)
        seal(example)
    work = tmp_path / "synthetic"
    for row in [data["entry"], *data["packages"]]:
        source = work / row["file"]
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(row["source"].encode())
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ}
    run = subprocess.run([str(_LUA), "-E", "-e", _CHECK], env=env, cwd=work, capture_output=True,
                         check=True, timeout=15, text=True)
    state = "invalid" if invalid else "valid"
    assert run.stdout.replace("\\", "/").splitlines() == [
        "main.lua\tvalid", f"gateway.lua\t{state}", "team/codec/init.lua\tvalid"]
    # Block subprocesses and providers during the scanner pass.
    for function in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(function, lambda *_a, **_kw: pytest.fail("unexpected process or provider"))
    out = tmp_path / "out"
    assert ci.main([*example.args, "--fail-on", "any", "-o", str(out)]) == 1
    row, = read(out / "findings.json")
    proof = row["lua_call_evidence"]
    expected = "unknown" if invalid else "no_path_found" if change == "unused" else "reachable"
    assert proof["status"] == expected
    if expected == "reachable":
        witness, = proof["witnesses"]
        assert [s["file"] for s in witness["steps"]] == [line.split("\t")[0] for line in
                                                          run.stdout.replace("\\", "/").splitlines()]
