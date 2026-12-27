"""Write authored locks and query versions with LuaRocks. Never evaluate a lock or rockspec."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import polyglot
from scripts.discovery import DependencyPaths


_LUA = os.environ.get("DEPREACH_LUA_BINARY")
_SRC = os.environ.get("DEPREACH_LUAROCKS_SRC")
pytestmark = pytest.mark.skipif(_LUA is None and _SRC is None, reason="requires Lua 5.4.9 and LuaRocks 3.13.0")
_ORACLE = r"""
package.path = os.getenv("DEPREACH_LUAROCKS_SRC") .. "/?.lua"
package.cpath = ""
local persist = require("luarocks.persist")
local deps = require("luarocks.deplocks")
local vers = require("luarocks.core.vers")
local cfg = require("luarocks.core.cfg")
cfg.arch = "test"
local queries = require("luarocks.queries")

-- Only use the in-memory table. Never call deplocks.load.
local data = {}
for row in io.lines() do
   if row == "" then break end
   local scope, name, version = row:match("^(%S+) (%S+) (%S+)$")
   if scope then
      deps.add(scope, name, version)
   else
      data[row] = {}
   end
end
for scope, entries in pairs(data) do
   for name, version in deps.each(scope) do entries[name] = version end
end
assert(persist.save_as_module("luarocks.lock", data))
for row in io.lines() do
   local scope, requirement = row:match("^(%S+) (.+)$")
   local query = assert(queries.from_dep_string(requirement))
   local name = query.namespace and (query.namespace .. "/" .. query.name) or query.name
   local version = deps.get(scope, name)
   if version then
      print(vers.match_constraints(vers.parse_version(version), query.constraints))
   else
      print("missing")
   end
end
"""


def _native(tmp_path, scopes, queries=()):
    assert _LUA and Path(_LUA).is_absolute() and Path(_LUA).is_file()
    assert _SRC and Path(_SRC).is_absolute() and Path(_SRC).is_dir()
    assert not any(c in _SRC for c in ";?")
    cfg = (Path(_SRC) / "luarocks/core/cfg.lua").read_text(encoding="utf-8")
    assert 'local program_version = "3.13.0"' in cfg
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ}
    env.update(DEPREACH_LUAROCKS_SRC=_SRC, HOME=str(tmp_path), USERPROFILE=str(tmp_path), LC_ALL="C")
    lines = []
    for scope, entries in scopes.items():
        lines.append(scope)
        lines.extend(f"{scope} {name} {version}" for name, version in entries.items())
    lines.append("")
    lines.extend(f"{scope} {name} {requirement}" for scope, name, requirement in queries)
    result = subprocess.run([_LUA, "-E", "-v", "-e", _ORACLE], cwd=tmp_path, env=env,
                            input=("\n".join(lines) + "\n").encode(), stdout=subprocess.PIPE,
                            timeout=30, check=True)
    banner, *out = result.stdout.decode().splitlines()
    assert banner.startswith("Lua 5.4.9 ") and len(out) == len(queries)
    return (tmp_path / "luarocks.lock").read_bytes(), out


_RUN, _BUILD, _TEST = "dependencies", "build_dependencies", "test_dependencies"


@pytest.mark.parametrize("scopes", [
    {},
    {_RUN: {}, _BUILD: {}, _TEST: {}},
    {_RUN: {"gateway": "1.2-1", "lua": "5.4-1", "end": "9-1", "2fast": "2.0-1"}},
    {_BUILD: {"wire_tool": "1_2_3-2", "demo/gateway-api": "0.1.0-1"}, _TEST: {"lua": "5.4"}},
    {_RUN: {"team/codec": "1.2.3-2"}, _BUILD: {"team/codec": "1.2.3-1"}, _TEST: {"codec": "1.2.3-2"}},
])
def test_native_lock_writer(tmp_path, scopes):
    from scripts.luarocks_lock import read_lock

    raw, _ = _native(tmp_path, scopes)
    assert read_lock(raw.decode()) == scopes


def test_native_version_queries(tmp_path):
    from scripts.luarocks_lock import satisfies

    numbers = ["0", "0.1", "1", "1.0", "1.0.0", "1.2", "1.2.0", "1.2.3", "1_2_3", "1.2.10", "2", "999999999"]
    entries = {f"team/codec{i}": f"{number}-{rev}" for i, (number, rev) in enumerate(product(numbers, (1, 2)))}
    operators = ["", "== ", "= ", "~= ", "!= ", ">", "<", ">= ", "<= ", "~> "]
    bounds = numbers + ["1-1", "1.0-2", "1.2.3-1", "1.2.3-2", "1.2.3-10", "1.2-2", "1.2.0-1", "1.2.0.0-2"]
    requirements = [op + bound for op, bound in product(operators, bounds)]
    requirements.extend(["", "~> 1.2, >= 1.2.3-2", ">= 1.2, < 2, != 1.2.3-1", "> 1, <= 2-1"])
    queries = [(_RUN, name, req) for name, req in product(entries, requirements)]
    _, native = _native(tmp_path, {_RUN: entries}, queries)
    for (_, name, req), result in zip(queries, native, strict=True):
        assert result in {"true", "false"}
        assert satisfies(entries[name], req) is (result == "true"), (entries[name], req)


_CONFLICTS = {"revision": "== 1.2.3-1", "prefix": "~> 1.2-1", "short": "== 1.2", "excluded": "!= 1.2.3"}


@pytest.mark.parametrize("case", [
    "transitive", "same_revision", "no_roots", "missing", "undeclared", "direct", "two_roots",
    "unapproved", "other_namespace", "other_scope", "unrooted_build", "interpreter", *_CONFLICTS,
])
def test_native_selected_scopes(tmp_path, case):
    from scripts import luarocks_build, luarocks_lock

    child = "team/codec"
    scopes = {
        _RUN: {"gateway": "1.0-1", child: "1.2.3-2", "wire": "2.0-1"},
        _BUILD: {"gateway": "1.0-1", child: "1.2.3-1"},
        _TEST: {"harness": "1.0-1", "codec": "1.2.3-2"},
    }
    roots = {(_RUN, "gateway"), (_BUILD, "gateway"), (_TEST, "harness")}
    requirements = {
        (_RUN, "gateway"): {child: _CONFLICTS.get(case, "~> 1.2, >= 1.2.3-2")},
        (_RUN, child): {"wire": "2.0"},
        (_BUILD, "gateway"): {child: ">= 1.2"},
        (_TEST, "harness"): {"codec": ""},
    }
    if case == "same_revision":
        scopes[_BUILD][child] = "1.2.3-2"
    if case == "no_roots":
        roots.clear()
    if case == "unrooted_build":
        roots.remove((_BUILD, "gateway"))
    if case in {"direct", "two_roots"}:
        roots.add((_RUN, child))
        if case == "direct":
            roots.remove((_RUN, "gateway"))
    if case == "undeclared":
        requirements[(_RUN, "gateway")] = None
    if case in {"missing", "other_namespace", "other_scope"}:
        target = {"missing": "absent", "other_namespace": "other/codec", "other_scope": "harness"}[case]
        requirements[(_RUN, "gateway")] = {target: ""}
    if case == "interpreter":
        scopes[_RUN]["lua"] = "5.4-1"
        requirements[(_RUN, "gateway")]["lua"] = ">= 5.4"

    selected = {(scope, name): f"pkg:luarocks/{name}@{version}"
                for scope, entries in scopes.items() for name, version in entries.items() if name != "lua"}
    if case == "unapproved":
        del selected[_RUN, child]
    packages, edges, queries = [], [], []
    for key, purl in selected.items():
        deps = requirements.get(key, {})
        declarations = None if deps is None else []
        for name, req in (deps or {}).items():
            declarations.append({"name": name, "requirement": req})
            edges.append((key, (key[0], name)))
            queries.append((key[0], name, req))
        packages.append({"scope": key[0], "purl": purl, "root": key in roots, "dependencies": declarations})
    raw, results = _native(tmp_path, scopes, queries)
    assert luarocks_lock.read_lock(raw.decode()) == scopes
    data = {"schema": 1, "lock_sha256": sha256(raw).hexdigest(),
            "registry": "https://luarocks.org", "packages": packages}
    approval = (data, sha256(json.dumps(data).encode()).hexdigest())
    inv = polyglot._Inventory("luarocks", include_dev=True)
    if case in _CONFLICTS:
        assert results.count("false") == 1
        with pytest.raises(ValueError):
            luarocks_build.project(inv, raw.decode(), raw, approval=approval)
        return
    assert "false" not in results
    known = [(a, b) for (a, b), result in zip(edges, results, strict=True) if result == "true" and b in selected]
    routes = {key: [key] for key in roots}
    for _ in range(len(selected)):
        for parent, key in known:
            if parent in routes:
                routes.setdefault(key, [*routes[parent], key])
    bom, inventory, _ = luarocks_build.project(inv, raw.decode(), raw, approval=approval)
    assert inventory["luarocks_counts"]["missing"] == len(edges) - len(known)
    paths = DependencyPaths(bom, provider="luarocks")
    refs = {(luarocks_build.details(item)["scope"], item["purl"]): item["bom-ref"] for item in bom["components"]}
    assert len(set(refs.values())) == len(bom["components"]) == len(selected)
    by_key = {key: refs[key[0], purl] for key, purl in selected.items()}
    for key, ref in by_key.items():
        path = paths.path(ref)
        assert path["luarocks"] == {"scope": key[0], "root": key in roots,
                                     "dependencies_known": requirements.get(key, {}) is not None}
        assert path["status"] == ("resolved" if key in routes else "unknown")
        assert [step["to"] for step in path["steps"]] == [by_key[n] for n in routes.get(key, [])]
