"""Synthetic Lua modules for a protected runtime selection."""
from hashlib import sha256
from types import SimpleNamespace

from tests.test_ci import read, write


GATEWAY = "pkg:luarocks/gateway@1.0-1"
PURL = "pkg:luarocks/team/codec@1.2.3-2"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def seal(case):
    write(case.approval, dict(read(case.approval), lock_sha256=digest(case.lock)))
    write(case.review, dict(read(case.review), luarocks_build_sha256=digest(case.approval),
                            sources_sha256=digest(case.sources)))


def build(root, *, mode="reachable"):
    app = root / "inventory"
    app.mkdir(parents=True)
    lock = app / "luarocks.lock"
    duplicate = mode == "duplicate"
    extra = '   test_dependencies = { ["team/codec"] = "1.2.3-2", },\n' if duplicate else ""
    lock.write_bytes(('return {\n   dependencies = {\n      gateway = "1.0-1",\n'
                      '      ["team/codec"] = "1.2.3-2",\n   },\n' + extra + '}\n').encode())
    packages = [{"purl": GATEWAY, "scope": "dependencies", "root": True,
                 "dependencies": [{"name": "team/codec", "requirement": "~> 1.2, >= 1.2.3-2"}]},
                {"purl": PURL, "scope": "dependencies", "root": False, "dependencies": []}]
    if duplicate:
        packages.append(dict(packages[1], scope="test_dependencies", root=True))
    approval = write(root / "approval.json", {"schema": 1, "lock_sha256": digest(lock),
                                             "registry": "https://luarocks.org", "packages": packages})
    entry = {"reachable": 'local g = require("gateway")\ng.send()\n',
             "unused": 'local g = require("gateway")\n',
             "dynamic": "local g = require(name)\ng.send()\n",
             "override": 'package.path = "other/?.lua"\nlocal g = require("gateway")\ng.send()\n',
             "shortcut": 'local c = require("team.codec")\nc.decode()\n'}
    code = entry[mode if mode not in ("other", "duplicate") else "reachable"]
    gateway = {"purl": GATEWAY, "scope": "dependencies", "module": "gateway", "file": "gateway.lua",
               "source": ('local c = require("team.codec")\nlocal M = {}\n'
                          'function M.send() return c.decode() end\nreturn M\n')}
    codec = {"purl": PURL, "scope": "dependencies", "module": "team.codec", "file": "team/codec/init.lua",
             "source": "local M = {}\nfunction M.decode() return 7 end\nreturn M\n"}
    sources = write(root / "sources.json", {"schema": 1, "lua_version": "5.4.9", "path": "?.lua;?/init.lua",
                                           "entry": {"file": "main.lua", "source": code},
                                           "packages": [gateway, codec]})
    target = {key: value for key, value in codec.items() if key != "source"}
    target.update(name="decode", line=2, source_sha256=sha256(codec["source"].encode()).hexdigest(),
                  advisory="LOCAL-2" if mode == "other" else "LOCAL-1")
    review = write(root / "review.json", {"schema": 1, "luarocks_build_sha256": digest(approval),
                                          "sources_sha256": digest(sources), "targets": [target]})
    record = {"registry": "https://luarocks.org", "purl": PURL, "id": "LOCAL-1", "severity": "HIGH",
              "summary": "Example", "references": ["https://example.invalid/advisory"]}
    catalog = write(root / "catalog.json", {"format": "depreach.purl.advisories", "schema_version": 1,
                                            "records": [record]})
    args = [str(app), "--offline", "--purl-advisories", str(catalog), "--luarocks-build", str(approval),
            "--lua-sources", str(sources), "--lua-reviewed-targets", str(review)]
    return SimpleNamespace(lock=lock, approval=approval, sources=sources, review=review, catalog=catalog, args=args)
