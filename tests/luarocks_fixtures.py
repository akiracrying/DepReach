"""Literal LuaRocks data with independent runtime, build and test selections."""
import hashlib

from tests.purl_fixtures import read, record, write


PARENT = "pkg:luarocks/gateway@1.0-1"
TARGET = "pkg:luarocks/team/codec@1.2.3-2"
OLDER = "pkg:luarocks/team/codec@1.2.3-1"
EDGE = {"name": "team/codec", "requirement": "~> 1.2, >= 1.2.3-2"}
RUNTIME, BUILD, TEST = "dependencies", "build_dependencies", "test_dependencies"


def rock(purl, scope=RUNTIME, root=False):
    return {"purl": purl, "scope": scope, "root": root, "dependencies": []}


def approval(lock, packages):
    return {"schema": 1, "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            "registry": "https://luarocks.org", "packages": packages}


def prepare(tmp_path, case="transitive"):
    assert case in {"transitive", "direct", "unknown", "undeclared", "missing", "excluded", "interpreter",
                    "scopes", "separate", "raw"}
    inventory = tmp_path / "inventory"
    inventory.mkdir(parents=True)
    data = ["return {", "   dependencies = {"]
    packages = []
    if case != "direct":
        data.append('      gateway = "1.0-1",')
        parent = rock(PARENT, root=case != "unknown")
        parent["dependencies"] = None if case == "undeclared" else [EDGE]
        packages.append(parent)
    if case not in {"missing", "separate"}:
        data.append('      ["team/codec"] = "1.2.3-2",')
        if case != "excluded":
            packages.append(rock(TARGET, root=case == "direct"))
    if case == "interpreter":
        data.append('      lua = "5.4-1",')
        packages[-1]["dependencies"].append({"name": "lua", "requirement": ">= 5.3"})
    data.append("   },")
    if case in {"scopes", "separate"}:
        data.extend(['   build_dependencies = { ["team/codec"] = "1.2.3-2" },',
                     '   test_dependencies = { ["team/codec"] = "1.2.3-1" },'])
        packages.extend([rock(TARGET, BUILD, True), rock(OLDER, TEST, True)])
    lock = inventory / "luarocks.lock"
    lock.write_bytes(("\n".join(data) + "\n}\n").encode("ascii"))
    review = write(tmp_path / "approval.json", approval(lock, packages))
    catalog = write(tmp_path / "catalog.json", {
        "format": "depreach.purl.advisories", "schema_version": 1, "records": [record(TARGET)]})
    if case == "raw":
        options = ["--advisories", str(write(tmp_path / "empty.json", []))]
    else:
        options = ["--purl-advisories", str(catalog), "--luarocks-build", str(review)]
    return [str(inventory), "--offline", *options, "--fail-on", "any", "-o", str(tmp_path / "out")]
