"""Use trusted tools only on the authored, offline Cabal fixtures below."""
import copy
import itertools
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import osv, polyglot
from scripts.cabal_version import key


_GHC = Path(os.environ.get("DEPREACH_GHC_BINARY", ""))
_CABAL = Path(os.environ.get("DEPREACH_CABAL_BINARY", ""))
pytestmark = pytest.mark.skipif(not (_GHC.is_absolute() and _CABAL.is_absolute()),
                                reason="requires explicitly provisioned GHC and cabal-install")
_VERSIONS = (
    "0", "0.0", "0.0.0", "0.0.0.1", "0.1", "0.9", "0.10", "1", "1.0", "1.0.0", "1.0.0.0",
    "1.0.0.0.0", "1.0.0.0.1", "1.0.0.1", "1.0.0.10", "1.0.1", "1.0.255", "1.0.256", "1.9", "1.10",
    "2", "2.0", "10.0.0", "2024.12.31", "999999999",
)
_PROGRAM = """
import Distribution.Parsec (simpleParsec)
import Distribution.Version (Version)

main :: IO ()
main = do
  samples <- lines <$> readFile "versions.txt"
  case traverse simpleParsec samples :: Maybe [Version] of
    Nothing -> fail "Cabal rejected a version in the fixture"
    Just versions -> mapM_ print [fromEnum (compare a b) - 1 | a <- versions, b <- versions]
"""


def _environment(root):
    env = {
        "HOME": str(root), "TMPDIR": str(root), "CABAL_DIR": str(root / "cabal"),
        "LC_ALL": "C.UTF-8", "PATH": os.pathsep.join((str(_GHC.parent), str(_CABAL.parent), "/usr/bin", "/bin")),
    }
    if os.name == "nt":
        env.update(SystemRoot=os.environ["SystemRoot"], TEMP=str(root), TMP=str(root),
                   APPDATA=str(root), LOCALAPPDATA=str(root),
                   PATH=os.pathsep.join((str(_GHC.parent), str(_CABAL.parent))))
    return env


def test_native_cabal_version_order_and_boundaries(tmp_path):
    (tmp_path / "versions.txt").write_text("\n".join(_VERSIONS), encoding="ascii")
    (tmp_path / "Compare.hs").write_text(_PROGRAM, encoding="ascii")
    result = subprocess.run(
        [_GHC, "-v0", "-ignore-dot-ghci", "-package", "Cabal", "-e", "main", "Compare.hs"],
        cwd=tmp_path, env=_environment(tmp_path), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        text=True, encoding="utf-8", timeout=90, check=True,
    )
    relations = [int(value) for value in result.stdout.splitlines()]
    assert len(relations) == len(_VERSIONS) ** 2
    for relation, (left, right) in zip(relations, itertools.product(_VERSIONS, repeat=2), strict=True):
        a, b = key(left), key(right)
        assert (a > b) - (a < b) == relation, (left, right)
        for operation, hit in (("fixed", relation < 0), ("last_affected", relation <= 0)):
            interval = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {operation: right}]}
            fixes = [right] if operation == "fixed" and hit else []
            assert osv._range(interval, "Hackage", left) == (hit, fixes), (left, operation, right)


def _package(root, name, version, module, dependency=None):
    folder = root / name
    folder.mkdir()
    if module == "Main":
        component = "executable demo\n  main-is: Main.hs"
        source = "module Main where\nmain :: IO ()\nmain = pure ()\n"
    else:
        component = f"library\n  exposed-modules: {module}"
        source = f"module {module} where\n"
    deps = "base" + (f", {dependency}" if dependency else "")
    (folder / f"{module}.hs").write_text(source, encoding="ascii")
    (folder / f"{name}.cabal").write_text(f"""cabal-version: 2.4
name: {name}
version: {version}
build-type: Simple

{component}
  build-depends: {deps}
  default-language: Haskell2010
""", encoding="ascii")


_APP, _GATEWAY, _CODEC = "depreach-app", "depreach-gateway", "depreach-codec"


@pytest.fixture(scope="module")
def plan(tmp_path_factory):
    root = tmp_path_factory.mktemp("cabal-offline")
    _package(root, _APP, "1.0", "Main", _GATEWAY)
    _package(root, _GATEWAY, "2.0.0", "Gateway", _CODEC)
    _package(root, _CODEC, "1.2.3.0", "Codec")
    (root / "cabal.project").write_text(
        f"packages: ./{_APP} ./{_GATEWAY} ./{_CODEC}\nactive-repositories: :none\n", encoding="ascii")
    config = root / "cabal.config"
    # An existing configuration with no repositories avoids bootstrap of a default index.
    config.write_text(f"remote-repo-cache: {root / 'empty-cache'}\n", encoding="utf-8")
    subprocess.run(
        [_CABAL, f"--config-file={config}", "v2-build", "--dry-run", "--offline", f"--with-compiler={_GHC}", "all"],
        cwd=root, env=_environment(root), stdin=subprocess.DEVNULL, timeout=120, check=True,
    )
    return json.loads((root / "dist-newstyle/cache/plan.json").read_text(encoding="utf-8"))


def test_native_plan_keeps_local_and_compiler_units_private(plan):
    from scripts.cabal_plan import read_cabal

    inv = polyglot._Inventory("cabal", include_dev=True)
    counts = read_cabal(inv, plan)
    assert counts["local"] == 3 and counts["pre_existing"] > 0
    assert counts["approved"] == 0 and not inv.components and not inv.edges
    assert "cabal_registry_unapproved" in inv.reasons


def test_native_plan_edges_with_synthetic_public_origin(plan):
    from scripts.cabal_plan import read_cabal

    doc = copy.deepcopy(plan)
    units = {row["pkg-name"]: row for row in doc["install-plan"]}
    app, gateway, codec = units[_APP], units[_GATEWAY], units[_CODEC]
    assert gateway["id"] in app["depends"] and codec["id"] in gateway["depends"]
    assert codec["id"] not in app["depends"]
    packages = [{"unit_id": unit["id"], "name": unit["pkg-name"], "version": unit["pkg-version"],
                 "sha256": digit * 64} for unit, digit in ((gateway, "1"), (codec, "2"))]
    with pytest.raises(ValueError):
        read_cabal(polyglot._Inventory("cabal", include_dev=True), plan, roots=[app["id"]], packages=packages)

    # Preserve the unit IDs, components and dependencies from the actual plan.
    # Only the public repository and source digests are synthetic.
    for unit, approval in zip((gateway, codec), packages, strict=True):
        unit["style"] = "global"
        unit["pkg-src"] = {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": "https://hackage.haskell.org/"}}
        unit["pkg-src-sha256"] = approval["sha256"]
        unit.pop("dist-dir", None)
        unit.pop("build-info", None)
    inv = polyglot._Inventory("cabal", include_dev=True)
    counts = read_cabal(inv, doc, roots=[app["id"]], packages=packages)
    assert counts["approved"] == 2 and counts["direct"] == counts["edges"] == 1
    assert counts["missing_edges"] >= 3  # Each authored package depends on the compiler's base library.
    refs = {part["bom-ref"]: part for part in inv.components}
    direct, = inv.edges[polyglot._ROOT]
    transitive, = inv.edges[direct]
    for ref, unit in ((direct, gateway), (transitive, codec)):
        props = {p["name"]: p["value"] for p in refs[ref]["properties"]}
        assert props["depreach:unit_id"] == unit["id"]
        assert props["depreach:component"] == unit["component-name"] == "lib"
        assert refs[ref]["purl"] == f"pkg:hackage/{unit['pkg-name']}@{unit['pkg-version']}"
