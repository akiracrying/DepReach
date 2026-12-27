"""Small offline Cabal plans and reviewed Core projections for portable checks."""
import hashlib

from tests.test_ci import advisory, read, write


PURL = "pkg:hackage/codec@1.2.3"
APP = "app-1-demo"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def call(unit, module, name, arguments=1):
    return {"kind": "call", "unit_id": unit, "module": module, "name": name, "arguments": arguments}


def function(name, body, arity=1):
    return {"name": name, "arity": arity, "body": body}


def module(unit, name, *functions, entry=False):
    return {"unit_id": unit, "module": name, "entry": entry, "functions": list(functions),
            "source_fingerprint": hashlib.sha256(name.encode()).hexdigest()[:32]}


def library(unit, name, version, *dependencies):
    source = {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": "https://hackage.haskell.org/"}}
    return {"id": unit, "type": "configured", "style": "global", "pkg-src": source,
            "pkg-src-sha256": hashlib.sha256(f"{name}-{version}".encode()).hexdigest(),
            "pkg-name": name, "pkg-version": version, "component-name": "lib", "depends": list(dependencies)}


def approve(root):
    """Simulate an independent review after deliberately changing an authored fixture."""
    path = root / "inventory/cabal-plan.json"
    packages = [{"unit_id": row["id"], "name": row["pkg-name"], "version": row["pkg-version"],
                 "sha256": row["pkg-src-sha256"]}
                for row in read(path)["install-plan"] if row.get("style") == "global"]
    build = write(root / "cabal.json", {"schema": 1, "plan_sha256": sha(path), "roots": [APP], "packages": packages})
    review = read(root / "review.json")
    review.update(cabal_build_sha256=sha(build), calls_sha256=sha(root / "calls.json"))
    write(root / "review.json", review)


def prepare(tmp_path, case="transitive"):
    inventory = tmp_path / "inventory"
    root = {"id": APP, "type": "configured", "style": "local", "pkg-name": "app", "pkg-version": "1",
            "pkg-src": {"type": "local", "path": "/sensitive/repo"},
            "component-name": "exe:demo", "depends": ["gateway", "base"]}
    units = [root, library("gateway", "gateway", "2.0", "codec"), library("codec", "codec", "1.2.3"),
             {"id": "base", "type": "pre-existing", "depends": []}]
    main = call("gateway", "Gateway", "forward")
    target = {"unit_id": "codec", "module": "Codec", "name": "bad", "arity": 1,
              "purl": PURL, "advisory": "TEST-1"}
    if case == "direct":
        root["depends"].append("codec")
        main = call("codec", "Codec", "bad")
    elif case == "unused":
        main = {"kind": "pure"}
    elif case in ("deferred", "higher"):
        main = {"kind": "gap", "reason": "deferred_argument" if case == "deferred" else "higher_order"}
    elif case == "partial":
        main = call("gateway", "Gateway", "pair", 1)
    elif case == "missing":
        main = call("gateway", "Other", "forward")
    elif case == "unrelated":
        target["advisory"] = "TEST-2"
    else:
        assert case == "transitive"
    modules = [module(APP, "Main", function("main", main, 0), entry=True),
               module("gateway", "Gateway", function("forward", call("codec", "Codec", "bad")),
                      function("pair", call("codec", "Codec", "bad"), 2)),
               module("codec", "Codec", function("bad", {"kind": "pure"}))]
    platform = {"compiler_id": "ghc-9.10.3", "arch": "x86_64", "os": "linux"}
    write(inventory / "cabal-plan.json", {"compiler-id": platform["compiler_id"], "arch": platform["arch"],
                                           "os": platform["os"], "cabal-version": "3.12.1.0", "install-plan": units})
    capture = write(tmp_path / "calls.json", {"format": "depreach.haskell.calls", "schema_version": 1,
                                              **platform, "modules": modules})
    entry = {"unit_id": APP, "component": "exe:demo", "module": "Main", "name": "main", "arity": 0}
    catalog = write(tmp_path / "review.json", {"format": "depreach.haskell.review", "schema_version": 1,
                                              "entry": entry, "targets": [target]})
    approve(tmp_path)
    snapshot = write(tmp_path / "osv.json", [advisory("Hackage", "codec", "1.2.4")])
    return [str(inventory), "--offline", "--advisories", str(snapshot), "--cabal-build", str(tmp_path / "cabal.json"),
            "--haskell-calls", str(capture), "--haskell-reviewed-targets", str(catalog),
            "--fail-on", "any", "-o", str(tmp_path / "out")]
