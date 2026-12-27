"""Compile authored interfaces with GHC. Only the trusted capture tool is linked and run."""
from collections import Counter
import json
import os
import platform
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import ci, ci_data
from tests.haskell_fixtures import APP as _APP, approve, library, sha
from tests.test_cabal_native import _GHC
from tests.test_ci import read, write
from tests.test_ci_mobile import record


pytestmark = pytest.mark.skipif(not _GHC.is_absolute(), reason="requires explicitly provisioned GHC 9.10.3")
_CAPTURE = Path(__file__).resolve().parents[1] / "tools/ghc_capture/Main.hs"
_OLD, _NEW = "codec-1.0.0-abcdef", "codec-2.0.0-abcdef"
_GATEWAY, _BACKUP = "gateway-1.0-fedcba", "backup-1.0-bacdef"
_LEAF = """module Codec where
{-# NOINLINE bad #-}
bad :: Int -> IO ()
bad _ = pure ()
{-# NOINLINE pair #-}
pair :: Int -> Int -> IO ()
pair _ _ = pure ()
"""
_FORWARD = """import qualified Codec
{-# NOINLINE via #-}
via :: Int -> IO ()
via x = Codec.bad x
"""
_BRANCHES = {_GATEWAY: ("Gateway", _OLD), _BACKUP: ("Backup", _NEW)}
_BODIES = {
    "direct": "Codec.bad 1",
    "unused": "pure ()",
    "higher": "mapM_ Codec.bad [1]",
    "partial": "const (pure ()) (Codec.pair 1)",
    "deferred": "const (pure ()) (Codec.bad 1)",
    "old": "Gateway.via 1",
    "new": "Backup.via 1",
}


class _Build:
    def __init__(self, root):
        self.root = root
        self.db = root / "packages"
        suffix = ".exe" if os.name == "nt" else ""
        self.pkg = _GHC.with_name("ghc-pkg" + suffix)
        self.capture = root / ("ghc-capture" + suffix)
        self.env = dict(HOME=str(root), TMPDIR=str(root), TEMP=str(root), TMP=str(root), LC_ALL="C.UTF-8",
                        PATH=os.pathsep.join((str(_GHC.parent), "/usr/bin", "/bin")))
        if os.name == "nt":
            self.env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], USERPROFILE=str(root), APPDATA=str(root),
                            LOCALAPPDATA=str(root), PATH=str(_GHC.parent))
        assert self.run(_GHC, "--numeric-version") == "9.10.3"
        self.lib = self.run(_GHC, "--print-libdir")
        self.base, self.internal = (self.package("field", name, "id", "--simple-output")
                                    for name in ("base", "ghc-internal"))
        self.package("init", self.db)
        # Keep .o and .hi for the trusted tool away from both the checkout and the package database.
        (root / "Capture.hs").write_bytes(_CAPTURE.read_bytes())
        self.run(_GHC, "-v0", "-O0", "-no-user-package-db", "-package", "ghc", "Capture.hs", "-o", self.capture)

    def run(self, *args, cwd=None):
        return subprocess.check_output(args, cwd=cwd or self.root, env=self.env, stdin=subprocess.DEVNULL,
                                       timeout=120, text=True, encoding="utf-8").strip()

    def package(self, *args):
        return self.run(self.pkg, "--no-user-package-db", *args)

    def compile(self, folder, module, unit, source, depends=(), *, core=True, extra=()):
        cwd = self.root / folder
        cwd.mkdir()
        (cwd / f"{module}.hs").write_text(source, encoding="ascii")
        inputs = [arg for dep in (self.base, *depends) for arg in ("-package-id", dep)]
        self.run(_GHC, "-v0", "-c", "-O0", "-fforce-recomp", "-no-user-package-db", "-hide-all-packages",
                 "-package-db", self.db, "-this-unit-id", unit, *inputs,
                 "-fwrite-if-simplified-core" if core else "-fno-write-if-simplified-core",
                 *extra, f"{module}.hs", cwd=cwd)
        if module != "Main":
            name, version, _ = unit.split("-")
            path = json.dumps(cwd.as_posix(), ensure_ascii=False)
            conf = cwd / "library.conf"
            conf.write_text(f"""name: {name}
version: {version}
id: {unit}
key: {unit}
exposed: True
exposed-modules: {module}
import-dirs: {path}
library-dirs: {path}
depends: {self.base} {self.internal} {' '.join(depends)}
""", encoding="utf-8")
            self.package("--package-db", self.db, "register", conf)
        return cwd / f"{module}.hi"

    def application(self, case, source, *, transitive=False, **kwargs):
        modules = ("Gateway", "Backup") if transitive else ("Codec",)
        deps = tuple(_BRANCHES) if transitive else (_OLD,)
        imports = "".join(f"import qualified {name}\n" for name in modules)
        app = f"module Main where\n{imports}-- privateMarker\nmain :: IO ()\nmain = {source}\n"
        return self.compile(case, "Main", _APP, app, deps, **kwargs)


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    builder = _Build(tmp_path_factory.mktemp("trusted-ghc"))
    libs = {uid: builder.compile(uid, "Codec", uid, _LEAF) for uid in (_OLD, _NEW)}
    for uid, (module, child) in _BRANCHES.items():
        libs[uid] = builder.compile(uid, module, uid, f"module {module} where\n{_FORWARD}", [child])
    builder.libs = libs
    return builder


@pytest.fixture(scope="module")
def captures(build):
    snapshots = {}
    for case, body in _BODIES.items():
        both = case in ("old", "new")
        main = build.application(case, body, transitive=both)
        libs = list(build.libs.values()) if both else [build.libs[_OLD]]
        snapshots[case] = build.run(build.capture, build.lib, main, *libs)
    return snapshots


def test_native_export_preserves_two_units_with_identical_source(build, captures):
    raw = build.run(build.capture, build.lib, build.root / "old/Main.hi", *build.libs.values())
    assert raw == captures["old"] and "privateMarker" not in raw and str(build.root) not in raw
    doc = json.loads(raw)
    assert doc["compiler_id"] == "ghc-9.10.3" and doc["arch"] == platform.machine().lower().replace("amd64", "x86_64")
    assert doc["os"] == ("windows" if sys.platform == "win32" else sys.platform)
    modules = {unit["unit_id"]: unit for unit in doc["modules"]}
    assert modules[_OLD]["source_fingerprint"] == modules[_NEW]["source_fingerprint"]
    assert modules[_APP]["entry"] and modules[_APP]["module"] == "Main"
    for uid, (name, child) in _BRANCHES.items():
        assert modules[uid]["module"] == name
        via, = [f for f in modules[uid]["functions"] if f["name"] == "via"]
        assert via["body"] == {"kind": "call", "unit_id": child, "module": "Codec",
                               "name": "bad", "arguments": 1}


@pytest.mark.parametrize("case", ["missing_core", "wrong_entry", "duplicate"])
def test_native_capture_refuses_incomplete_or_conflicting_interfaces(build, case):
    extra = ("-main-is", "Main.alternate") if case == "wrong_entry" else ()
    main = build.application(case, "pure ()\nalternate :: IO ()\nalternate = Codec.bad 1",
                             core=case != "missing_core", extra=extra)
    libs = [build.libs[_OLD]] * (2 if case == "duplicate" else 1)
    proc = subprocess.run([build.capture, build.lib, main, *libs], cwd=build.root, env=build.env,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert proc.returncode != 0 and not proc.stdout


@pytest.fixture
def offline_scan(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A saved GHC export requires neither a toolchain nor a network connection")

    for name in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(name, forbidden)


def _prepare(root, build, captures, case):
    """Retain the compiler's unit IDs and direct edges in a synthetic approved Hackage plan."""
    both = case in ("old", "new")
    calls = root / "calls.json"
    calls.write_bytes(captures["direct" if case == "unreviewed" else case].encode())
    data = read(calls)
    dependencies = list(_BRANCHES) if both else [_OLD]
    units = [
        {"id": _APP, "type": "configured", "style": "local", "pkg-name": "app", "pkg-version": "1",
         "pkg-src": {"type": "local", "path": "/privateMarker/app"}, "component-name": "exe:demo",
         "depends": [build.base, *dependencies]},
        {"id": build.base, "type": "pre-existing", "depends": []},
        library(_OLD, "codec", "1.0.0", build.base),
    ]
    if both:
        units.extend([library(_NEW, "codec", "2.0.0", build.base),
                      library(_GATEWAY, "gateway", "1.0", build.base, _OLD),
                      library(_BACKUP, "backup", "1.0", build.base, _NEW)])
    inventory = root / "inventory"
    write(inventory / "cabal-plan.json", {"compiler-id": "ghc-9.10.3", "arch": data["arch"], "os": data["os"],
                                           "cabal-version": "3.12.1.0", "install-plan": units})
    targets = []
    for unit in units:
        if unit.get("pkg-name") == "codec":
            targets.append({"unit_id": unit["id"], "module": "Codec", "name": "pair" if case == "partial" else "bad",
                            "arity": 2 if case == "partial" else 1, "purl": "pkg:hackage/codec@" + unit["pkg-version"],
                            "advisory": "TEST-Other" if case == "unreviewed" else "TEST-Hackage"})
    entry = {"unit_id": _APP, "component": "exe:demo", "module": "Main", "name": "main", "arity": 0}
    review = write(root / "review.json", {"format": "depreach.haskell.review", "schema_version": 1,
                                          "entry": entry, "targets": targets})
    approve(root)
    hit = record("Hackage", "codec", "1.0.0")
    hit["affected"][0]["versions"].append("2.0.0")
    snapshot = write(root / "osv.json", [hit])
    return [str(inventory), "--offline", "--advisories", str(snapshot), "--cabal-build", str(root / "cabal.json"),
            "--haskell-calls", str(calls), "--haskell-reviewed-targets", str(review),
            "--fail-on", "any", "-o", str(root / "out")]


@pytest.mark.parametrize("case,statuses", [
    ("direct", ["reachable"]),
    ("unused", ["no_path_found"]),
    ("higher", ["unknown"]),
    ("partial", ["unknown"]),
    ("deferred", ["unknown"]),
    ("unreviewed", ["unsupported"]),
    ("old", ["reachable", "no_path_found"]),
    ("new", ["no_path_found", "reachable"]),
])
def test_native_core_matches_only_the_selected_unit(tmp_path, build, captures, offline_scan, case, statuses):
    argv = _prepare(tmp_path, build, captures, case)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    summary = read(out / "summary.json")
    project, = summary["projects"]
    stats = project["haskell_calls"]
    assert summary["exit_code"] == 1 and summary["coverage"] == "partial"
    assert stats["scope"] == "haskell_core_static_v1" and stats["runtime_proven"] is False
    assert stats["counts"] == Counter(statuses) and stats["calls_sha256"] == sha(tmp_path / "calls.json")
    rows = read(out / "findings.json")
    assert rows == read(out / "project-0001/findings.json")
    assert len(rows) == len(statuses)
    results = {result["properties"]["purl"]: result["properties"]
               for result in read(out / "results.sarif")["runs"][0]["results"]}
    assert len(results) == len(rows)
    reason = {"higher": "higher_order", "partial": "deferred_argument", "deferred": "deferred_argument",
              "unreviewed": "no_reviewed_haskell_target"}.get(case)
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Haskell static call review" in html and ("Codec.bad/1" in html) == ("reachable" in statuses)
    assert not any(b"privateMarker" in f.read_bytes() for f in out.rglob("*") if f.is_file())
    for row in rows:
        index = ["1.0.0", "2.0.0"].index(row["installed_version"])
        target, status = (_OLD, _NEW)[index], statuses[index]
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        route, = row["dependency_paths"]
        expected = [(_GATEWAY, _BACKUP)[index], target] if len(rows) == 2 else [target]
        assert [node["unit_id"] for node in route["steps"]] == expected
        proof = row["haskell_call_evidence"]
        assert proof["status"] == status and proof["runtime_proven"] is False
        assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
        assert proof["reasons"] == ([reason] if reason else [])
        assert results[row["purl"]]["haskell_call_evidence"] == proof
        assert results[row["purl"]]["isReachable"] is None
        if status != "reachable":
            assert not proof["witnesses"]
            continue
        witness, = proof["witnesses"]
        assert witness["component_ref"] == route["component_ref"]
        assert [node["unit_id"] for node in witness["steps"]] == [_APP, *expected]
        expected_names = ["main", "via", "bad"] if len(rows) == 2 else ["main", "bad"]
        assert [node["name"] for node in witness["steps"]] == expected_names


@pytest.mark.parametrize("change", ["old_calls", "old_receipt", "compiler", "platform", "architecture", "wrong_entry",
                                    "wrong_version", "wrong_arity", "wrong_module", "missing_wrapper", "duplicate"])
def test_changed_native_export_cannot_authorize_review(tmp_path, build, captures, offline_scan, monkeypatch, change):
    argv = _prepare(tmp_path, build, captures, "old")
    calls = tmp_path / "calls.json"
    review = tmp_path / "review.json"
    doc, catalog = read(calls), read(review)
    if change == "old_calls":
        calls.write_bytes(captures["new"].encode())
    elif change == "old_receipt":
        with (tmp_path / "cabal.json").open("ab") as stream:
            stream.write(b"\n")
    else:
        if change == "compiler":
            doc["compiler_id"] = "ghc-9.8.2"
        elif change == "platform":
            doc["os"] = "windows" if doc["os"] != "windows" else "linux"
        elif change == "architecture":
            doc["arch"] = "aarch64" if doc["arch"] != "aarch64" else "x86_64"
        elif change == "wrong_entry":
            catalog["entry"]["name"] = "alternate"
        elif change == "wrong_version":
            catalog["targets"][0]["unit_id"] = _NEW
        elif change == "wrong_arity":
            catalog["targets"][0]["arity"] = 2
        elif change == "wrong_module":
            catalog["targets"][0]["module"] = "Backup"
        elif change == "missing_wrapper":
            for module in doc["modules"]:
                module["entry"] = False
        else:
            doc["modules"].append(doc["modules"][0])
        write(calls, doc)
        write(review, dict(catalog, calls_sha256=sha(calls)))
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected advisory lookup"))
    assert ci.main(argv) == 4
    error, = read(Path(argv[-1]) / "summary.json")["errors"]
    assert error["stage"] == "haskell_calls"
    assert not (Path(argv[-1]) / "findings.json").exists()
