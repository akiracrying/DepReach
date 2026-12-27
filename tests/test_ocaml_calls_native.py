"""Compile authored OCaml units separately. Only the trusted capture helper is run."""
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci, ci_data
from tests.ocaml_fixtures import GATEWAY, PURL, approve, prepare, sha
from tests.test_ci import read, write


_OCAMLC = Path(os.environ.get("DEPREACH_OCAMLC_BINARY", ""))
pytestmark = pytest.mark.skipif(not _OCAMLC.is_absolute(), reason="requires explicitly provisioned OCaml 5.4")
_CAPTURE = Path(__file__).resolve().parents[1] / "tools/ocaml_capture/capture.ml"
_CODEC = """let bad (x : int) = ()
let pair (x : int) (y : int) = ()
"""
_GATEWAY = """let forward (n : int) =
  Codec.bad n
"""
_PROGRAMS = {
    "transitive": "open Gateway\nlet () = forward 7",
    "direct": "let () = Codec.bad 7",
    "helper": "let run () =\n  Codec.bad 7\nlet () = run ()",
    "local": "open Codec\nlet bad (n : int) = ()\nlet () = bad 7",
    "unused": "let unused (n : int) = Codec.bad n\nlet () = ()",
    "higher": "let () = List.iter Codec.bad [7]",
    "deferred": "let () = ignore (fun () -> Codec.bad 7)",
    "partial": "let () = ignore (Codec.pair 7)",
    "guard": "let () = if false then Codec.bad 7",
    "unmodeled": "let () = let x = 7 in Codec.bad x",
    "dispatch": "let () = (object method bad n = Codec.bad n end)#bad 7",
    "missing": "let () = Other.forward 7",
}


class _Build:
    def __init__(self, root):
        self.root = root
        self.runtime = _OCAMLC.with_name("ocamlrun.exe" if os.name == "nt" else "ocamlrun")
        self.env = dict(HOME=str(root), TMPDIR=str(root), TEMP=str(root), TMP=str(root), LC_ALL="C.UTF-8",
                        PATH=os.pathsep.join((str(_OCAMLC.parent), "/usr/bin", "/bin")))
        if os.name == "nt":
            self.env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], USERPROFILE=str(root), APPDATA=str(root),
                            LOCALAPPDATA=str(root), PATH=str(_OCAMLC.parent),
                            OCAMLLIB=str(_OCAMLC.parent.parent / "lib/ocaml"))
        self.version = self.compile("-version").decode("ascii").strip()
        assert self.version in ("5.4.0", "5.4.1")
        (root / "capture.ml").write_bytes(_CAPTURE.read_bytes())
        self.compile("-I", "+compiler-libs", "ocamlcommon.cma", "capture.ml", "-o", "capture.byte")
        self.codec = self.unit("codec", "Codec", _CODEC)
        self.gateway = self.unit("gateway", "Gateway", _GATEWAY, self.codec)
        self.other = self.unit("other", "Other", _GATEWAY, self.codec)

    def compile(self, *args, cwd=None):
        return subprocess.check_output([_OCAMLC, *args], cwd=cwd or self.root, env=self.env,
                                       stdin=subprocess.DEVNULL, timeout=60)

    def unit(self, folder, module, source, *imports, interface=None):
        cwd = self.root / folder
        cwd.mkdir()
        (cwd / f"{module}.ml").write_bytes(source.encode("ascii"))
        if interface:
            (cwd / f"{module}.mli").write_bytes(interface.encode("ascii"))
            self.compile("-bin-annot", "-c", f"{module}.mli", cwd=cwd)
        includes = [arg for path in imports for arg in ("-I", path.parent)]
        self.compile("-bin-annot", "-c", *includes, f"{module}.ml", cwd=cwd)
        return cwd / f"{module}.cmt"

    def export(self, *paths, check=True):
        return subprocess.run([self.runtime, "capture.byte", *paths], check=check, cwd=self.root, env=self.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60)


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    return _Build(tmp_path_factory.mktemp("trusted-ocaml"))


@pytest.fixture(scope="module")
def captures(build):
    snapshots = {}
    for case, source in _PROGRAMS.items():
        main = build.unit(case, "Main", f"(* privateMarker *)\n{source}\n", build.codec, build.gateway, build.other)
        # Other is available to the compiler but deliberately missing from the export.
        snapshots[case] = build.export(main, build.gateway, build.codec).stdout
    alternate = build.unit("alternative", "Codec", _CODEC + "let extra (x : int) = ()\n")
    main = build.unit("alternative-main", "Main", _PROGRAMS["direct"], alternate)
    snapshots["alternative"] = build.export(main, alternate).stdout
    return snapshots


def test_native_capture_preserves_compiler_resolved_imports(build, captures):
    raw = build.export(build.root / "transitive/Main.cmt", build.gateway, build.codec).stdout
    assert raw == captures["transitive"] and b"privateMarker" not in raw and build.root.name.encode() not in raw
    doc = json.loads(raw)
    assert doc["ocaml_version"] == build.version
    modules = {m["module"]: m for m in doc["modules"]}
    assert modules.keys() == {"Main", "Gateway", "Codec"}
    for source, target, name, line in (("Main", "Gateway", "forward", 3), ("Gateway", "Codec", "bad", 2)):
        binding, = modules[source]["functions"]
        assert binding["body"] == {"kind": "call", "module": target, "name": name, "arguments": 1,
                                   "interface_digest": modules[target]["interface_digest"], "line": line}


def test_native_unused_import_must_agree_with_selected_interface(build):
    duplicate = build.unit("new-codec", "Codec", _CODEC + "let another (x : int) = ()\n")
    main = build.unit("open-only", "Main", "open Codec\nlet () = ()", duplicate)
    assert build.export(main, duplicate).returncode == 0
    result = build.export(main, build.gateway, build.codec, check=False)
    assert result.returncode != 0 and not result.stdout


@pytest.mark.parametrize("case", ["duplicate", "interface", "module_alias", "shadow", "alias", "effects", "double",
                                  "redirect"])
def test_native_capture_rejects_ambiguous_or_incomplete_units(build, case):
    source = {
        "module_alias": "module Proxy = Codec\nlet () = Proxy.bad 7",
        "shadow": "let run (n : int) = Codec.bad n\nlet run (n : int) = ()\nlet () = run 7",
        "alias": "let run = Codec.bad\nlet () = run 7",
        "double": "let () = Codec.bad 7\nlet () = ()",
        "redirect": 'let () =\n# 8 "privateMarker.ml"\n Codec.bad 7',
    }.get(case, _PROGRAMS["direct"])
    codec = build.codec
    if case == "interface":
        codec = build.unit("separate-interface", "Codec", _CODEC, interface="val bad : int -> unit\n")
    main = build.unit(case, "Main", source, codec)
    units = [codec]
    if case == "duplicate":
        units.append(codec)
    if case == "effects":
        units.append(build.unit("effects-lib", "Effects", "let () = Codec.bad 7", codec))
    proc = build.export(main, *units, check=False)
    assert proc.returncode != 0 and not proc.stdout


@pytest.fixture
def offline_scan(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A saved OCaml export requires neither a toolchain nor a network connection")

    for name in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(name, forbidden)


def _prepare(root, build, captures, case):
    argv = prepare(root, case="transitive" if case == "transitive" else "direct", version=build.version)
    (root / "calls.json").write_bytes(captures["direct" if case == "unreviewed" else case])
    catalog = read(root / "review.json")
    target, = catalog["targets"]
    if case == "partial":
        target.update(name="pair", arity=2)
    if case == "unreviewed":
        target.update(advisory="TEST-Other")
    write(root / "review.json", catalog)
    approve(root)
    return argv


@pytest.mark.parametrize("case,status,reason", [
    ("transitive", "reachable", None),
    ("direct", "reachable", None),
    ("helper", "reachable", None),
    ("local", "no_path_found", None),
    ("unused", "no_path_found", None),
    ("higher", "unknown", "higher_order"),
    ("deferred", "unknown", "deferred_argument"),
    ("partial", "unknown", "partial_application"),
    ("guard", "unknown", "control_flow"),
    ("unmodeled", "unknown", "unsupported_body"),
    ("dispatch", "unknown", "unresolved_call"),
    ("missing", "unknown", "unresolved_call"),
    ("unreviewed", "unsupported", "no_reviewed_ocaml_target"),
])
def test_native_typed_calls_match_only_reviewed_paths(tmp_path, build, captures, offline_scan, case, status, reason):
    argv = _prepare(tmp_path, build, captures, case)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    summary = read(out / "summary.json")
    project, = summary["projects"]
    stats = project["ocaml_calls"]
    assert summary["exit_code"] == 1 and summary["coverage"] == "partial"
    assert stats["scope"] == "ocaml_typed_static_v1" and stats["runtime_proven"] is False
    assert stats["compiler"] == f"pkg:opam/ocaml-base-compiler@{build.version}"
    assert stats["switch_sha256"] == sha(tmp_path / "inventory/opam-switch.export")
    assert stats["opam_build_sha256"] == sha(tmp_path / "opam.json")
    assert stats["counts"] == {status: 1} and stats["calls_sha256"] == sha(tmp_path / "calls.json")
    row, = read(out / "findings.json")
    assert [row] == read(out / "project-0001/findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    route, = row["dependency_paths"]
    packages = [GATEWAY, PURL] if case == "transitive" else [PURL]
    assert [step["purl"] for step in route["steps"]] == packages
    proof = row["ocaml_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["reasons"] == ([reason] if reason else [])
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["ocaml_call_evidence"] == proof
    assert result["properties"]["isReachable"] is None
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "OCaml static call review" in html and ("Codec.bad/1" in html) == (status == "reachable")
    assert not any(b"privateMarker" in f.read_bytes() for f in out.rglob("*") if f.is_file())
    if status != "reachable":
        assert not proof["witnesses"]
        return
    witness, = proof["witnesses"]
    assert witness["component_ref"] == route["component_ref"]
    assert witness["advisory"] == "TEST-1" and witness["advisory"] in row["aliases"]
    assert [s["component_ref"] for s in witness["steps"] if s["module"] != "Main"] == [
        edge["to"] for edge in route["steps"]]
    entry_line = {"helper": 4, "transitive": 3, "direct": 2}[case]
    expected = [("Main", "@init", 0, entry_line, entry_line)]
    if case == "transitive":
        expected.append(("Gateway", "forward", 1, 1, 2))
    elif case == "helper":
        expected.append(("Main", "run", 1, 2, 3))
    expected.append(("Codec", "bad", 1, 1, None))
    assert [(s["module"], s["name"], s["arity"], s["line"], s["call_line"]) for s in witness["steps"]] == expected
    modules = {m["module"]: m for m in read(tmp_path / "calls.json")["modules"]}
    for step in witness["steps"]:
        unit = modules[step["module"]]
        assert all(step[key] == unit[key] for key in ("source_digest", "interface_digest"))
        assert (step["component_ref"] is None) == (step["module"] == "Main")


@pytest.mark.parametrize("change", ["old_calls", "old_receipt", "compiler", "switch", "entry", "wrong_version",
                                    "wrong_arity", "wrong_owner", "missing_owner", "duplicate", "interface"])
def test_native_review_rejects_stale_bindings(tmp_path, build, captures, offline_scan, monkeypatch, change):
    argv = _prepare(tmp_path, build, captures, "transitive")
    calls = tmp_path / "calls.json"
    review = tmp_path / "review.json"
    doc, catalog = read(calls), read(review)
    if change == "old_calls":
        calls.write_bytes(captures["unused"])
    elif change == "old_receipt":
        with (tmp_path / "opam.json").open("ab") as stream:
            stream.write(b"\n")
    else:
        other = "5.4.0" if build.version == "5.4.1" else "5.4.1"
        if change == "compiler":
            doc["ocaml_version"] = other
        elif change == "switch":
            catalog["compiler"] = f"pkg:opam/ocaml-base-compiler@{other}"
            doc["ocaml_version"] = other
        elif change == "entry":
            catalog["entry"] = "Gateway"
        elif change == "wrong_version":
            catalog["targets"][0]["purl"] = "pkg:opam/codec@2.0.0"
        elif change == "wrong_arity":
            catalog["targets"][0]["arity"] = 2
        elif change == "wrong_owner":
            first, second = catalog["owners"]
            first["purl"], second["purl"] = second["purl"], first["purl"]
        elif change == "missing_owner":
            catalog["owners"].pop()
        elif change == "duplicate":
            doc["modules"].append(doc["modules"][0])
        elif change == "interface":
            codec = next(m for m in doc["modules"] if m["module"] == "Codec")
            other_units = json.loads(captures["alternative"])["modules"]
            replacement = next(m for m in other_units if m["module"] == "Codec")
            assert replacement["interface_digest"] != codec["interface_digest"]
            codec.update(replacement)
        write(calls, doc)
        write(review, dict(catalog, calls_sha256=sha(calls)))
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected advisory lookup"))
    assert ci.main(argv) == 4
    error, = read(Path(argv[-1]) / "summary.json")["errors"]
    assert error["stage"] == "ocaml_calls"
    assert not (Path(argv[-1]) / "findings.json").exists()
