"""Offline R reviews keep a namespace call separate from a recorded installation."""
from hashlib import sha256
from pathlib import Path
import re

import pytest

from scripts import ci, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_CODEC = "pkg:cran/Codec@1.2-3"
_GATEWAY = "pkg:cran/Gateway@2.0"


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _tokens(text):
    """Spell the R terminal records for these simple one-line fixtures only."""
    result = []
    for line, source in enumerate(text.splitlines(), 1):
        for match in re.finditer(r"[A-Za-z.]+|[0-9]+|<-|::|[(),;{}]|#.*", source):
            token = match.group()
            rest = source[match.end():]
            kind = {"<-": "LEFT_ASSIGN", "function": "FUNCTION", "::": "NS_GET"}.get(token)
            if token.startswith("#"):
                kind = "COMMENT"
            if token.isdigit():
                kind = "NUM_CONST"
            if not kind and token[0].isalpha():
                if rest.startswith("::"):
                    kind = "SYMBOL_PACKAGE"
                elif rest.startswith("("):
                    kind = "SYMBOL_FUNCTION_CALL"
                elif source[:match.start()].endswith("function("):
                    kind = "SYMBOL_FORMALS"
                else:
                    kind = "SYMBOL"
            result.append([line, match.start() + 1, line, match.end(), kind or repr(token)])
    return result


def _unit(root, name, purl, exports, source):
    path = root / name
    path.write_bytes(source.encode())
    return {"file": name, "purl": purl, "exports": exports, "tokens": _tokens(source), "sha256": _digest(path)}


def _prepare(tmp_path, *, mode="transitive"):
    def pin(name, version, **fields):
        return {"Package": name, "Version": version, "Source": "Repository", "Repository": "CRAN", **fields}

    lock = write(tmp_path / "inventory/renv.lock", {
        "R": {"Version": "4.5.2", "Repositories": [{"Name": "CRAN", "URL": "https://cloud.r-project.org"}]},
        "Packages": {"Gateway": pin("Gateway", "2.0", Requirements=["R", "Codec"]), "Codec": pin("Codec", "1.2-3")},
    })
    build = write(tmp_path / "build.json", {"schema": 1, "lock_sha256": _digest(lock), "roots": ["Gateway"]})
    snapshot = write(tmp_path / "osv.json", [record("CRAN", "Codec")])
    src = tmp_path / "src"
    src.mkdir()
    body = {"unused": "x", "lazy": "ignore(Codec::encode(x))", "dispatch": "UseMethod(x)",
            "arity": "Codec::encode()", "missing": "other(x)", "alias": "utils::encode(x)",
            "unlinked": "Gateway::unknown(x)", "local": "helper(x)",
            "loop": "{ forward(x); Codec::encode(x) }"}.get(mode, "Codec::encode(x)")
    extra = {"local": "helper <- function(x) Codec::encode(x)\n", "lazy": "ignore <- function(x) 1\n"}.get(mode, "")
    units = [
        _unit(src, "privateFile.R", None, [], "run <- function(x) Gateway::forward(x) # secretMarker\n"),
        _unit(src, "gateway.R", _GATEWAY, [] if mode == "private" else ["forward"],
              "forward <- function(x) " + body + "\n" + extra),
        _unit(src, "codec.R", _CODEC, ["encode"], "encode <- function(x) x\n"),
    ]
    capture = write(tmp_path / "calls.json", {"format": "depreach.r.calls", "schema_version": 1,
                                             "r_version": "4.5.2", "units": units})
    review = write(tmp_path / "review.json", {
        "format": "depreach.r.review", "schema_version": 1, "renv_build_sha256": _digest(build),
        "calls_sha256": _digest(capture), "entry": {"symbol": "run", "sha256": units[0]["sha256"]},
        "targets": [{"purl": _CODEC, "symbol": "encode", "sha256": units[2]["sha256"],
                     "advisory": "TEST-Other" if mode == "unreviewed" else "TEST-CRAN"}],
    })
    return [str(lock.parent), "--offline", "--advisories", str(snapshot), "--renv-build", str(build),
            "--r-sources", str(src), "--r-calls", str(capture), "--r-reviewed-targets", str(review),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("mode,status,gap", [
    ("transitive", "reachable", None), ("unused", "no_path_found", None),
    ("lazy", "unknown", "lazy_argument"), ("unreviewed", "unsupported", "no_reviewed_r_target"),
    ("dispatch", "unknown", "dynamic_dispatch"), ("private", "unknown", "unexported_call"),
    ("missing", "unknown", "unresolved_call"), ("alias", "unknown", "unverified_dependency"),
    ("arity", "unknown", "argument_mismatch"), ("local", "reachable", None),
    ("loop", "unknown", "unverified_return"), ("unlinked", "unknown", "unresolved_call"),
])
def test_reviewed_r_path(tmp_path, mode, status, gap):
    argv = _prepare(tmp_path, mode=mode)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    row, = read(out / "findings.json")
    assert row["reachability"]["is_reachable"] is None
    data = row["r_call_evidence"]
    assert data["status"] == status and data["runtime_proven"] is False
    assert data["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert data["reasons"] == ([gap] if gap else [])
    route, = row["dependency_paths"]
    parent, leaf = (s["to"] for s in route["steps"])
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["r_call_evidence"] == data
    assert "R static call review" in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "R static call review" in page and "R 4.5.2" in page
    assert not any(b"secretMarker" in f.read_bytes() or b"privateFile" in f.read_bytes()
                   for f in out.rglob("*") if f.is_file())
    if status != "reachable":
        assert not data["witnesses"]
        return
    witness, = data["witnesses"]
    assert witness["component_ref"] == leaf == route["component_ref"]
    actual = [(s["symbol"], s["component_ref"], s["line"], s["namespace"], s["call_line"]) for s in witness["steps"]]
    expected = [("run", None, 1, "Gateway", 1)]
    if mode == "local":
        expected.extend([("forward", parent, 1, None, 1), ("helper", parent, 2, "Codec", 2)])
    else:
        expected.append(("forward", parent, 1, "Codec", 1))
    assert actual == expected + [("encode", leaf, 1, None, None)]
    assert "Gateway::" in page and "Codec::" in page


def test_recheck_keeps_only_inventory(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    fresh = tmp_path / "fresh"
    assert watch.main([argv[-1], "--offline", "--advisories", argv[3], "-o", str(fresh)]) == 0
    assert "r_calls" not in read(fresh / "summary.json")["projects"][0]
    row, = read(fresh / "findings.json")
    assert "r_call_evidence" not in row
    assert row["reachability"]["status"] == "unsupported"


@pytest.mark.parametrize("damage", [
    "private", "missing_edge", "wrong_r", "wrong_v", "owner", "swapped", "file", "filename", "device",
    "unlisted", "omitted", "unterminated", "token", "kind", "line", "vacuous", "duplicate_digest",
    "duplicate_name", "duplicate_symbol", "entry", "target", "duplicate_target", "nonexport", "review_hash",
    "build_hash", "capture_format", "review_extra", "empty_targets", "duplicate_export", "entry_export",
    "target_export", "wrong_sha", "float", "schema_bool", "base_package", "bom", "approval",
])
def test_unbound_input_rejected_before_provider(tmp_path, monkeypatch, damage):
    argv = _prepare(tmp_path)
    lock, build, source, calls, catalog = (tmp_path / name for name in
                                          ("inventory/renv.lock", "build.json", "src", "calls.json", "review.json"))
    inventory, receipt, capture, review = map(read, (lock, build, calls, catalog))
    units = capture["units"]
    app, gateway, codec = units
    target, = review["targets"]
    if damage == "private":
        inventory["Packages"]["Codec"]["RemoteUrl"] = "https://private.invalid"
    elif damage == "missing_edge":
        inventory["Packages"]["Gateway"]["Requirements"] = []
    elif damage == "wrong_r":
        inventory["R"]["Version"] = "4.5.1"
    elif damage == "wrong_v":
        codec["purl"] = target["purl"] = "pkg:cran/Codec@1.2.3"
    elif damage == "owner":
        app["purl"] = _GATEWAY
    elif damage == "swapped":
        gateway["file"], codec["file"] = codec["file"], gateway["file"]
    elif damage == "file":
        (source / "gateway.R").write_bytes(b"forward <- function(x) x")
    elif damage == "filename":
        gateway["file"] = "../gateway.R"
    elif damage == "device":
        gateway["file"] = "con.R"
    elif damage == "unlisted":
        gateway["exports"].append("ghost")
    elif damage == "omitted":
        gateway["tokens"].pop()
    elif damage == "unterminated":
        gateway["tokens"][-1][3] += 1
    elif damage == "token":
        gateway["tokens"][1][4] = "COMMENT"
    elif damage == "kind":
        gateway["tokens"][6][4] = "SYMBOL"
    elif damage == "line":
        gateway["tokens"][0][0] = True
    elif damage == "vacuous":
        units.clear()
    elif damage == "duplicate_digest":
        units.append(_unit(source, "second.R", None, [], (source / "codec.R").read_text()))
    elif damage == "duplicate_name":
        units.append(dict(gateway, file="GATEWAY.R"))
    elif damage == "duplicate_symbol":
        units.append(_unit(source, "second.R", _GATEWAY, [], "forward <- function(x) x\n"))
    elif damage == "entry":
        review["entry"]["sha256"] = codec["sha256"]
    elif damage == "target":
        target["symbol"] = "forward"
    elif damage == "duplicate_target":
        review["targets"].append(target)
    elif damage == "nonexport":
        codec["exports"] = []
    elif damage == "capture_format":
        capture["format"] = "depreach.r.review"
    elif damage == "review_extra":
        review["secretMarker"] = True
    elif damage == "empty_targets":
        review["targets"] = []
    elif damage == "duplicate_export":
        gateway["exports"] *= 2
    elif damage == "entry_export":
        app["exports"] = ["run"]
    elif damage == "target_export":
        target["purl"] = _GATEWAY
    elif damage == "wrong_sha":
        target["sha256"] = gateway["sha256"]
    elif damage == "float":
        review["schema_version"] = 1.0
    elif damage == "schema_bool":
        capture["schema_version"] = True
    elif damage == "base_package":
        inventory["Packages"]["base"] = dict(inventory["Packages"].pop("Codec"), Package="base")
        inventory["Packages"]["Gateway"]["Requirements"] = ["R", "base"]
        codec["purl"] = target["purl"] = "pkg:cran/base@1.2-3"
    elif damage == "bom":
        path = source / gateway["file"]
        path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
        gateway["sha256"] = _digest(path)
    elif damage == "approval":
        receipt["roots"] = ["Codec"]
    else:
        assert damage in {"review_hash", "build_hash"}
    write(lock, inventory)
    receipt["lock_sha256"] = _digest(lock)
    write(build, receipt)
    write(calls, capture)
    review["calls_sha256"] = "0" * 64 if damage == "review_hash" else _digest(calls)
    review["renv_build_sha256"] = "0" * 64 if damage == "build_hash" else _digest(build)
    write(catalog, review)

    def unexpected(*args, **kwargs):
        pytest.fail("No lookup for an inconsistent R review")

    monkeypatch.setattr(ci.Advisories, "lookup", unexpected)
    monkeypatch.setattr(ci.Advisories, "prefetch", unexpected)
    assert ci.main(argv) == 4
    summary = read(tmp_path / "out/summary.json")
    assert summary["errors"] and not summary["findings"]
    assert not any(b"secretMarker" in f.read_bytes() for f in (tmp_path / "out").rglob("*") if f.is_file())


@pytest.mark.parametrize("key", ["--renv-build", "--r-sources", "--r-calls", "--r-reviewed-targets"])
@pytest.mark.parametrize("mode", ["repeat", "missing"])
def test_complete_flag_set_required(tmp_path, key, mode):
    argv = _prepare(tmp_path)
    index = argv.index(key)
    if mode == "repeat":
        argv.extend(argv[index:index + 2])
    else:
        del argv[index:index + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("path", ["src/codec.R", "review.json", "calls.json", "build.json", "inventory/renv.lock"])
def test_late_change_cannot_publish_stale_witness(tmp_path, monkeypatch, path):
    argv = _prepare(tmp_path)
    original = ci.Advisories.lookup

    def replace(provider, purl):
        (tmp_path / path).write_bytes(b"late change")
        return original(provider, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", replace)
    assert ci.main(argv) == 4
    assert not any("r_call_evidence" in row
                   for file in (tmp_path / "out").rglob("findings.json") for row in read(file))


@pytest.mark.parametrize("package", ["Gateway", "Codec"])
@pytest.mark.parametrize("constraint,allowed", [
    ("R (>= 4.6.0)", False), ("R (< 4.4.0)", False), ("R (== 4.5.1)", False),
    ("R (>= 4.5.2)", True), ("R (== 4.5-2.0)", True), ("R (<= 4.5.2)", True),
    ("R (> 4.5.2)", False), ("R (<= 4.5)", False), ("R (>= broken)", False),
])
def test_review_checks_selected_packages_against_parser_runtime(tmp_path, monkeypatch, package, constraint, allowed):
    argv = _prepare(tmp_path)
    lock, build, review = tmp_path / "inventory/renv.lock", tmp_path / "build.json", tmp_path / "review.json"
    inventory = read(lock)
    pin = inventory["Packages"][package]
    if package == "Gateway":
        del pin["Requirements"]
        pin["Imports"] = ["Codec"]
    pin["Depends"] = ["R (>= 4.0)", constraint]
    write(lock, inventory)
    write(build, dict(read(build), lock_sha256=_digest(lock)))
    write(review, dict(read(review), renv_build_sha256=_digest(build)))

    def unexpected(*args, **kwargs):
        pytest.fail("No lookup for an incompatible selected package")

    if not allowed:
        monkeypatch.setattr(ci.Advisories, "lookup", unexpected)
        monkeypatch.setattr(ci.Advisories, "prefetch", unexpected)
    assert ci.main(argv) == (1 if allowed else 4)
    if allowed:
        row, = read(tmp_path / "out/findings.json")
        assert row["r_call_evidence"]["status"] == "reachable"
