"""Bind reviewed raw SIL to a diamond-shaped SwiftPM graph and one lock policy."""
from pathlib import Path

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_mobile import SWIFT
from tests.test_ci_swift_build import _hash, _prepare as _selection
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_APP = "$s3App5startyyF"
_HELPER = "$s7Gateway7forwardyyF"
_TARGET = "$s8CodecKit6encodeyyF"
_OVERLOAD = "$s8CodecKit6encodeyySiF"
_MISSING = "$s7Gateway7missingyyF"
_GATEWAY = "pkg:swift/github.com/Team/Gateway@2.0.0"
_THIN = "$@convention(thin) () -> ()"


def _definition(symbol, *calls, parameter=False):
    signature = "$@convention(thin) (Int) -> ()" if parameter else _THIN
    block = "bb0(%0 : $Int):" if parameter else "bb0:"
    lines = [f"sil [ossa] @{symbol} : {signature} {{", block]
    index = int(parameter)
    for target in calls:
        lines += [f"  %{index} = function_ref @{target} : {_THIN}",
                  f"  %{index + 1} = apply %{index}() : {_THIN}"]
        index += 2
    lines += [f"  %{index} = tuple ()", f"  return %{index} : $()", "}"]
    return "\n".join(lines)


def _source(path, *definitions):
    raw = "\n\n".join(["sil_stage raw", "// private_source_marker", *definitions]) + "\n"
    path.write_bytes(raw.encode())
    return _hash(path)


def _prepare(tmp_path, *, mode="transitive"):
    argv = _selection(tmp_path)
    root = tmp_path / "sil"
    root.mkdir()

    def module(name, purl, revision, *definitions):
        file = root / (name + ".sil")
        return {"module": name, "purl": purl, "revision": revision, "file": file.name,
                "sha256": _source(file, *definitions)}

    main = _definition(_APP, _MISSING, _HELPER) if mode == "unresolved" else _definition(_APP, _HELPER)
    modules = [module("App", None, None, main),
               module("Gateway", _GATEWAY, "b" * 40, _definition(_HELPER, _TARGET)),
               module("CodecKit", SWIFT, "a" * 40, _definition(_TARGET), _definition(_OVERLOAD, parameter=True))]
    catalog = write(tmp_path / "review.json", {
        "format": "depreach.swift.review", "schema_version": 1,
        "swift_build_sha256": _hash(tmp_path / "approval.json"),
        "entry": {"module": "App", "symbol": _APP}, "modules": modules,
        "targets": [{"purl": SWIFT, "advisory": "TEST-other" if mode == "other" else "TEST-SwiftURL",
                     "module": "CodecKit", "symbol": _OVERLOAD if mode == "unused" else _TARGET}],
    })
    return [*argv[:-2], "--swift-sil", str(root), "--swift-reviewed-targets", str(catalog),
            "--fail-on", "any", *argv[-2:]]


def _replace(root, name, *definitions):
    path = root / "review.json"
    catalog = read(path)
    item, = [item for item in catalog["modules"] if item["module"] == name]
    item["sha256"] = _source(root / "sil" / item["file"], *definitions)
    write(path, catalog)


def _reject(argv):
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["errors"] and not summary["findings"]
    assert all(not read(file) for file in out.rglob("findings.json"))


def _evidence(argv):
    assert ci.main(argv) == 1
    row, = read(Path(argv[-1]) / "findings.json")
    return row["swift_call_evidence"]


@pytest.mark.parametrize("mode,status,reason", [
    ("transitive", "reachable", None), ("unused", "no_path_found", None),
    ("unresolved", "unknown", "swift_unselected_function"), ("other", "unsupported", "no_reviewed_swift_target"),
])
def test_review_constrains_calls_to_exact_symbol_and_revision(tmp_path, mode, status, reason):
    argv = _prepare(tmp_path, mode=mode)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["coverage"] == "partial"
    project, = summary["projects"]
    data = project["swift_calls"]
    assert data["scope"] == "swift_sil_static_v1" and data["runtime_proven"] is False
    assert data["review_sha256"] == _hash(tmp_path / "review.json")
    assert data["swift_build_sha256"] == _hash(tmp_path / "approval.json") == project["swift_build"]["build_sha256"]
    assert data["entry_sha256"] == _hash(tmp_path / "sil/App.sil")
    assert data["status"] == ("incomplete" if reason else "analyzed")
    assert (data["modules"], data["functions"], data["visited"]) == (3, 4, 1 if mode == "unresolved" else 3)
    assert data["counts"] == {status: 1} and data["unmatched_reviews"] == int(mode == "other")
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert row["dependency_paths"][0]["status"] == "unknown"
    evidence = row["swift_call_evidence"]
    report, = read(out / "results.sarif")["runs"][0]["results"]
    assert report["properties"]["swift_call_evidence"] == evidence and "codeFlows" not in report
    assert evidence["status"] == status and evidence["runtime_proven"] is False
    assert evidence["calls_evaluated"] is (status != "unsupported")
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert evidence["reasons"] == ([reason] if reason else [])
    if status == "reachable":
        witness, = evidence["witnesses"]
        selection = row["swift_build_evidence"]
        assert witness["component_ref"] == selection["component_ref"] == row["component_refs"][0]
        assert witness["revision"] == selection["steps"][-1]["revision"] == "a" * 40
        steps = witness["steps"]
        assert [(s["module"], s["symbol"], s["purl"]) for s in steps] == [
            ("App", _APP, None), ("Gateway", _HELPER, _GATEWAY), ("CodecKit", _TARGET, SWIFT),
        ]
        for n, step in enumerate(steps):
            path = tmp_path / "sil" / (step["module"] + ".sil")
            lines = path.read_text().splitlines()
            assert step["sha256"] == _hash(path) and "@" + step["symbol"] in lines[step["line"] - 1]
            if n == len(steps) - 1:
                assert step["call_line"] is None
            else:
                assert " = apply " in lines[step["call_line"] - 1]
    else:
        assert not evidence["witnesses"]
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (b"private_source_marker", b"/private/",
                                                                     b"PrivateDisplay", b"PrivateTrait"))


@pytest.mark.parametrize("part,changes", [
    ("catalog", {"format": "depreach.jvm.review"}), ("catalog", {"schema_version": True}),
    ("catalog", {"swift_build_sha256": "0" * 64}), ("catalog", {"location": "/private"}),
    ("catalog", {"modules": []}), ("catalog", {"targets": []}),
    ("entry", {"module": "CodecKit", "symbol": _TARGET}), ("entry", {"symbol": {}}),
    ("entry", {"symbol": "$s3App5otheryyF"}), ("entry", {"module": "NewApp"}),
    ("app", {"purl": SWIFT}), ("app", {"revision": "a" * 40}),
    ("gateway", {"module": False}), ("gateway", {"purl": None, "revision": None}),
    ("gateway", {"module": "app"}), ("gateway", {"module": "Adapter"}),
    ("gateway", {"sha256": "a" * 64}), ("gateway", {"file": []}),
    ("gateway", {"file": "../sil/Gateway.sil"}), ("codec", {"file": "CON.sil"}),
    ("codec", {"file": "gATEway.sil"}), ("gateway", {"file": "Gateway.sil:stream"}),
    ("gateway", {"purl": _GATEWAY.replace("2.0.0", "2.0.1")}),
    ("gateway", {"revision": "c" * 40}), ("codec", {"revision": "A" * 40}),
    ("gateway", {"revision": "b" * 7}),
    ("target", {"file": "CodecKit.sil"}), ("target", {"module": "Gateway"}),
    ("target", {"module": "Codec", "symbol": "$s5Codec6encodeyyF"}),
    ("target", {"symbol": "$s8CodecKit6encodeyySSF"}),
    ("target", {"purl": SWIFT.replace("1.2.3", "1.2.4")}), ("target", {"advisory": "invalid"}),
    ("target", {"module": "App", "symbol": _APP}), ("target", {"symbol": 1}),
])
def test_bad_identity_is_rejected_without_an_advisory_match(tmp_path, part, changes):
    argv = _prepare(tmp_path)
    write(tmp_path / "osv.json", [])
    path = tmp_path / "review.json"
    catalog = read(path)
    app, middle, leaf = catalog["modules"]
    sections = {"catalog": catalog, "entry": catalog["entry"], "target": catalog["targets"][0],
                "app": app, "gateway": middle, "codec": leaf}
    sections[part].update(changes)
    write(path, catalog)
    _reject(argv)


@pytest.mark.parametrize("damage", [
    "root_missing", "module_fields", "duplicate_digest", "duplicate_module", "duplicate_target",
    "excess_modules", "excess_targets",
])
def test_review_requires_unambiguous_bounded_modules_and_targets(tmp_path, damage):
    argv = _prepare(tmp_path)
    path = tmp_path / "review.json"
    catalog = read(path)
    modules = catalog["modules"]
    if damage == "root_missing":
        modules.pop(0)
    elif damage == "module_fields":
        del modules[1]["revision"]
    elif damage == "duplicate_digest":
        modules[2]["sha256"] = modules[1]["sha256"]
    elif damage == "duplicate_module":
        modules.append(modules[2])
    elif damage == "duplicate_target":
        catalog["targets"].append(catalog["targets"][0])
    elif damage == "excess_modules":
        catalog["modules"] *= 43
    elif damage == "excess_targets":
        catalog["targets"] *= 257
    write(path, catalog)
    _reject(argv)


@pytest.mark.parametrize("damage", ["stale", "missing", "internal", "main_in_library", "declaration", "signature"])
def test_sil_is_a_checked_external_definition(tmp_path, damage):
    argv = _prepare(tmp_path)
    path = tmp_path / "sil/Gateway.sil"
    if damage == "stale":
        path.write_bytes(path.read_bytes() + b"\n")
    elif damage == "missing":
        path.rename(tmp_path / "absent.sil")
    elif damage == "internal":
        destination = Path(argv[0]) / "sil"
        path.parent.rename(destination)
        argv[argv.index("--swift-sil") + 1] = str(destination)
    elif damage == "main_in_library":
        _replace(tmp_path, "Gateway", _definition("main"), _definition(_HELPER, _TARGET))
    elif damage == "declaration":
        _replace(tmp_path, "CodecKit", f"sil @{_TARGET} : {_THIN}", _definition(_OVERLOAD, parameter=True))
    else:
        _replace(tmp_path, "CodecKit", _definition(_TARGET, parameter=True))
    _reject(argv)


@pytest.mark.parametrize("mode", ["selected", "unreachable", "after_external"])
def test_no_hop_to_an_unrelated_parent_even_without_findings(tmp_path, mode):
    argv = _prepare(tmp_path)
    # The leaf remains pinned and reachable through Adapter in SwiftPM.
    # Gateway's SIL still calls it after removing the Gateway -> leaf edge.
    deps = tmp_path / "deps.json"
    graph = read(deps)
    graph["dependencies"][0]["dependencies"].clear()
    write(deps, graph)
    approval = tmp_path / "approval.json"
    write(approval, dict(read(approval), deps_sha256=_hash(deps)))
    path = tmp_path / "review.json"
    write(path, dict(read(path), swift_build_sha256=_hash(approval)))
    if mode == "unreachable":
        _replace(tmp_path, "App", _definition(_APP))
    if mode == "after_external":
        _replace(tmp_path, "Gateway", _definition(_HELPER, _MISSING, _TARGET))
    write(tmp_path / "osv.json", [])
    assert ci.main([*argv[:8], "-o", str(tmp_path / "valid-package-tree")]) == 0
    _reject(argv)


def test_one_package_can_own_multiple_modules(tmp_path):
    argv = _prepare(tmp_path)
    bridge = "$s6Bridge7forwardyyF"
    _replace(tmp_path, "Gateway", _definition(_HELPER, bridge))
    path = tmp_path / "review.json"
    catalog = read(path)
    digest = _source(tmp_path / "sil/Bridge.sil", _definition(bridge, _TARGET))
    catalog["modules"].append({"module": "Bridge", "file": "Bridge.sil", "sha256": digest,
                               "purl": _GATEWAY, "revision": "b" * 40})
    catalog["modules"].reverse()
    write(path, catalog)
    witness, = _evidence(argv)["witnesses"]
    assert [(s["module"], s["purl"]) for s in witness["steps"]] == [
        ("App", None), ("Gateway", _GATEWAY), ("Bridge", _GATEWAY), ("CodecKit", SWIFT),
    ]


def test_a_package_path_through_an_omitted_module_is_not_a_call(tmp_path):
    argv = _prepare(tmp_path)
    path = tmp_path / "review.json"
    catalog = read(path)
    catalog["modules"].pop(1)
    write(path, catalog)
    result = _evidence(argv)
    assert result["status"] == "unknown" and result["is_reachable"] is None
    assert result["reasons"] == ["swift_unselected_function"] and result["witnesses"] == []


@pytest.mark.parametrize("mode", ["cycle", "external", "after", "disconnected"])
def test_only_returning_helpers_enable_subsequent_calls(tmp_path, mode):
    argv = _prepare(tmp_path)
    local = "$s3App6prefixyyF"
    if mode == "disconnected":
        _replace(tmp_path, "App", _definition(_APP), _definition(local, _MISSING))
    elif mode == "after":
        _replace(tmp_path, "App", _definition(_APP, _HELPER, _MISSING))
    else:
        _replace(tmp_path, "App", _definition(_APP, local, _HELPER),
                 _definition(local, local if mode == "cycle" else _MISSING))
    evidence = _evidence(argv)
    if mode == "disconnected":
        assert evidence["status"] == "no_path_found" and evidence["reasons"] == []
    elif mode == "after":
        assert evidence["status"] == "reachable" and evidence["reasons"] == ["swift_unselected_function"]
    else:
        assert evidence["status"] == "unknown" and "swift_return_unverified" in evidence["reasons"]
        assert not evidence["witnesses"]


@pytest.mark.parametrize("ambiguous", [False, True])
def test_exact_advisory_alias_cannot_select_two_reviews(tmp_path, ambiguous):
    argv = _prepare(tmp_path)
    path = tmp_path / "review.json"
    catalog = read(path)
    targets = catalog["targets"]
    alias = "CVE-2000-0001"
    if ambiguous:
        targets.append(dict(targets[0], advisory=alias))
    else:
        targets[0]["advisory"] = alias
    write(path, catalog)
    db = tmp_path / "osv.json"
    write(db, [dict(read(db)[0], aliases=[alias])])
    if ambiguous:
        _reject(argv)
    else:
        witness, = _evidence(argv)["witnesses"]
        assert witness["advisory"] == alias


def test_executable_entry_needs_explicit_main_approval(tmp_path):
    argv = _prepare(tmp_path)
    argv_type = "UnsafeMutablePointer<Optional<UnsafeMutablePointer<Int8>>>"
    executable = f"""sil [ossa] @main : $@convention(c) (Int32, {argv_type}) -> Int32 {{
bb0(%0 : $Int32, %1 : ${argv_type}):
  %2 = function_ref @{_HELPER} : {_THIN}
  %3 = apply %2() : {_THIN}
  return %0 : $Int32
}}"""
    _replace(tmp_path, "App", executable)
    path = tmp_path / "review.json"
    catalog = read(path)
    catalog["entry"]["symbol"] = "main"
    write(path, catalog)
    witness, = _evidence(argv)["witnesses"]
    assert [s["symbol"] for s in witness["steps"]] == ["main", _HELPER, _TARGET]


def test_bounded_walk_keeps_a_deep_target_indeterminate(tmp_path):
    argv = _prepare(tmp_path)
    chain = [_APP] + [f"$s3App4f{i:03d}yyF" for i in range(64)] + [_HELPER]
    _replace(tmp_path, "App", *(_definition(x, y) for x, y in zip(chain, chain[1:])))
    evidence = _evidence(argv)
    assert evidence["status"] == "unknown" and evidence["is_reachable"] is None
    assert evidence["reasons"] == ["call_depth_limit"] and not evidence["witnesses"]


def test_excess_witnesses_preserve_path_and_limit(tmp_path):
    argv = _prepare(tmp_path)
    targets = [f"$s8CodecKit5test{i}yyF" for i in range(9)]
    _replace(tmp_path, "Gateway", _definition(_HELPER, *targets))
    _replace(tmp_path, "CodecKit", *(_definition(name) for name in targets))
    path = tmp_path / "review.json"
    catalog = read(path)
    catalog["targets"] = [dict(catalog["targets"][0], symbol=name) for name in targets]
    write(path, catalog)
    evidence = _evidence(argv)
    assert evidence["status"] == "reachable" and evidence["is_reachable"] is True
    assert evidence["reasons"] == ["call_witness_limit"]
    assert [w["steps"][-1]["symbol"] for w in evidence["witnesses"]] == targets[:8]


def test_approved_calls_include_only_modules_named_in_the_review(tmp_path):
    argv = _prepare(tmp_path)
    (tmp_path / "sil/Extra.sil").write_bytes(b"Unreviewed stale output")
    assert _evidence(argv)["status"] == "reachable"
