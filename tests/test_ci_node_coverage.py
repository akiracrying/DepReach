"""Replay synthetic V8 JSON against two separately installed copies of the same archive."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from scripts import ci, watch
from scripts.npm_paths import instance_ref
from tests.test_ci import advisory, read, write
from tests.test_ci_node_evidence import run
from tests.test_fleet import offline
from tests.test_node_reviewed import FUNCTION, INNER, OTHER, OUTER, PURL, catalog, target
from tests.test_npm_sources import archive, sri


_REPORTED = "function_count_reported"
_ZERO = "not_observed"
_PREFIX = "/* π \U0001f34e */ "
_MODULE = _PREFIX + FUNCTION + " module.exports = {run};"
_GATEWAY = "const inner = require('inner'); function start(){inner.run()} module.exports = {start};"
_DIRECT = "const lib = require('inner'); lib.run('privateSourceValue');"
_NESTED = "const outer = require('outer'); outer.start();"
_LOCK = "package-lock.json"
_MANIFEST = "package.json"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _length(text):
    return len(text.encode("utf-16-le")) // 2


def _source(cache, installed, manifest, text, *copies):
    name, version = manifest["name"], manifest["version"]
    files = {"package/package.json": json.dumps(manifest).encode(), "package/index.js": text.encode()}
    raw = archive(name, version, files)
    for location in copies:
        destination = installed / location
        destination.mkdir(parents=True)
        for path, data in files.items():
            (destination / path.split("/")[1]).write_bytes(data)
    url = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
    key = _sha(json.dumps([f"pkg:npm/{name}@{version}", url, sri(raw)]).encode())
    (cache / (key + ".tgz")).write_bytes(raw)
    return {"version": version, "resolved": url, "integrity": sri(raw),
            **({"dependencies": manifest["dependencies"]} if "dependencies" in manifest else {})}


def _checkout(tmp_path):
    root = tmp_path / "source"
    cache = tmp_path / "trusted-cache"
    cache.mkdir()
    installed = tmp_path / "trusted" / "private-installed! @+$"
    outer = _source(cache, installed, {"name": "outer", "version": "2.0.0", "dependencies": {"inner": "1.2.3"}},
                    _GATEWAY, OUTER)
    leaf = _source(cache, installed, {"name": "inner", "version": "1.2.3"}, _MODULE, OTHER, INNER)
    manifest = {"name": "app", "dependencies": {"outer": "2.0.0", "inner": "1.2.3"}}
    write(root / _MANIFEST, manifest)
    write(root / _LOCK, {"lockfileVersion": 3, "packages": {"": manifest, OUTER: outer, OTHER: leaf, INNER: leaf}})
    for name in (_LOCK, _MANIFEST):
        (installed / name).write_bytes((root / name).read_bytes())
    (root / "main.cjs").write_text(_DIRECT + "\n" + _NESTED, encoding="utf-8")
    db = write(tmp_path / "advisories.json", [advisory("npm", "inner")])
    model = target(start_byte=len(_PREFIX.encode()), module_source_sha256=_sha(_MODULE.encode()))
    review = write(tmp_path / "targets.json", catalog(model))
    return SimpleNamespace(root=root, cache=cache, installed=installed, db=db, review=review,
                           capture=installed.parent / "private-v8.json", output=tmp_path / "report")


def _script(installed, location, number, count):
    from scripts.node_coverage import file_url

    url = file_url((installed / location / "index.js").resolve())
    start = _length(_PREFIX)
    # A non-BMP character and a multibyte BMP character make all three
    # coordinate systems disagree at this exact function.
    assert len(_PREFIX) < start < len(_PREFIX.encode())
    return {"url": url, "scriptId": str(number), "functions": [
        {"functionName": "", "isBlockCoverage": True,
         "ranges": [{"startOffset": 0, "endOffset": _length(_MODULE), "count": 1}]},
        {"functionName": "run", "isBlockCoverage": bool(count),
         "ranges": [{"startOffset": start, "endOffset": start + _length(FUNCTION), "count": count}]},
    ]}


@pytest.fixture
def capture(tmp_path):
    case = _checkout(tmp_path)
    write(case.capture, {"result": [_script(case.installed, OTHER, 51, 0), _script(case.installed, INNER, 52, 2)],
                         "timestamp": 1234567.875})
    return case


def _args(case, *, review=True):
    args = [str(case.root), "--offline", "--advisories", str(case.db), "-o", str(case.output)]
    if review:
        args += ["--npm-reviewed-targets", str(case.review), "--npm-entry-file", "main.cjs",
                 "--npm-archive-cache", str(case.cache)]
    return args


def _options(case):
    return ["--npm-coverage", str(case.capture), "--npm-coverage-root", str(case.installed)]


def _private(output):
    for path in output.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            for value in (b"privateSourceValue", b"privateArgument", b"private-installed", b"private-v8",
                          b"privateStaleArg", b"private-context", b"1234567.875", b"scriptId", b"startOffset",
                          b"file:///", b"_verified_modules", output.parent.name.encode()):
                assert value not in raw, (path.relative_to(output), value)


def _scan(case, status, *, policy=False, inputs_match=True):
    root, out = case.root, case.output
    before = {p: p.read_bytes() for p in (root / _LOCK, root / _MANIFEST, root / "main.cjs", case.capture, case.review)}
    code = ci.main([*_args(case), *_options(case), "--fail-on", "any" if policy else "never"])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == int(policy), summary
    assert not summary["errors"] and not summary["applied"] and summary["findings"] == 1
    assert all(p.read_bytes() == raw for p, raw in before.items())
    project, = summary["projects"]
    stats = project["test_evidence"]
    assert stats["counts"] == {status: 1} and stats["installation_matches_inputs"] is inputs_match
    assert stats["catalog_sha256"] == _sha(case.review.read_bytes())
    assert stats["report_sha256"] == _sha(case.capture.read_bytes())
    row, = read(out / "findings.json")
    assert row["purl"] == PURL and read(out / project["artifacts"] / "findings.json") == [row]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    evidence = row["test_evidence"]
    assert evidence["status"] == status, evidence
    for data in (stats, evidence):
        assert data["scope"] == "node_v8_function_ranges" and data["is_reachable"] is None
        assert data["runtime_proven"] is data["conditions_evaluated"] is data["build_identity_verified"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["test_evidence"] == evidence
    assert result["properties"]["reviewedStaticEvidence"] == row["reviewed_static_evidence"]
    assert result["properties"]["isReachable"] is None and "codeFlows" not in result
    assert "Test evidence" in (out / "index.html").read_text(encoding="utf-8")
    _private(out)
    return row


def _instances(row):
    instances = row["test_evidence"]["instances"]
    assert sorted(i["component_ref"] for i in instances) == sorted(row["component_refs"])
    return {i["component_ref"]: i for i in instances}


@pytest.mark.parametrize("count", [2, 0])
def test_v8_counts_are_per_installation_and_leave_the_original_verdict_intact(capture, count):
    case = capture
    data = read(case.capture)
    data["result"][1] = _script(case.installed, INNER, 52, count)
    write(case.capture, data)
    old, baseline = run(case.root, name="baseline")
    assert "test_evidence" not in old
    witnesses = old["reviewed_static_evidence"]["witnesses"]
    assert {w["component_ref"] for w in witnesses} == {instance_ref(INNER), instance_ref(OTHER)}
    status = _REPORTED if count else _ZERO
    row = _scan(case, status, policy=True)
    assert {k: v for k, v in row.items() if k != "test_evidence"} == old
    copies = _instances(row)
    for location, outcome, expected in ((INNER, status, count), (OTHER, _ZERO, 0)):
        item = copies[instance_ref(location)]
        assert item["qualified_name"] == "run" and item["status"] == outcome
        assert type(item["count"]) is int and item["count"] == expected
    previous, current = (read(folder / "summary.json") for folder in (baseline, case.output))
    for key in ("policy", "coverage", "status", "exit_code", "versions_checked", "findings"):
        assert previous[key] == current[key]


@pytest.mark.parametrize("changed", [INNER, OTHER])
def test_stale_source_only_invalidates_the_affected_copy(capture, changed):
    # Keep every V8 offset valid. Only the authenticated source bytes differ.
    stale_source = _MODULE.replace("privateArgument", "privateStaleArg")
    assert _length(stale_source) == _length(_MODULE)
    (capture.installed / changed / "index.js").write_bytes(stale_source.encode())
    row = _scan(capture, "unknown" if changed == INNER else _REPORTED)
    copies = _instances(row)
    stale = copies[instance_ref(changed)]
    assert stale["status"] == "unknown" and stale["count"] is None
    assert stale["reason"] == "source_mismatch"
    fresh = copies[instance_ref(OTHER if changed == INNER else INNER)]
    assert fresh["status"] == (_ZERO if changed == INNER else _REPORTED)
    assert fresh["count"] == (0 if changed == INNER else 2)


def test_a_positive_counter_without_its_own_static_witness_cannot_be_borrowed(capture):
    (capture.root / "main.cjs").write_text(_DIRECT, encoding="utf-8")
    row = _scan(capture, "unknown")
    witness, = row["reviewed_static_evidence"]["witnesses"]
    assert witness["component_ref"] == instance_ref(OTHER)
    copies = _instances(row)
    assert copies[instance_ref(OTHER)]["count"] == 0
    unbound = copies[instance_ref(INNER)]
    assert unbound["count"] is None and unbound["status"] == "unknown"
    assert unbound["reason"] == "reviewed_instance_path_unconfirmed"


def test_observation_on_one_reviewed_advisory_does_not_cover_a_sibling_advisory(capture):
    case = capture
    extra = {**advisory("npm", "inner"), "id": "TEST-OTHER", "aliases": ["CVE-2099-1112"]}
    write(case.db, read(case.db) + [extra])
    assert ci.main([*_args(case), *_options(case)]) == 0
    findings = read(case.output / "findings.json")
    assert len(findings) == 2 and {f["purl"] for f in findings} == {PURL}
    assert {f["cve"]: f["test_evidence"]["status"] for f in findings} == {
        "CVE-2000-0001": _REPORTED, "CVE-2099-1112": "unsupported"}
    project, = read(case.output / "summary.json")["projects"]
    assert project["test_evidence"]["counts"] == {_REPORTED: 1, "unsupported": 1}
    _private(case.output)


@pytest.mark.parametrize("issue", ["wrong_target", "wrong_hash", "no_call", "missing_script", "wrong_offset",
                                   "wrong_function", "duplicate_url", "source_map", "stale_lock", "stale_manifest"])
def test_missing_or_unbound_ranges_are_never_reported_as_observed(capture, issue):
    case = capture
    if issue in ("wrong_target", "wrong_hash"):
        model = read(case.review)
        if issue == "wrong_target":
            model["targets"][0]["advisory"] = "TEST-OTHER"
        else:
            model["targets"][0]["module_source_sha256"] = "1" * 64
        write(case.review, model)
    elif issue == "no_call":
        (case.root / "main.cjs").write_bytes(b"const lib = require('inner');")
    elif issue in ("stale_lock", "stale_manifest"):
        path = case.installed / (_LOCK if issue == "stale_lock" else _MANIFEST)
        path.write_bytes(path.read_bytes() + b"\n")
    else:
        data = read(case.capture)
        if issue == "missing_script":
            data["result"].pop()
        elif issue == "duplicate_url":
            data["result"].append(_script(case.installed, INNER, 53, 0))
        elif issue == "source_map":
            data["source-map-cache"] = {data["result"][1]["url"]: {"data": "private-context"}}
        else:
            function = data["result"][1]["functions"][1]
            if issue == "wrong_offset":
                function["ranges"][0]["startOffset"] = len(_PREFIX)
            else:
                function["functionName"] = "private-context"
        write(case.capture, data)
    row = _scan(case, "unsupported" if issue == "wrong_target" else "unknown",
                inputs_match=issue not in ("stale_lock", "stale_manifest"))
    assert all(i["count"] in (None, 0) and i["status"] != _REPORTED for i in row["test_evidence"]["instances"])


def test_watch_does_not_replay_v8_or_checkout_evidence(capture):
    _scan(capture, _REPORTED)
    saved = capture.output
    capture.root.rename(saved.parent / "retired")
    capture.installed.parent.rename(saved.parent / "removed")
    out = saved.parent / "recheck"
    assert watch.main([str(saved), "--offline", "--advisories", str(capture.db), "-o", str(out)]) == 0
    assert read(out / "summary.json")["inventory_reused"]
    for name in ("summary.json", "watch.json", "findings.json", "project-0001/findings.json", "results.sarif"):
        data = (out / name).read_bytes()
        assert b"test_evidence" not in data and b"node_v8_function_ranges" not in data
    assert "Test evidence" not in (out / "index.html").read_text(encoding="utf-8")
    assert read(saved / "findings.json")[0]["test_evidence"]["status"] == _REPORTED
    _private(out)


@pytest.mark.parametrize("case", ["missing_report", "missing_root", "no_review", "comparison", "apply"])
def test_reject_incomplete_or_writing_modes(capture, case):
    options = _options(capture)
    if case == "missing_report":
        options = options[2:]
    elif case == "missing_root":
        options = options[:2]
    elif case == "comparison":
        base = capture.root.parent / "base"
        base.mkdir()
        options.extend(["--base-root", str(base)])
    elif case == "apply":
        snapshot = write(capture.root.parent / "releases.json", [])
        options.extend(["--apply", "--npm-releases", str(snapshot)])
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(capture, review=case != "no_review"), *options])
    assert exc.value.code == 2 and not capture.output.exists()


@pytest.mark.parametrize("issue", ["report_in_checkout", "installed_in_checkout", "malformed", "bad_result"])
def test_invalid_capture_rejected_before_provider_access(capture, issue, monkeypatch):
    case = capture
    if issue == "report_in_checkout":
        case.capture = case.capture.rename(case.root / case.capture.name)
    elif issue == "installed_in_checkout":
        case.installed = case.installed.rename(case.root / case.installed.name)
    elif issue == "malformed":
        case.capture.write_bytes(b'{"result":["private-context"')
    else:
        write(case.capture, {"result": "private-context"})
    monkeypatch.setattr(ci, "Advisories", lambda *a, **k: pytest.fail("Invalid coverage must stop before lookup"))
    assert ci.main([*_args(case), *_options(case)]) == 4
    summary = read(case.output / "summary.json")
    assert summary["status"] == "error" and summary["errors"][0]["stage"] == "npm_coverage"
    assert not summary["findings"] and not (case.output / "findings.json").exists()
    _private(case.output)
