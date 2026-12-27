"""Bind reviewed R calls to the selected registry, Bioconductor release and channel."""
import json
from pathlib import Path

import pytest

from scripts import ci, r_review, shadow_candidates, watch
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_ci_r_calls import _CODEC, _GATEWAY, _digest, _prepare as _cran
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


pytestmark = pytest.mark.usefixtures("offline")
_CHANNELS = {"software": "bioc", "annotation": "data/annotation", "experiment": "data/experiment",
             "workflows": "workflows", "books": "books"}
_INDEX = "f" * 64


def _purl(channel="software"):
    return f"pkg:generic/bioconductor/Codec@1.2-3?bioconductor_release=3.21&channel={channel}"


def _prepare(tmp_path, *, mode="transitive", channel="software"):
    argv = _cran(tmp_path, mode=mode)
    lock, build, snapshot, calls, catalog = (
        tmp_path / name for name in ("inventory/renv.lock", "build.json", "osv.json", "calls.json", "review.json"))
    inventory = read(lock)
    inventory["Bioconductor"] = {"Version": "3.21"}
    inventory["Packages"]["Codec"] = {"Package": "Codec", "Version": "1.2-3", "Source": "Bioconductor"}
    write(lock, inventory)
    repository = "https://bioconductor.org/packages/3.21/" + _CHANNELS[channel]
    approval = {"name": "Codec", "version": "1.2-3", "repository": repository, "index_sha256": _INDEX}
    write(build, {"schema": 2, "lock_sha256": _digest(lock), "roots": ["Gateway"],
                  "bioconductor": {"release": "3.21", "r_version": "4.5.2", "packages": [approval]}})
    # The CRAN advisory has the same package name and version but a different registry.
    write(snapshot, [record(registry, "Codec", "1.2-3") for registry in ("CRAN", "Bioconductor")])
    capture = read(calls)
    capture["units"][2]["purl"] = _purl(channel)
    write(calls, capture)
    review = read(catalog)
    review.update(renv_build_sha256=_digest(build), calls_sha256=_digest(calls))
    advisory = "TEST-CRAN" if mode == "unreviewed" else "TEST-Bioconductor"
    review["targets"][0].update(purl=_purl(channel), advisory=advisory)
    write(catalog, review)
    return argv


@pytest.mark.parametrize("mode,status,gap", [
    ("transitive", "reachable", None), ("unused", "no_path_found", None),
    ("lazy", "unknown", "lazy_argument"), ("unreviewed", "unsupported", "no_reviewed_r_target"),
    ("dispatch", "unknown", "dynamic_dispatch"), ("local", "reachable", None),
], ids=["transitive", "unused", "lazy", "unreviewed", "dispatch", "local"])
def test_reviewed_bioconductor_path(tmp_path, mode, status, gap):
    argv = _prepare(tmp_path, mode=mode)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    row, = read(out / "findings.json")
    assert row["purl"] == _purl() and row["cve"] == "TEST-Bioconductor"
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    route, = row["dependency_paths"]
    assert [s["purl"] for s in route["steps"]] == [_GATEWAY, _purl()]
    assert route["bioconductor"] == {"release": "3.21", "channel": "software", "index_sha256": _INDEX}
    proof = row["r_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["reasons"] == ([gap] if gap else [])
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["r_call_evidence"] == proof
    project, = read(out / "summary.json")["projects"]
    assert project["r_calls"]["counts"] == {status: 1}
    assert project["r_calls"]["renv_build_sha256"] == _digest(tmp_path / "build.json")
    assert project["r_calls"]["calls_sha256"] == _digest(tmp_path / "calls.json")
    assert project["renv_build"]["bioconductor"]["release"] == "3.21"
    code, candidates, omitted = shadow_candidates.collect(out, 1)
    assert code == 1
    if status != "reachable":
        reason = "unreviewed_finding" if status == "unsupported" else "unconfirmed_target"
        assert not proof["witnesses"] and not candidates and omitted == {reason: 1}
        return
    witness, = proof["witnesses"]
    parent, leaf = (s["to"] for s in route["steps"])
    assert witness["component_ref"] == leaf == route["component_ref"]
    actual = [(step["symbol"], step["component_ref"], step["namespace"]) for step in witness["steps"]]
    expected = [("run", None, "Gateway"), ("forward", parent, "Codec")]
    if mode == "local":
        expected[1:] = [("forward", parent, None), ("helper", parent, "Codec")]
    assert actual == expected + [("encode", leaf, None)]
    assert witness["steps"][-1]["sha256"] == _digest(tmp_path / "src/codec.R")
    candidate, = candidates
    assert candidate["features"]["language"] == "r" and not omitted


@pytest.mark.parametrize("channel", _CHANNELS)
def test_preview_is_anonymous_and_watch_only_retains_inventory(tmp_path, channel, monkeypatch, capsys):
    argv = _prepare(tmp_path, channel=channel)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    preview = _rank(out, monkeypatch, capsys, "preview")
    assert preview["requests"] == 0 and preview["status"] == "preview"
    candidate, = preview["candidates"]
    assert candidate["features"]["path_status"] == "witnessed"
    output = json.dumps(preview) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for private in (_INDEX, "bioconductor", "Bioconductor", "Codec", "Gateway", "secretMarker", "renv.lock",
                    _digest(tmp_path / "build.json"), _digest(tmp_path / "src/codec.R")):
        assert private not in output
    fresh = tmp_path / "fresh"
    assert watch.main([str(out), *argv[1:4], "-o", str(fresh)]) == 0
    original, = read(out / "findings.json")
    row, = read(fresh / "findings.json")
    assert row["purl"] == _purl(channel) and row["dependency_paths"] == original["dependency_paths"]
    assert row["dependency_paths"][0]["bioconductor"]["channel"] == channel
    assert "r_call_evidence" not in row and "r_calls" not in read(fresh / "summary.json")["projects"][0]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    watch._load(fresh)


@pytest.mark.parametrize("response", ["missing", "verdict", "reverse"])
def test_model_advice_cannot_reassign_either_registry(tmp_path, monkeypatch, capsys, response):
    argv = _prepare(tmp_path)
    snapshot, catalog = tmp_path / "osv.json", tmp_path / "review.json"
    # The reviewed CRAN bridge and Bioconductor target have independent findings.
    write(snapshot, [record("CRAN", "Gateway", "2.0"), record("Bioconductor", "Codec", "1.2-3")])
    review = read(catalog)
    review["targets"].append({"purl": _GATEWAY, "advisory": "TEST-CRAN", "symbol": "forward",
                              "sha256": _digest(tmp_path / "src/gateway.R")})
    write(catalog, review)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    rows = read(out / "findings.json")
    assert {row["purl"] for row in rows} == {_GATEWAY, _purl()}
    for row in rows:
        witness, = row["r_call_evidence"]["witnesses"]
        assert witness["advisory"] == row["cve"]
        assert witness["component_ref"] == row["component_refs"][0]
    calls = [] if response == "missing" else _provider(monkeypatch, response)
    result = _rank(out, monkeypatch, capsys, "priority", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"] and len(calls) == int(response != "missing")
    if response == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == result["baseline_order"]


@pytest.mark.parametrize("change", ["r_version", "channel", "release", "index_sha256", "owner"])
def test_inconsistent_replay_never_reaches_a_model(tmp_path, monkeypatch, change):
    argv = _prepare(tmp_path)
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    summary, rows = read(out / "summary.json"), read(out / "findings.json")
    stats = summary["projects"][0]["r_calls"]
    if change == "r_version":
        stats["r_version"] = "4.5.1"
    elif change == "owner":
        # A reviewed terminal cannot move to its caller's installation.
        proof = rows[0]["r_call_evidence"]["witnesses"][0]
        proof["steps"][-1]["component_ref"] = proof["steps"][-2]["component_ref"]
    else:
        fields = {"channel": "workflows", "release": "3.22", "index_sha256": "a" * 64}
        rows[0]["dependency_paths"][0]["bioconductor"][change] = fields[change]
    stats["witness_sha256"] = r_review.witness_sha256(rows)
    stats["selection_sha256"] = r_review.selection_sha256(stats)
    write(out / "summary.json", summary)
    _rewrite(out, rows)
    calls = _provider(monkeypatch, "reverse")
    output, page = tmp_path / "priority.json", tmp_path / "priority.html"
    assert _invoke(out, monkeypatch, output, page, *_LIVE) == 4
    assert not calls and not output.exists() and not page.exists()


@pytest.mark.parametrize("owner", [
    _CODEC, _purl("annotation"), _purl().replace("3.21", "3.22"), _purl().replace("Codec", "codec"),
    _purl().replace("1.2-3", "1.2.3"), _purl().partition("?")[0],
], ids=["cran", "channel", "release", "case", "version", "qualifiers"])
@pytest.mark.parametrize("change", ["capture", "target", "both"])
def test_registry_identity_cannot_be_substituted(tmp_path, monkeypatch, change, owner):
    argv = _prepare(tmp_path)
    calls, catalog = tmp_path / "calls.json", tmp_path / "review.json"
    capture, review = read(calls), read(catalog)
    if change != "target":
        capture["units"][2]["purl"] = owner
        write(calls, capture)
    if change != "capture":
        review["targets"][0]["purl"] = owner
    write(catalog, dict(review, calls_sha256=_digest(calls)))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *_: pytest.fail("unbound source reached advisory lookup"))
    assert ci.main(argv) == 4
    assert not list(Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("change", ["stale_index", "no_approval", "unlinked", "runtime", "wrong_r"])
def test_registry_review_needs_approved_source_and_path(tmp_path, change, monkeypatch):
    argv = _prepare(tmp_path)
    lock, build, catalog = tmp_path / "inventory/renv.lock", tmp_path / "build.json", tmp_path / "review.json"
    inventory, receipt, review = map(read, (lock, build, catalog))
    if change == "stale_index":
        receipt["bioconductor"]["packages"][0]["index_sha256"] = "b" * 64
    elif change == "no_approval":
        receipt.pop("bioconductor")
        receipt["schema"] = 1
    elif change == "unlinked":
        inventory["Packages"]["Gateway"]["Requirements"] = ["R"]
    elif change == "runtime":
        inventory["Packages"]["Codec"]["Depends"] = ["R (>= 4.6.0)"]
    else:
        inventory["R"]["Version"] = receipt["bioconductor"]["r_version"] = "4.5.1"
    write(lock, inventory)
    write(build, dict(receipt, lock_sha256=_digest(lock)))
    if change != "stale_index":
        write(catalog, dict(review, renv_build_sha256=_digest(build)))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *_: pytest.fail("unverified source reached advisory lookup"))
    assert ci.main(argv) == 4
    assert not list(Path(argv[-1]).rglob("findings.json"))
