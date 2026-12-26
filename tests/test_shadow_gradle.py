"""Rank only JVM witnesses bound to the reviewed Gradle runtime classpath."""
import json
from pathlib import Path

import pytest

from scripts import ci, jvm_review, shadow_candidates, shadow_provider
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_jvm_gradle import _prepare
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def test_only_the_runtime_copy_enters_the_anonymous_preview(tmp_path, monkeypatch, capsys):
    argv = _prepare(tmp_path)
    advisories = read(Path(argv[3]))
    advisories[0]["affected"][0]["versions"].append("2.0.0")  # Another version, test configuration only.
    write(Path(argv[3]), advisories)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    preview = _rank(saved, monkeypatch, capsys, "preview")
    assert preview["status"] == "preview" and preview["requests"] == 0
    assert preview["omitted"] == {"unreviewed_finding": 1}
    candidate, = preview["candidates"]
    row = read(saved / "findings.json")[candidate["finding_index"] - 1]
    assert row["component_refs"][candidate["instance_index"] - 1] == "depreach:gradle:3"
    _packet(preview["body"], [candidate])
    features = candidate["features"]
    assert features == dict(language="jvm", depth=3, duplicates=True, gaps=True,
                            path_status="witnessed", test_status="absent")
    assert shadow_provider.valid_features(features)
    assert not shadow_provider.valid_features(dict(features, language="gradle"))
    output = json.dumps(preview) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    hashes = [step["jar_sha256"] for step in row["jvm_call_evidence"]["witnesses"][0]["steps"]]
    for private in ("TEST-JAVA", "org.example", "Gateway", "Transit", "Codec", "gradle.lockfile", *hashes):
        assert private not in output


@pytest.mark.parametrize("mode", ["unused", "unresolved"])
def test_no_provider_candidate_without_a_witness(tmp_path, mode):
    argv = _prepare(tmp_path, mode=mode)
    assert ci.main(argv) == 1
    assert shadow_candidates.collect(Path(argv[-1]), 1) == (1, [], {"unconfirmed_target": 1})


@pytest.mark.parametrize("case", ["missing", "verdict", "reverse"])
def test_provider_opinions_never_change_gradle_results(tmp_path, monkeypatch, capsys, case):
    argv = _prepare(tmp_path)
    advisories, review = read(Path(argv[3])), read(Path(argv[11]))
    advisories.append(dict(advisories[0], id="TEST-OTHER"))
    review["targets"].append(dict(review["targets"][0], advisory="TEST-OTHER"))
    write(Path(argv[3]), advisories)
    write(Path(argv[11]), review)
    assert ci.main(argv) == 1
    calls = [] if case == "missing" else _provider(monkeypatch, case)
    result = _rank(Path(argv[-1]), monkeypatch, capsys, "comparison", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"]
    if case == "missing":
        assert result["requests"] == 0 and result["reason"] == "missing_credentials"
    else:
        assert len(calls) == 1
    if case == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == ["c1", "c2"]


@pytest.mark.parametrize("damage", [
    "provider", "scope", "dev", "policy", "update", "manifest_hash", "missing_manifest_hash",
    "lock", "receipt", "missing_build", "gaps", "configuration",
    "reordered", "missing_jar", "duplicate_digest", "classpath_sha256", "disconnected", "selection",
    "test_copy", "witness_sha256", "overload", "other_archive", "foreign_archive", "leaf", "entry", "runtime",
])
def test_replay_rejects_inconsistent_gradle_evidence_before_a_request(tmp_path, monkeypatch, damage):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats, build = project["jvm_calls"], project["gradle_build"]
    row, = rows
    witness, = row["jvm_call_evidence"]["witnesses"]
    entry, middle, leaf = witness["steps"]
    if damage == "provider":
        project["provider"] = "maven-tree"
    elif damage == "scope":
        stats["scope"] = "jvm_main_static_v1"
    elif damage == "dev":
        summary["include_dev"] = False
    elif damage == "policy":
        summary["policy"]["fail_on"] = "never"
    elif damage == "update":
        project["update"] = "planned"
    elif damage == "manifest_hash":
        project["manifest_sha256"] = project["input_sha256"]
    elif damage == "missing_manifest_hash":
        del project["manifest_sha256"]
    elif damage == "lock":
        build["lock_sha256"] = "f" * 64
    elif damage == "receipt":
        stats["gradle_build_sha256"] = "f" * 64
    elif damage == "missing_build":
        del project["gradle_build"]
    elif damage == "gaps":
        build["reasons"] = ["missing_artifact"]
    elif damage == "configuration":
        build["configuration"] = "testRuntimeClasspath"
    elif damage == "reordered":
        build["packages"].reverse()
    elif damage == "missing_jar":
        del build["packages"][0]["jar_sha256"]
    elif damage == "duplicate_digest":
        build["packages"][1]["jar_sha256"] = middle["jar_sha256"]
    elif damage in ("classpath_sha256", "witness_sha256"):
        stats[damage] = "f" * 64
    elif damage == "disconnected":
        build["edges"].pop()
    elif damage == "selection":
        row["gradle_build_evidence"]["instances"][1]["steps"][-1]["selection"] = ["exact"]
    elif damage == "test_copy":
        witness["component_ref"] = row["component_refs"][0]
    elif damage == "overload":
        leaf["descriptor"] = "(J)V"
    elif damage == "other_archive":
        middle["jar_sha256"] = leaf["jar_sha256"]
    elif damage == "foreign_archive":
        middle["jar_sha256"] = "f" * 64
    elif damage == "leaf":
        leaf["jar_sha256"] = middle["jar_sha256"]
    elif damage == "entry":
        entry["jar_sha256"] = middle["jar_sha256"]
    else:
        row["jvm_call_evidence"]["runtime_proven"] = True
    if damage in ("test_copy", "other_archive", "foreign_archive", "leaf", "entry", "runtime"):
        stats["witness_sha256"] = jvm_review.witness_sha256(rows)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()
