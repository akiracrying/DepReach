"""The AI request may describe source gaps without forwarding manifest data."""
import copy
import json

import pytest

from scripts import ai_review, reachability


@pytest.mark.parametrize("provider", ai_review.PROVIDERS)
def test_preview_separates_real_blocking_and_nonblocking_issues(tmp_path, monkeypatch, provider):
    app, lib = tmp_path / "app", tmp_path / "lib"
    app.mkdir()
    lib.mkdir()
    (app / "app.py").write_text("pass\n", encoding="utf-8")
    (lib / "demo.py").write_text("def danger():\n    return 1\n", encoding="utf-8")
    monkeypatch.setattr(reachability, "get_diff", lambda _: (
        "diff --git a/demo.py b/demo.py\n--- a/demo.py\n+++ b/demo.py\n"
        "@@ -1,2 +1,2 @@\n def danger():\n-    return 1\n+    return 2\n"
    ))
    purl = "pkg:pypi/demo@1"
    context = {
        "sources": [{"source": str(lib), "purl": purl, "provenance": "pypi_versioned_sdist"}],
        "issues": [
            {"reason": "dependency_source_unavailable", "purl": "pkg:pypi/PRIVATE_PKG@1",
             "error": "PRIVATE_ERROR C:/PRIVATE_PATH source", "token": "PRIVATE_TOKEN"},
            {"reason": "transitive_version_unresolved", "purl": purl,
             "requirement": "pkg @ https://user:PRIVATE_PASSWORD@private.example/pkg"},
        ],
    }
    report = reachability.check_reachability(
        ["https://github.com/example/demo/commit/a"], project_dir=app,
        purl=purl, library_source=lib, source_context=context,
    )
    assert report["status"] == "unknown" and report["is_reachable"] is None
    finding = {"purl": purl, "cve": "CVE-TEST", "reachability": report}
    src, dest = tmp_path / "report.json", tmp_path / "preview.json"
    raw = json.dumps([finding])
    src.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(ai_review.requests, "post", lambda *a, **k: pytest.fail("unexpected network"))
    assert ai_review.main([
        "--input", str(src), "--output", str(dest), "--model", "offline",
        "--provider", provider, "--dry-run",
    ]) == 0
    assert src.read_text(encoding="utf-8") == raw
    preview = dest.read_text(encoding="utf-8")
    assert "PRIVATE_" not in preview
    body = json.loads(preview)["requests"][0]["body"]
    packet = json.loads(body["input"] if provider == "openai" else body["messages"][-1]["content"])
    by_kind = {item["kind"]: item["value"] for item in packet["evidence"]}
    assert by_kind["static_conclusion"]["status"] == "unknown"
    assert by_kind["blocking_source_issues"] == [{"reason": "dependency_source_unavailable", "count": 1}]
    assert by_kind["nonblocking_source_issues"] == [{
        "reason": "transitive_version_unresolved", "count": 1,
        "scope_basis": "component_source_indexed_but_no_reachable_symbols",
    }]


@pytest.mark.parametrize("kind", ["source_issues", "blocking_source_issues", "nonblocking_source_issues"])
def test_unknown_source_fields_and_values_are_never_forwarded(kind):
    issues = [
        {"reason": "transitive_version_conflict", "scope_basis": "PRIVATE_TOKEN",
         "requirement": "file:///PRIVATE_PATH", "extra": {"secret": "PRIVATE_KEY"}},
        {"reason": "PRIVATE_ERROR"}, {"reason": {"secret": "PRIVATE_KEY"}}, "PRIVATE_TEXT",
    ]
    finding = {"reachability": {"status": "no_path_found", kind: issues}}
    original = copy.deepcopy(finding)
    packet = ai_review.evidence_packet(finding, include_code=True)
    assert finding == original
    assert "PRIVATE_" not in json.dumps(packet)
    assert next(item["value"] for item in packet["evidence"] if item["kind"] == kind) == [
        {"reason": "transitive_version_conflict", "count": 1},
        {"reason": "unknown_source_issue", "count": 3},
    ]


def test_large_legacy_issue_list_is_bounded_and_preserves_known_reasons():
    issues = [{"reason": "dependency_metadata_unavailable"}] * 500
    issues.append("invalid_dependency_metadata")
    packet = ai_review.evidence_packet({"reachability": {"source_issues": issues}})
    assert packet["evidence"][1]["kind"] == "source_issues"
    assert packet["evidence"][1]["value"] == [
        {"reason": "dependency_metadata_unavailable", "count": 500},
        {"reason": "invalid_dependency_metadata", "count": 1},
    ]
