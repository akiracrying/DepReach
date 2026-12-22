"""Versioned source identity must survive CLI forwarding and cache reuse."""
from pathlib import Path

import pytest

from scripts import cache, dependency_sources, reachability


PURL = "pkg:pypi/demo@1"
DIFF = """diff --git a/demo.py b/demo.py
--- a/demo.py
+++ b/demo.py
@@ -1,2 +1,2 @@
 def danger():
-    return 1
+    return 2
"""


@pytest.fixture
def roots(tmp_path, monkeypatch):
    app, lib = tmp_path / "app", tmp_path / "lib"
    app.mkdir()
    lib.mkdir()
    (app / "app.py").write_text("from demo import danger\ndanger()\n", encoding="utf-8")
    (lib / "demo.py").write_text("def danger():\n    return 1\n", encoding="utf-8")
    monkeypatch.setattr(cache, "_db_path", None)
    cache.init_cache(tmp_path / "cache.db")
    monkeypatch.setattr(reachability, "get_diff", lambda _: DIFF)
    monkeypatch.setattr(reachability, "download_purl_source", lambda *_: lib)
    monkeypatch.setattr(dependency_sources, "download_purl_source", lambda *_: lib)
    monkeypatch.setattr(dependency_sources, "package_metadata", lambda *a, **k: {"requires_dist": []})
    return app, lib


def scan(app, library_source, context=None, **options):
    return reachability.check_reachability(
        ["https://github.com/example/demo/commit/a"], project_dir=app,
        purl=PURL, cve="CVE-TEST", library_source=library_source,
        use_cache=True, source_context=context, **options,
    )


@pytest.mark.parametrize("override, expected", [
    (False, "pypi_versioned_sdist"),
    (True, "user_supplied_version"),
])
def test_forwarded_source_retains_manifest_origin_on_cache_hits(roots, override, expected):
    app, lib = roots
    context = dependency_sources.prepare_source_context(
        {"components": [{"purl": PURL}]}, overrides={PURL: lib} if override else {},
    )
    selected = context["sources"][0]["source"]
    first = scan(app, selected, {**context, "manifest_path": "old.json"})
    assert first["status"] == "reachable"
    assert first["source_provenance"] == expected
    assert first["cache_hit"] is False
    second = scan(app, selected, {**context, "manifest_path": "current.json"})
    assert second["cache_hit"] is True
    assert second["source_provenance"] == expected
    assert second["source_context"]["manifest_path"] == "current.json"


def test_origin_change_with_identical_source_bytes_invalidates_cached_report(roots):
    app, lib = roots
    downloaded = scan(app, None)
    override = scan(app, lib)
    assert downloaded["source_provenance"] == "pypi_versioned_sdist"
    assert override["source_provenance"] == "user_supplied_version"
    assert downloaded["input_fingerprint"] != override["input_fingerprint"]
    assert scan(app, None)["cache_hit"] is True
    assert scan(app, lib)["cache_hit"] is True


def test_origin_needs_both_exact_purl_and_root(roots):
    app, lib = roots
    record = {"source": str(lib), "purl": PURL, "provenance": "pypi_versioned_sdist"}
    unrelated = [{**record, "source": str(app)}, {**record, "purl": "pkg:pypi/demo@2"}]
    assert scan(app, lib, {"sources": unrelated})["source_provenance"] == "user_supplied_version"
    source = str(lib / ".." / lib.name)
    matched = scan(app, lib, {"sources": [*unrelated, {**record, "source": source}]})
    assert matched["source_provenance"] == "pypi_versioned_sdist"
    conflicting = [record, {**record, "provenance": "user_supplied_version"}]
    ambiguous = scan(app, lib, {"sources": conflicting})
    assert ambiguous["source_provenance"] == "unknown"
    assert ambiguous["status"] == matched["status"]


def test_selected_root_participates_in_report_cache_key(roots):
    app, lib = roots
    other = lib.parent / "other"
    other.mkdir()
    (other / "other.py").write_text("pass\n", encoding="utf-8")
    options = {"dependency_sources": [lib, other]}
    first = scan(app, lib, **options)
    second = scan(app, other, **options)
    assert first["input_fingerprint"] != second["input_fingerprint"]
    assert Path(second["library_source"]) == other
    assert second["cache_hit"] is False


def test_unfingerprinted_source_issues_invalidate_cached_negative(roots):
    app, lib = roots
    (app / "app.py").write_text("pass\n", encoding="utf-8")
    assert scan(app, lib)["status"] == "no_path_found"
    issue = {"reason": "transitive_version_unresolved", "purl": "pkg:pypi/other@1"}
    gap = scan(app, lib, {"issues": [issue]})
    assert gap["cache_hit"] is False
    assert gap["status"] == "unknown"
    assert gap["blocking_source_issues"] == [issue]


def test_selected_entrypoints_share_graph_but_not_cached_answers(roots):
    from scripts.analysis_session import AnalysisSession
    app, lib = roots
    (app / "app.py").write_text("from demo import danger\n"
                                "def public():\n    return 0\n"
                                "def maintenance():\n    return danger()\n", encoding="utf-8")
    session = AnalysisSession(freeze_sources=True)
    broad = scan(app, lib, analysis_session=session)
    public = scan(app, lib, analysis_session=session, entrypoints=["app.public"])
    maintenance = scan(app, lib, analysis_session=session, entrypoints="app.maintenance")
    assert broad["status"] == maintenance["status"] == "reachable"
    assert public["status"] == "no_path_found"
    assert public["entrypoints"]["outside_selected_roots_only"] is True
    assert public["scope"] == "selected_first_party_entrypoints"
    assert "another project root" in public["explanation"]
    assert maintenance["paths"][0][0]["symbol"] == "app.maintenance"
    assert len({x["input_fingerprint"] for x in (broad, public, maintenance)}) == 3
    assert all(not x["cache_hit"] for x in (broad, public, maintenance))
    repeated = scan(app, lib, analysis_session=session, entrypoints=["app.public", "app.public"])
    assert repeated["cache_hit"] and repeated["status"] == "no_path_found"
    assert session.graph_builds == 1


def test_invalid_entrypoint_cannot_be_a_negative(roots):
    app, lib = roots
    (app / "app.py").write_text("from demo import danger\ndef public():\n    pass\n", encoding="utf-8")
    report = scan(app, lib, entrypoints=["app.public", "app.missing"])
    assert report["status"] == "unknown" and report["is_reachable"] is None
    assert "entrypoint_not_found" in report["reasons"]
    assert all(x["status"] == "unknown" for x in report["function_results"])
    assert all(x["status"] == "unknown" for x in report["references"].values())
    assert "could not be resolved" in report["explanation"]
