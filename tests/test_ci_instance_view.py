"""Surface the locations behind a failing new-only gate in the offline view."""
from scripts.ci_html import _comparison_gaps, _context_changes
from tests.test_ci_build_diff import _add_path, _compare, _project


def test_context_changes_show_the_exact_build_path_and_restore_context(tmp_path):
    base, head = tmp_path / "private-original", tmp_path / "private-revision"
    for ecosystem in ("NuGet", "Maven"):
        _project(base, ecosystem)
        _add_path(_project(head, ecosystem), ecosystem)
    diff = _compare(base, head, code=1)
    assert len(diff["added_instances"]) == 2 and not diff["new"]
    html = (tmp_path / "result/index.html").read_text(encoding="utf-8")
    panel = html.split('id="instance-changes"', 1)[1].split("</section>", 1)[0]
    assert "Changes to affected instances" in panel and "net9.0/win-x64" in panel
    assert "org.example/proxy@3.0.0" in panel and "(runtime)" in panel and panel.count(">Added<") == 2
    assert "net9.0/linux-x64" not in panel and "org.example/gateway" not in panel
    _compare(head, base, code=0, name="reverse")
    html = (tmp_path / "reverse/index.html").read_text(encoding="utf-8")
    assert html.count(">Removed<") == 2 and ">Added<" not in html


def test_npm_instance_details_are_escaped_and_bounded():
    parts = []
    row = {"component_ref": 'npm-instance:node_modules/</script>', "cve": "<unsafe>",
           "manifest": "<secret>.json", "purl": "pkg:npm/sample@1.2.3", "severity": "HIGH"}
    _context_changes(parts, {"added_instances": [row] * 5000, "removed_instances": []})
    html = "".join(parts)
    assert "npm installation · node_modules/&lt;/script&gt;" in html
    assert "<unsafe>" not in html and "<secret>" not in html and "</script>" not in html
    assert "Display limit reached" in html and len(html) < 501_000


def test_comparison_gaps_keep_the_side_and_limit_escaped_rows():
    parts = []
    row = {"diff_side": "head", "diff_reason": "ambiguous_version_transition", "cve": "<unsafe>",
           "manifest": "<secret>.json", "purl": "pkg:npm/sample@1.2.3"}
    gap = {"manifest": None, "reason": "scan_scope_changed"}
    _comparison_gaps(parts, {"same_source": False, "uncertain": [row] * 5000,
                             "coverage_regressions": [gap] * 5000})
    page = "".join(parts)
    assert "same advisory snapshot" in page and "Whole scan" in page and "scan scope changed" in page
    assert ">Current<" in page and "ambiguous version transition" in page
    assert "<unsafe>" not in page and "&lt;unsafe&gt;" in page and "<secret>" not in page
    assert page.count("Display limit reached") == 2 and len(page.encode()) < 502_000
    assert page.count("<article") == page.count("</article>")


def test_a_source_change_alone_needs_an_explanation():
    parts = []
    _comparison_gaps(parts, {"same_source": False, "uncertain": [], "coverage_regressions": []})
    assert "same advisory snapshot" in "".join(parts)
