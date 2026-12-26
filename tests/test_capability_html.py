"""The offline catalog preserves capability distinctions without trusting labels."""
import base64
import hashlib
import html
import re

import pytest

from scripts.capability_data import CAPABILITIES
from scripts.capability_html import render


def test_complete_catalog_preserves_inputs_and_limits_without_scripts():
    page = render(iter(CAPABILITIES))
    assert page.count("<details ") == len(CAPABILITIES)
    for row in CAPABILITIES:
        detail = page.split(f'data-id="{row["id"]}"', 1)[1].split("</details>", 1)[0]
        for key in ("paths", "limits", "runtime", "ecosystem", "calls", "repair"):
            if row[key]:
                assert html.escape(row[key]) in detail
        for value in row["inputs"] + row["review_flags"]:
            assert f"<code>{html.escape(value)}</code>" in detail
        assert ("No call review" in detail) == (not row["calls"])
        assert ("No repair" in detail) == (not row["repair"])
        assert f'href="https://github.com/akiracrying/DepReach/blob/main/{row["guide"]}"' in detail
        if row["extra"]:
            assert "depreach[" + row["extra"] + "]" in detail


def test_metadata_cannot_alter_the_inline_scripts_or_load_resources():
    value = 'Déjà vu · 世界 </summary><img src="network"><script>alert(1)</script>'
    row = {field: value for field in CAPABILITIES[0]}
    row.update(inputs=[value], review_flags=[value])
    page = render([row])
    assert page.count(html.escape(value)) >= 10 and "<img" not in page and "href=" not in page
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', page)[1]
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp
    for tag in ("style", "script"):
        content, = re.findall(f"<{tag}>(.*?)</{tag}>", page, re.S)
        digest = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
        assert f"{tag}-src 'sha256-{digest}'" in csp


@pytest.mark.parametrize("guide", [
    "https://example.invalid/", "docs/../other.md", 'docs/x.md" onclick="alert(1)', "docs/x.md\n",
    "javascript:alert(1)", "//example.invalid/docs/file.md", "docs/%2e%2e/example.md",
])
def test_only_project_guide_paths_can_be_links(guide):
    page = render([{**CAPABILITIES[0], "guide": guide}])
    assert "href=" not in page


def test_filtered_and_empty_selections():
    page = render([CAPABILITIES[0]])
    assert "1 of 1 shown" in page and page.count("<details ") == 1
    empty = render([])
    assert '<div id="empty">No matches' in empty and "0 of 0 shown" in empty
