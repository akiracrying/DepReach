"""Render authored Go package evidence without a Go installation or network."""
from copy import deepcopy

import pytest

from scripts import ci_html, go_scope
from tests import test_ci_go_list as go
from tests.test_ci_go_list import offline as offline


_MODULE = "example.org/leaf"
_PURL, _CODEC, _PUBLIC = go._LEAF, go._CODEC, go._PUBLIC


def _row(packages, affected, *, complete=True, restricted=False):
    refs = ["go-import:" + name for name in packages]
    paths = [{"component_ref": ref, "status": "resolved", "steps": [{"to": ref, "purl": _PURL}]} for ref in refs]
    row = {"manifest": "services/api/go-deps.json", "package": _MODULE, "purl": _PURL, "installed_version": "v1.2.3",
           "cve": "TEST-GO-1", "severity": "HIGH", "component_refs": refs, "dependency_paths": paths}
    if affected is not None:
        scope = {"paths": sorted(affected), "complete": True, "reasons": [],
                 "symbols_declared": restricted, "platform_restricted": restricted}
        row["go_package_evidence"] = go_scope.compare(row, scope, inventory_complete=complete)
    return row


def _card(row, *, recheck=False):
    original = deepcopy(row)
    card = ci_html._finding(row, None, None, set(), recheck=recheck)
    assert row == original and "Go package imports" in card
    return card


@pytest.mark.parametrize("recheck", [False, True])
def test_exact_matches_precede_both_display_limits_even_in_a_partial_build(recheck):
    others = [_MODULE + f"/a{i}" for i in range(10)]
    names = [name + "_other" for name in others]
    row = _row([*others, _CODEC], [*names, _CODEC], complete=False, restricted=True)
    row["dependency_paths"][-1]["steps"].insert(
        0, {"to": "go-import:example.org/bridge/api", "purl": "pkg:golang/example.org/bridge@v1.0.0"})
    card = _card(row, recheck=recheck)
    assert "OSV package scope" in card and ">imported<" in card and ">partial<" in card
    assert "platform restrictions" in card and "symbols listed" in card and "go build export incomplete" in card
    assert card.index(_CODEC) < card.index(names[0]) and names[-1] not in card
    first, *rest = card.split('<div class="path">')[1:]
    assert "Matched OSV package" in first and f"example.org/bridge/api → {_CODEC}" in first
    assert len(rest) == 9 and all("Matched OSV package" not in path for path in rest)
    assert "Showing 10 paths" in card and "Calls and platform conditions were not assessed" in card
    assert "Runtime reachability remains unknown" in card and "The finding stays open" in card


def test_imported_package_remains_visible_at_end_of_a_long_chain():
    row = _row([_CODEC], [_CODEC])
    row["dependency_paths"][0]["steps"][:0] = [
        {"to": f"go-import:example.org/bridge/p{i}", "purl": "pkg:golang/example.org/bridge@v1.0.0"}
        for i in range(26)]
    card = _card(row)
    assert f"example.org/bridge/p23 → … → {_CODEC}" in card and "bridge/p24" not in card


@pytest.mark.parametrize("complete", [False, True])
def test_another_package_in_the_module_never_proves_safety(complete):
    card = _card(_row([_PUBLIC], [_CODEC], complete=complete))
    assert _CODEC in card and _PUBLIC in card and "Matched OSV package" not in card
    assert "The finding stays open" in card and "symbols listed" not in card
    if complete:
        assert ">not in export<" in card and "Other builds may differ" in card
    else:
        assert ">unknown<" in card and ">not in export<" not in card
        assert "cannot establish a package match" in card


def test_missing_scope_preserves_the_original_version_only_card():
    row = _row([_PUBLIC], None)
    card = _card(row)
    assert "OSV package scope" not in card and "Calls to affected functions were not assessed" in card
    row["manifest"] = "go.mod"
    assert "Go package imports" not in ci_html._finding(row, None, None, set())


def test_disconnected_package_name_is_not_a_matched_import_in_the_ci_report(tmp_path):
    root = tmp_path / "source"
    go._save(root, [go._package(go._APP, [_PUBLIC], root=True),
                    go._package(_PUBLIC, version="v1.2.3"), go._package(_CODEC, version="v1.2.3")])
    advisory = go._advisory()
    advisory["affected"][0]["ecosystem_specific"] = {"imports": [{"path": _CODEC}]}
    out, _, _ = go._scan(root, "--require-complete", expected=3, advisories=[advisory])
    page = (out / "index.html").read_text(encoding="utf-8")
    card = page.split("OSV package scope", 1)[1]
    assert ">unknown<" in card and "unresolved import path" in card
    assert _CODEC in card and _PUBLIC in card and "Matched OSV package" not in card


def test_scope_and_limits_use_plain_text():
    row = _row([_PUBLIC], [_CODEC], complete=False)
    row["go_package_evidence"].update(affected_packages=["<img src=x>"], reasons=["<script>"])
    card = _card(row)
    assert "&lt;img src=x&gt;" in card and "&lt;script&gt;" in card
    assert "<img" not in card and "<script" not in card
