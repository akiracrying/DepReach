"""Recheck one saved inventory as advisory versions change, without a registry."""
import re

import pytest

from scripts import ci_html
from tests.test_watch import read
from tests.test_watch_event_cli import _initial, _records, _watch, offline


_KIND = "fix_hints_changed"


def _advisory(*versions):
    records = _records()
    if versions:
        records[0]["affected"][0]["ranges"] = [
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": version}]} for version in versions]
    return records


def _event(previous, name, capsys, before, after, title):
    out, state = _watch(previous, name, _advisory(*after), capsys, kinds=(_KIND,), expected=1,
                        matched={_KIND: 1}, events=[_KIND])
    event, = state["events"]
    assert event.keys() == {"id", "kind", "manifest", "purl", "cve", "previous_fix_hints", "fix_hints", "status"}
    assert event["previous_fix_hints"] == sorted(before) and event["fix_hints"] == sorted(after)
    assert event["status"] == "open" and not state["release_checks"]
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == event["purl"]
    assert len(risk["component_refs"]) == 2
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "default-src 'none'" in html and "unsafe-inline" not in html and html.count("<script>") == 1
    card, = re.findall(r'<article class="row watch-event" data-kind="fix_hints_changed".*?</article>', html)
    assert f"<strong>{title}</strong>" in card and ">Policy match<" in card
    assert "Fix hints are unverified. The risk remains open." in card
    for label, versions in (("Previous", before), ("Current", after)):
        text = "".join(f"<code>{v}</code>" for v in sorted(versions)) or "<small>None listed</small>"
        assert f"<dt>{label}</dt><dd>{text}</dd>" in card
    return out


def test_first_replaced_and_removed_hints_trigger_the_existing_gate_once_each(tmp_path, capsys):
    folder = _initial(tmp_path, _advisory())
    old = []
    for stage, current, title in (
        ("initial-hint", ["1.1.0"], "First fix hint reported"),
        ("replacement", ["1.2.0"], "Suggested fix versions changed"),
        ("removal", [], "Fix hints no longer listed"),
    ):
        changed = _event(folder, stage, capsys, old, current, title)
        folder, state = _watch(changed, stage + "-repeat", _advisory(*current), capsys, kinds=(_KIND,))
        assert not state["events"] and not state["event_policy"]["matched"]
        html = (folder / "index.html").read_text(encoding="utf-8")
        assert "No changes were observed" in html and 'class="hint-versions"' not in html
        assert read(folder / "project-0001/open-risks.json")[0]["status"] == "open"
        old = current


def test_a_partial_withdrawal_keeps_every_exact_hint_visible_in_both_lists(tmp_path, capsys):
    folder = _initial(tmp_path, _advisory())
    hints = [f"1.{i}.0" for i in range(2, 8)] + ["1.8.0+" + "a" * 95]
    first = _event(folder, "first", capsys, [], hints, "First fix hints reported")
    changed = _event(first, "partial", capsys, hints, hints[1:], "Suggested fix versions changed")
    _, repeat = _watch(changed, "reordered", _advisory(*reversed(hints[1:])), capsys, kinds=(_KIND,))
    assert not repeat["events"]


def test_lost_advisory_is_unconfirmed_and_does_not_report_a_withdrawn_hint(tmp_path, capsys):
    folder = _initial(tmp_path, _advisory("1.2.0"))
    out, state = _watch(folder, "absent", [], capsys, kinds=(_KIND,), events=["advisory_unconfirmed"])
    assert state["unconfirmed"] == 1
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "The earlier risk remains open." in html and "Fix hints no longer listed" not in html


@pytest.mark.parametrize("values", [["1.0"] * 129, ["1." + "0" * 8191], ["<&" * 4096] * 2])
def test_display_limit_never_splits_a_version_and_keeps_html_inert(values):
    markup = ci_html._hint_versions(values)
    assert "See watch.json." in markup and "…" not in markup
    assert markup.count("<code>") == markup.count("</code>") < len(values)
    assert "<&" not in markup
