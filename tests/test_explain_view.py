"""Generate advisory HTML from local CI runs with synthetic OpenAI replies only."""
from html import unescape
import json
from pathlib import Path
import sys

from packaging.markers import default_environment
import pytest
import requests

from scripts import ai_review, ci
from tests.test_ci import advisory, read, release, write
from tests.test_ci_explain import KEY, SECRET, answer, mock_provider, snapshot
from tests.test_ci_explain_supply import _scan as supply_scan


_READY = answer(
    summary="Version 1.3.0 cleared the advisory rescan. Run the application tests against both versions "
            "before accepting the change.",
    evidence_ids=["e1", "e5", "e6"], next_steps=["review_rescan", "run_isolated_tests"])
_BLOCKED = answer(
    summary="The advisory points to 2.2.5, but the release snapshot has no matching record. "
            "Confirm that a compatible distribution is available before updating the pin.",
    evidence_ids=["e1", "e3"], next_steps=["check_release_metadata"])
_SUPPLY = answer(
    summary="Compare the changed lockfile entry with an independently verified copy of the package.",
    evidence_ids=["e1", "e2"], next_steps=["review_lock_change", "verify_artifact"])
_LITERAL = 'Review **checks** &lt;mark&gt; [details](#private-anchor) & "coverage".'
_PAGES = ("demo", "preview", "supply", "partial", "error", "markup", "empty", "omitted")


def _isolate(monkeypatch):
    default_environment()  # Cache the Windows platform probe first.

    def forbidden(*args, **kwargs):
        raise AssertionError("Only authored test doubles may handle provider requests")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    _isolate(monkeypatch)


def _scan(root, *, empty=False):
    repo = root / "source"
    for directory, text in (("api", "demo==1.2.0"), ("web", "adapter==2.2.4")):
        service = repo / f"{directory}-{SECRET}"
        service.mkdir(parents=True)
        (service / "requirements.txt").write_text(f"{text}  # {SECRET}\n", encoding="utf-8")
    records = [advisory(), {**advisory(name="adapter", fix="2.2.5"), "id": "TEST-2", "aliases": []}]
    db = write(root / "osv.json", [] if empty else records)
    releases = write(root / "releases.json", release())
    report = root / "scan"
    code = ci.main([str(repo), "--offline", "--advisories", str(db), "--releases", str(releases),
                    "--fail-on", "any", "-o", str(report)])
    assert code == (0 if empty else 1)
    return report


def _responses(monkeypatch, page):
    if page == "error":
        return mock_provider(monkeypatch, "openai", requests.Timeout(SECRET))
    replies = {
        "demo": [_READY, _BLOCKED],
        "supply": [_SUPPLY],
        "partial": [_READY, answer(evidence_ids=["e999"])],
        "markup": [answer(summary=_LITERAL), answer(summary="<mark>Never render this reply</mark>")],
    }.get(page, [_READY])
    response = {}
    calls = mock_provider(monkeypatch, "openai", response)
    post = requests.Session.post

    def choose(session, url, **kwargs):
        response.update(replies[len(calls) % len(replies)])
        return post(session, url, **kwargs)

    monkeypatch.setattr(requests.Session, "post", choose)
    return calls


def _cli(run, output, html, *options):
    import depreach
    args = ["depreach", "explain", str(run), "--provider", "openai", "--model", "offline-preview",
            "--output", str(output), *options]
    if html is not None:
        args += ["--html", str(html)]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "argv", args)
        return depreach.main()


def _page(root, run, page):
    options = {"supply": ["--scope", "supply-chain"], "preview": ["--dry-run"],
               "empty": ["--dry-run"], "omitted": ["--dry-run", "--limit", "1"]}.get(page, [])
    output, html = root / (page + ".json"), root / (page + ".html")
    before = snapshot(run.parent)
    with pytest.MonkeyPatch.context() as patch:
        calls = _responses(patch, page)
        assert _cli(run, output, html, *options) == 0
        data = read(output)
        assert len(calls) == (0 if data["dry_run"] else len(data["entries"]))
        assert data["scan_exit_code"] == read(run / "summary.json")["exit_code"]
        assert data["advisory_only"] and data["scan_unchanged"] and not data["includes_code"]
        text = html.read_text(encoding="utf-8")
        # Rendering an optional second format must not change the JSON contract.
        baseline = root / (page + "-baseline.json")
        assert _cli(run, baseline, None, *options) == 0
        assert output.read_bytes() == baseline.read_bytes()
    assert snapshot(run.parent) == before
    for token in (SECRET, KEY, "TEST-1", "TEST-2", "requirements.txt", "package-lock.json", "pkg:pypi",
                  "private-hook", "private-mirror", str(run.parent)):
        assert token not in text and token not in json.dumps(data)
    assert "default-src 'none'" in text and "unsafe-inline" not in text
    assert "<script" not in text.lower() and "No tools are available" not in text
    return data, text


@pytest.mark.parametrize("page", _PAGES)
def test_explain_html_tracks_the_same_scan_and_cites_only_its_own_facts(tmp_path, page):
    root = tmp_path / "input"
    run = supply_scan(root) if page == "supply" else _scan(root, empty=page == "empty")
    data, html = _page(tmp_path, run, page)
    entries = data["entries"]
    expected = {"demo": "completed", "preview": "preview", "supply": "completed", "empty": "preview"}
    assert data["status"] == expected.get(page, "partial")
    assert len(entries) == {"empty": 0, "omitted": 1, "supply": 3}.get(page, 2)
    for i, entry in enumerate(entries, 1):
        assert f'id="entry-{i}"' in html
        for fact in entry["evidence"]:
            assert f'id="entry-{i}-{fact["id"]}"' in html
        if opinion := entry.get("opinion"):
            assert opinion["summary"] in unescape(html)
            for key in opinion["evidence_ids"]:
                assert f'href="#entry-{i}-{key}"' in html
    if page == "demo":
        assert [item["opinion"] for item in entries] == [_READY, _BLOCKED]
        assert entries[0]["evidence"][4]["value"]["status"] == "passed"
        assert "release_not_found" in entries[1]["evidence"][2]["value"]["blockers"]
    elif page == "markup":
        assert entries[1]["reason"] == "invalid_explanation" and "Never render this" not in html
        assert "&amp;lt;mark&amp;gt;" in html and 'href="#private-anchor"' not in html
    elif page == "partial":
        assert entries[1]["reason"] == "invalid_evidence_ids" and "e999" not in html
    elif page == "error":
        assert all(item["reason"] == "provider_unavailable" for item in entries)
    elif page == "supply":
        assert [item["event_index"] for item in entries] == [1, 2, 3]
        assert "npm lockfile changes" in html
    elif page == "omitted":
        assert data["omitted"] == {"limit": 1}
    if data["dry_run"]:
        assert "No requests were sent." in html and "depreach_explanation" not in html


@pytest.mark.parametrize("case", ["json_exists", "html_exists", "same", "ancestor", "report"])
def test_both_output_files_reserved_before_any_provider_call(tmp_path, monkeypatch, case):
    run = _scan(tmp_path / "input")
    output, html = tmp_path / "result.json", tmp_path / "view.html"
    if case == "json_exists":
        output.write_bytes(b"existing private JSON")
    elif case == "html_exists":
        html.write_bytes(b"existing private HTML")
    elif case == "same":
        html = output
    elif case == "ancestor":
        html = output / "view.html"
    else:
        html = run / "index.html"
    before = snapshot(tmp_path)
    calls = _responses(monkeypatch, "demo")
    assert _cli(run, output, html) == 4
    assert not calls and snapshot(tmp_path) == before


def test_renderer_error_does_not_leave_half_a_pair(tmp_path, monkeypatch):
    def failed(report):
        raise ValueError("synthetic rendering failure")

    run = _scan(tmp_path / "input")
    before = snapshot(tmp_path)
    monkeypatch.setattr("scripts.explain_html.render", failed)
    assert _cli(run, tmp_path / "view.json", tmp_path / "view.html", "--dry-run") == 4
    assert snapshot(tmp_path) == before


def fixture(root):
    root.mkdir(exist_ok=False, parents=True)
    with pytest.MonkeyPatch.context() as patch:
        _isolate(patch)
        run = _scan(root / "updates")
        other = {"supply": supply_scan(root / "supply-input"), "empty": _scan(root / "clean", empty=True)}
        for page in _PAGES:
            _page(root, other.get(page, run), page)
        from scripts import explain_html, reach_guidance
        from tests.test_explain_html_reach import _entry, _reach
        observations = [
            ("pypi", "body_line_reported", 3, "check_test_identity"),
            ("npm", "function_count_reported", 2, "review_advisory_conditions"),
            ("npm", "not_observed", 0, "add_targeted_tests"),
            ("pypi", "unknown", None, "verify_package_sources"),
        ]
        entries = []
        for i, (ecosystem, state, count, focus) in enumerate(observations, 1):
            entry = _entry(ecosystem, state, count, project=i, finding=1)
            entry.update(reach_guidance.assessment({
                "focus": focus, "evidence_ids": ["e1", "e2", "e3"], "next_steps": [],
            }, entry))
            entries.append(entry)
        reach = _reach(*entries)
        write(root / "reach.json", reach)
        (root / "reach.html").write_text(explain_html.render(reach), encoding="utf-8")
    return root / "demo.html"


if __name__ == "__main__":
    print(fixture(Path(sys.argv[1])))
