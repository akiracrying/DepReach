"""Generate a small, entirely offline report for the DOM job."""
import json
import re
from pathlib import Path

from scripts import ci, ci_html


def fixture(root):
    project = root / "source"
    project.mkdir(parents=True)
    (project / "requirements.txt").write_text("client==1.0\nbridge==2.0\n", encoding="utf-8")
    records = []
    for name, level, target in [("client", "HIGH", "1.1"), ("bridge", "LOW", "2.3")]:
        records.append({"id": "TEST-" + name, "database_specific": {"severity": level},
                        "summary": 'Example </script><img src=x onerror="bad()">',
                        "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                                      "ranges": [{"type": "ECOSYSTEM", "events": [
                                          {"introduced": "0"}, {"fixed": target}]}]}]})
    snapshot = root / "osv.json"
    snapshot.write_text(json.dumps(records), encoding="utf-8")
    releases = root / "releases.json"
    releases.write_text(json.dumps([
        {"info": {"name": name, "version": version, "requires_dist": [], "yanked": version == "1.1"},
         "urls": [{"packagetype": "bdist_wheel", "filename": f"{name}-{version}-py3-none-any.whl", "yanked": False}]}
        for name, version in (("client", "1.0"), ("client", "1.1"), ("client", "1.2"), ("bridge", "2.3"))
    ]), encoding="utf-8")
    assert ci.main([str(project), "--offline", "--advisories", str(snapshot), "--releases", str(releases),
                    "--apply", "--output", str(root / "output")]) == 0
    # Generate a second, empty result with the same trusted fixture after applying the updates.
    assert ci.main([str(project), "--offline", "--advisories", str(snapshot),
                    "--output", str(root / "empty")]) == 0
    return root / "output/index.html"


def test_html_escapes_data(tmp_path):
    html = fixture(tmp_path).read_text(encoding="utf-8")
    assert html.count("<script>") == 1 and "<img" not in html
    assert "Example &lt;/script&gt;&lt;img" in html
    assert "default-src 'none'" in html and "unsafe-inline" not in html
    assert html.count('class="finding"') == 2 and "Verify candidate" in html
    assert "Original risks remain open" in html and "metadata only" in html
    empty = (tmp_path / "empty/index.html").read_text(encoding="utf-8")
    assert "No matches for" in empty and 'id="search"' not in empty


def test_empty_source_is_explicit(tmp_path):
    out = tmp_path / "new"
    assert ci.main([str(tmp_path), "--offline", "-o", str(out)]) == 3
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "No results to display" in html and "No matches for" not in html


def test_parent_and_leaf_appear_only_when_proposed(tmp_path):
    for blocked in (False, True):
        _check_parent(tmp_path / str(blocked), blocked)


def _check_parent(tmp_path, blocked):
    from tests.test_ci import advisory, run, write
    from tests.test_npm_fix import release
    from tests.test_npm_parent import NEW, parent, project

    root = tmp_path / "source"
    root.mkdir(parents=True)
    project(root)
    records = [advisory("npm", "leaf", "1.1.0")]
    if blocked:
        extra = {**advisory("npm", "parent", "2.2.0"), "id": "TEST-2", "aliases": []}
        extra["affected"][0]["ranges"][0]["events"][0]["introduced"] = "2.1.0"
        records.append(extra)
    write(tmp_path / "db.json", records)
    metadata = write(tmp_path / "npm.json", [parent(), parent("2.1.0", NEW), release("leaf", "1.1.0")])
    code, out, summary = run(root, "--apply", "--npm-releases", str(metadata))
    html = (out / "index.html").read_text(encoding="utf-8")
    assert code == 0 and summary["findings"] == 1
    assert "Parent upgrade" in html and "Attempts 1" in html and "dependency range mismatch" in html
    assert "Advisory hint</small><code>1.1.0" in html and "Open risk" in html
    assert "Package archives were not verified" in html and "registry.npmjs.org" not in html
    if blocked:
        assert "no compatible parent release" in html and "parent has findings × 1" in html
        assert 'class="target"' not in html and "Proposed version</small><code>None" in html
        assert "not written" in html and "matches removed" not in html
    else:
        assert "Parent</strong><code>pkg:npm/parent@2.0.0" in html
        assert 'class="target">pkg:npm/parent@2.1.0' in html and 'class="target">pkg:npm/leaf@1.1.0' in html
        assert "Proposed version</small><code>1.1.0" in html and 'class="tag written"' in html
        assert "3 versions checked" in html and "0 remaining" in html


def test_python_hints_and_selected_version_are_separate(tmp_path):
    for mode in ("conflicting", "yanked", "blocked"):
        _check_python(tmp_path / mode, mode)


def _check_python(tmp_path, mode):
    from tests.test_ci import advisory, release, run, write

    root = tmp_path / "source"
    root.mkdir(parents=True)
    (root / "requirements.txt").write_bytes(b"Demo==1.2.0   # private comment\r\n")
    records = [advisory()]
    candidate = release()
    if mode == "conflicting":
        records.append({**advisory(fix="1.4.0"), "id": "TEST-2", "aliases": []})
    else:
        candidate["info"]["yanked"] = True
    write(tmp_path / "db.json", records)
    metadata = write(tmp_path / "py.json", [candidate] if mode == "blocked" else [candidate, release("1.4.0")])
    code, out, summary = run(root, "--releases", str(metadata))
    html = (out / "index.html").read_text(encoding="utf-8")
    assert code == 0 and not summary["applied"] and "not written" in html
    assert "Advisory hint</small><code>1.3.0" in html and "Compatible release search" in html
    assert summary["advisories"]["sha256"] in html and summary["releases"]["pypi"]["sha256"] in html
    assert "private comment" not in html and "Original risks remain open" in html
    if mode == "blocked":
        assert "release yanked" in html and "no compatible release" in html
        assert "Proposed version</small><code>None" in html and "pkg:pypi/demo@1.3.0" not in html
    else:
        assert "Proposed version</small><code>1.4.0" in html
        assert f'{len(records)} matches removed' in html and "0 remaining" in html
        if mode == "conflicting":
            assert "Advisory hint</small><code>1.4.0" in html and "conflicting versions" in html
        else:
            assert "release yanked × 1" in html and "Attempts 2" in html


def test_sources_draft_and_proposal_text_remain_inert(tmp_path):
    from tests.test_ci import read, write

    report = fixture(tmp_path)
    out = report.parent
    summary, findings = read(out / "summary.json"), read(out / "findings.json")
    proposal = out / "project-0001/proposal.json"
    data = read(proposal)
    attack = '"><img src=x onerror=bad()></script><script>unexpected()</script>'
    data.update(diff="private-diff", direct_reasons=[attack])
    data["actions"][0]["target_purl"] = attack
    write(proposal, data)
    summary.update(delivery={"status": "created", "pull_request": 75}, applied=[], verification="passed",
                   advisories={"source": "vdb", "mode": "local", "snapshot_time": "2026-03-19T13:00:00+00:00"})
    ci_html.write_report(out, summary, findings)
    html = report.read_text(encoding="utf-8")
    assert html.count("<script>") == 1 and "<img" not in html and "private-diff" not in html
    assert "Independently rescan all copies" in html
    assert "Draft PR" in html and "created</span> #75" in html and "not written" in html
    assert 'Application tests <span class="tag passed">' in html and "metadata only" in html
    assert "2026-03-19T13:00:00+00:00" in html and "&lt;script&gt;unexpected()" in html
    summary.update(delivery={"status": "blocked", "reason": attack})
    ci_html.write_report(out, summary, findings)
    html = report.read_text(encoding="utf-8")
    assert "blocked" in html and html.count("<script>") == 1 and "<img" not in html


def test_writing_one_pin_does_not_close_or_mark_its_neighbors_written(tmp_path):
    from tests.test_ci import advisory, release, run, write

    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.2.0\nbridge==2.0.0\n")
    other = {"id": "TEST-OPEN", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "bridge"}, "versions": ["2.0.0"]}]}
    write(tmp_path / "db.json", [advisory(), other])
    bridge = release("2.0.0")
    bridge["info"]["name"] = "bridge"
    bridge["urls"][0]["filename"] = "bridge-2.0.0-py3-none-any.whl"
    releases = write(tmp_path / "py.json", [bridge, release()])
    code, out, summary = run(root, "--apply", "--releases", str(releases))
    html = (out / "index.html").read_text(encoding="utf-8")
    assert code == 0 and summary["findings"] == 2 and summary["applied"] == ["requirements.txt"]
    assert "1 remaining" in html and "no version evidence" in html
    _, bridge_card, demo_card = html.split('<details class="finding"')
    assert "TEST-OPEN" in bridge_card and "not written" in bridge_card
    assert "CVE-2000-0001" in demo_card and 'class="tag written"' in demo_card
    assert html.count("Open risk in original input") == 2


def test_limits_apply_to_multibyte_text_projects_and_missing_proposals(tmp_path):
    from tests.test_ci import read

    report = fixture(tmp_path)
    out = report.parent
    summary, findings = read(out / "summary.json"), read(out / "findings.json")
    summary["skipped"] = [{"path": "😀" * 1000, "reason": "omitted"}] * 1200
    findings[0]["description"] = "😀" * 10000
    (out / "project-0001/proposal.json").write_bytes(b"invalid")
    ci_html.write_report(out, summary, [findings[0]] * 1500)
    html = report.read_text(encoding="utf-8")
    assert "Update details unavailable" in html and "pkg:pypi/client@1.2" not in html
    assert "Proposed version</small><code>Unavailable" in html
    assert html.count("Display limit reached") == 2 and report.stat().st_size < 8_000_000
    assert 0 < html.count('class="finding"') < 1000
    assert html.endswith("</body></html>") and len(re.findall(r"<details\b", html)) == html.count("</details>")


if __name__ == "__main__":
    import sys
    print(fixture(Path(sys.argv[1])))


def test_verification_guidance_follows_the_current_attempt():
    step = ci_html._verification_step
    assert "baseline" in step({})
    assert "baseline" in step({"verification": "blocked"})
    control = {"status": "verified", "effect": "partial", "reason": None}
    first = {"verification": "failed", "mitigation_control": control}
    second = dict(first, verification="passed")
    assert "candidate failure" in step(first)
    assert "Risk remains open" in step(second)
    assert "candidate failure" in step(first)
    assert "fresh scan" in step(dict(second, verification_reasons=["pair_inputs_changed"]))
    assert "fresh scan" in step(dict(second, mitigation_control={"reason": "control_inputs_changed"}))
    assert "Independently rescan" in step({"verification": "passed"})


def test_control_progress_prioritizes_changed_inputs_over_old_results():
    status = ci_html._control_progress
    verified = {"status": "verified", "project_tests": "passed"}
    assert "independent rescan is pending" in status(verified)
    assert "unverified" in status(dict(verified, status="proposed"))
    assert "unverified" in status(dict(verified, project_tests="not_run"))
    stale = status(dict(verified, reason="control_inputs_changed"))
    assert "superseded" in stale and "original finding" in stale and "tests passed" not in stale
    assert "No temporary control was applied" in status({"status": "blocked"})


def test_control_deadline_is_informational_and_missing_evidence_is_explicit():
    from datetime import date

    today = date(2027, 1, 2)
    assert ci_html._review_deadline("2027-01-02", today) == "due today"
    assert ci_html._review_deadline("2027-01-03", today) == "upcoming"
    assert ci_html._review_deadline(" 2027-01-02", today) == "invalid"
    assert "missing as of" in ci_html._review_control({})
    expired = {"review_by": "2000-01-01", "rule_sha256": "a" * 64}
    page = ci_html._review_control(expired)
    assert "expired as of" in page and "a" * 64 in page
    assert "<script>" not in ci_html._review_control({"review_by": "<script>", "rule_sha256": "<script>"})
