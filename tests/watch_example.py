"""Isolated smoke fixture for two offline rechecks of the distribution sample."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


_ADVISORY = "TEST-WATCH-DEMO"
_PURL = "pkg:pypi/demo@1.0"
_PRIVATE = "private-watch-source"
_FEED = json.dumps([{
    "id": _ADVISORY,
    "database_specific": {"severity": "HIGH", "internal": _PRIVATE},
    "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"}, "versions": ["1.0"]}],
}]).encode("utf-8")


def _directory(path):
    if not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\\\", "//")):
        raise ValueError("Expected an absolute local directory")
    for folder in (*reversed(path.parents), path):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Expected an unlinked directory")


def _privacy(report):
    markers = {_PRIVATE.encode(), b"demo==1.0", b"demo>=1.0", b"new.json", b"file://"}
    for key in ("RUNNER_TEMP", "GITHUB_WORKSPACE"):
        if value := os.getenv(key):
            markers.update(s.encode() for s in (value, Path(value).as_posix(), json.dumps(value)[1:-1]))
    for path in report.rglob("*"):
        info = path.lstat()
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Unexpected report link")
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Unexpected report file")
        content = path.read_bytes()
        if any(marker in content for marker in markers):
            raise AssertionError("Private fixture data in recheck")


def check(report, *, repeat):
    _privacy(report)
    state = json.loads((report / "watch.json").read_bytes())
    summary = json.loads((report / "summary.json").read_bytes())
    count = 0 if repeat else 1
    expected = "observed" if repeat else "policy_failed"
    assert state["format"] == "depreach.watch" and summary["format"] == "depreach.ci"
    assert state["status"] == summary["status"] == expected
    assert state["exit_code"] == summary["exit_code"] == count
    assert state["event_policy"] == summary["event_policy"] == {
        "fail_on_event": ["new_advisory"], "matched": {} if repeat else {"new_advisory": 1},
        "require_complete": False, "coverage_blocked": False,
    }
    assert len(state["events"]) == count and state["unconfirmed"] == 0
    if not repeat:
        event, = state["events"]
        assert event["kind"] == "new_advisory" and event["status"] == "open"
        assert event["cve"] == _ADVISORY and event["purl"] == _PURL
    assert summary["inventory_reused"] is True and not (summary["errors"] or summary["applied"])
    assert summary["advisories"]["sha256"] == hashlib.sha256(_FEED).hexdigest()
    assert summary["versions_checked"] == summary["findings"] == 1 and not summary["unconfirmed"]
    project, = summary["projects"]
    assert project["manifest"] == "requirements.txt" and project["artifacts"] == "project-0001"
    findings = (report / "findings.json").read_bytes()
    assert hashlib.sha256(findings).hexdigest() == summary["findings_sha256"]
    finding, = json.loads(findings)
    risks = (report / "project-0001/open-risks.json").read_bytes()
    assert hashlib.sha256(risks).hexdigest() == project["open_risks_sha256"]
    risk, = json.loads(risks)
    assert risk["status"] == "open" and risk["advisory"] == finding["cve"] == _ADVISORY
    assert risk["purl"] == finding["purl"] == _PURL and finding["reachability"]["is_reachable"] is None
    assert risk["component_refs"] == finding["component_refs"] and risk["component_refs"]
    page = (report / "index.html").read_text(encoding="utf-8")
    assert _ADVISORY in page and 'id="watch-policy"' in page and f"<strong>{count} matched" in page
    assert page.count(">Policy match<") == count
    markdown = (report / "summary.md").read_text(encoding="utf-8")
    assert f"{count} matched event" in markdown and _ADVISORY not in markdown


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "check", "repeat"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    _directory(args.directory)
    if args.command == "prepare":
        with (args.directory / "new.json").open("xb") as target:
            target.write(_FEED)
    else:
        check(args.directory, repeat=args.command == "repeat")


if __name__ == "__main__":
    main()
