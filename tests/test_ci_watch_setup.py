"""Exercise depreach init --watch through the public CLI without running any jobs."""
import sys

import pytest
import yaml

import depreach
from scripts.ci_html import WATCH_LABELS
from tests.test_ci_setup import ACTION, COMMIT, GH, GL, IMAGE
from tests.test_component_setup import SCAN, UPDATE, _snapshot, repo


_MONITOR = ".github/workflows/depreach-watch.yml"
_EVENTS = ["--watch", "new_advisory", "--watch", "mitigation_expired", "--watch-mitigations"]
_PRIVATE = "private-workflow-data"
_POLICY = "$" + "{{ runner.temp }}/depreach-mitigations.json"
_PREVIOUS = "$" + "{{ runner.temp }}/previous"
_REQUIRED = {"mitigation_expired": ["--watch-mitigations"], "release_metadata_available": ["--watch-registry", "npm"],
             "go_import_match": ["--source", "osv"]}


def _init(monkeypatch, *flags):
    monkeypatch.setattr(sys, "argv", ["depreach", "init", ".", *flags])
    return depreach.main()


def _preview(repo, monkeypatch, capsys, *flags):
    before = _snapshot(repo)
    assert _init(monkeypatch, *flags) == 0
    result = capsys.readouterr()
    assert _snapshot(repo) == before
    for private in (str(repo), _PRIVATE):
        assert private not in result.out + result.err
    workflow = yaml.safe_load(result.out)
    assert workflow["permissions"] == {"contents": "read", "actions": "read"}
    assert set(workflow["jobs"]) == {"monitor"}
    stages = {s["id"]: s for s in workflow["jobs"]["monitor"]["steps"] if "id" in s}
    assert stages["history"]["uses"] == "akiracrying/DepReach/history@" + COMMIT
    assert stages["watch"]["uses"] == "akiracrying/DepReach/watch@" + COMMIT
    assert stages["scan"]["uses"] == ACTION
    return result.out, workflow["on"], stages


def test_watch_daily_preview_and_write_preserve_scans_drafts_and_project(repo, monkeypatch, capsys):
    (repo / SCAN).parent.mkdir(parents=True)
    for existing in (SCAN, UPDATE):
        (repo / existing).write_bytes((_PRIVATE + "\r\n").encode())
    (repo / "setup.py").write_text(f"raise AssertionError('{_PRIVATE}')", encoding="utf-8")
    before = _snapshot(repo)
    flags = [*GH, *_EVENTS, "--daily", "--fail-on", "high", "--require-complete"]
    text, triggers, stages = _preview(repo, monkeypatch, capsys, *flags)
    assert set(triggers) == {"workflow_dispatch", "schedule"}
    assert triggers["schedule"] == [{"cron": "37 5 * * *"}]
    assert triggers["workflow_dispatch"]["inputs"]["fresh"]["default"] is False
    assert stages["scan"]["with"] == {"fail-on": "high", "require-complete": "true", "mitigations": _POLICY}
    assert stages["watch"]["with"] == {
        "previous": _PREVIOUS, "mitigations": _POLICY,
        "fail-on-event": "new_advisory,mitigation_expired", "require-complete": "true",
    }

    assert _init(monkeypatch, *flags, "--write") == 0
    assert _MONITOR in capsys.readouterr().out
    assert _snapshot(repo) == {**before, _MONITOR: text.encode("utf-8")}

    # Simulate a manual edit to the generated monitor before a second init.
    (repo / _MONITOR).write_bytes(b"# " + _PRIVATE.encode() + b"\r\n" + text.encode())
    saved = _snapshot(repo)
    assert _init(monkeypatch, *GH, "--watch", "any", "--write") == 4
    result = capsys.readouterr()
    assert "overwrite" in result.err and _PRIVATE not in result.out + result.err
    assert _snapshot(repo) == saved


@pytest.mark.parametrize("event", ["any", *WATCH_LABELS])
def test_watch_manual_event_does_not_change_fresh_scan_threshold(repo, monkeypatch, capsys, event):
    _, triggers, stages = _preview(repo, monkeypatch, capsys, "--platform", "github", "--action-sha",
                                   COMMIT.upper(), "--watch", event, *_REQUIRED.get(event, []))
    assert set(triggers) == {"workflow_dispatch"}
    policy = {"mitigations": _POLICY} if event == "mitigation_expired" else {}
    source = {"source": "osv"} if event == "go_import_match" else {}
    registry = {"allow-npm": "true"} if event == "release_metadata_available" else {}
    assert stages["scan"]["with"] == {"fail-on": "never", **policy, **source}
    assert stages["watch"]["with"] == {"previous": _PREVIOUS, "fail-on-event": event, **policy, **source, **registry}
    assert ("mitigations" in stages) == bool(policy)


@pytest.mark.parametrize("event,sources,policy", [
    ("release_metadata_available", ["pypi"], False),
    ("release_metadata_available", ["cargo"], False),
    ("release_metadata_available", ["npm", "cargo", "pypi"], True),
    ("new_advisory", ["pypi", "npm"], True),
    ("severity_changed", [], True),
    ("any", [], False),
    ("any", ["cargo", "npm"], True),
])
def test_watch_enables_only_requested_sources(repo, monkeypatch, capsys, event, sources, policy):
    flags = [*GH, "--watch", event]
    for source in sources:
        flags.extend(["--watch-registry", source])
    if policy:
        flags.append("--watch-mitigations")
    monkeypatch.setenv("DEPREACH_MITIGATIONS", _PRIVATE)
    text, _, stages = _preview(repo, monkeypatch, capsys, *flags)
    shared = {"mitigations": _POLICY} if policy else {}
    grants = {"allow-" + source: "true" for source in sources}
    assert stages["scan"]["with"] == {"fail-on": "never", **shared}
    assert stages["watch"]["with"] == {"previous": _PREVIOUS, "fail-on-event": event, **shared, **grants}
    assert ("vars.DEPREACH_MITIGATIONS" in text) == policy
    assert _init(monkeypatch, *flags, "--write") == 0
    assert _snapshot(repo) == {_MONITOR: text.encode("utf-8")}


@pytest.mark.parametrize("flags", [
    ["--watch", "any", "--watch", "new_advisory"],
    ["--watch", "new_advisory", "--watch", "any"],
    ["--watch", "any", "--watch", "any"],
    [*_EVENTS, "--watch", "new_advisory"],
    ["--watch", "new_advisory,mitigation_expired"],
    ["--watch", "new_advisory\njobs: {}"],
    ["--watch", ""],
    ["--require-complete"],
    ["--watch-mitigations"],
    ["--watch-registry", "pypi"],
    ["--watch", "mitigation_expired"],
    ["--watch", "release_metadata_available"],
    ["--watch", "mitigation_expired", "--watch-registry", "cargo"],
    ["--watch", "release_metadata_available", "--watch-mitigations"],
    ["--watch", "new_advisory", "--watch", "mitigation_expired"],
    ["--watch", "any", "--watch-registry", "npm", "--watch-registry", "npm"],
    ["--watch", "new_advisory", "--watch-registry", "pypi", "--watch-registry", "npm", "--watch-registry", "pypi"],
    ["--watch", "any", "--watch-registry", "cargo,npm"],
    ["--watch", "any", "--watch-registry", "https://private.invalid"],
])
def test_invalid_event_selection_never_creates_workflows(repo, monkeypatch, capsys, flags):
    with pytest.raises(SystemExit) as exc:
        _init(monkeypatch, *GH, *flags, "--write")
    assert exc.value.code == 2
    assert "--watch" in capsys.readouterr().err
    assert not (repo / ".github").exists()


@pytest.mark.parametrize("options", [
    ["--autofix"], ["--new-only"], ["--fail-on-supply-chain"],
    ["--node-draft"], ["--python-draft", "pytest"], ["--cargo-draft", IMAGE], ["--draft-image", IMAGE],
    ["--ai-preview"], ["--fetch-kev"], ["--fetch-epss"], ["--fetch-kev", "--fail-on-kev"],
    ["--risk-max-age-days", "10"], ["--python-version", "3.11"], ["--pypi-releases", "trusted.json"],
    ["--node-version", "24.22.3"], ["--target-os", "linux"], ["--target-cpu", "x64"], ["--libc", "glibc"],
    GL,
])
def test_watch_never_silently_discards_other_workflow_options(repo, monkeypatch, capsys, options):
    args = options if options == GL else [*GH, *options]
    with pytest.raises(SystemExit) as exc:
        _init(monkeypatch, *args, *_EVENTS, "--write")
    assert exc.value.code == 2
    assert "--watch" in capsys.readouterr().err
    assert not list(repo.iterdir())


@pytest.mark.parametrize("sha", ["main", "0" * 40, COMMIT[:12]])
def test_watch_does_not_relax_action_pinning(repo, monkeypatch, sha):
    with pytest.raises(SystemExit) as exc:
        _init(monkeypatch, "--action-sha", sha, *_EVENTS, "--write")
    assert exc.value.code == 2
    assert not list(repo.iterdir())
