"""Replay a protected OSV snapshot separately from the fresh advisory source."""
from hashlib import sha256

import pytest

from scripts import watch
from tests.test_watch import advisory, previous, read, write


def _check(run, output, old, current, *flags, code=0):
    options = ["--previous-advisories", str(old)] if old else []
    assert watch.main([str(run), "--offline", "--advisories", str(current), "-o", str(output),
                       *options, *flags]) == code
    result = read(output / "watch.json")
    assert result["exit_code"] == code
    return result


def test_replay_precedes_new_policy_and_excludes_unconfirmed_history(previous):
    root = previous.parent
    original = root / "snapshot.json"
    old = original.read_bytes()
    missing = write(root / "withdrawn.json", [advisory(withdrawn="2026-04-04T00:00:00Z")])
    result = _check(previous, root / "next", original, missing, "--fail-on-event", "any", code=1)
    assert [event["kind"] for event in result["events"]] == ["advisory_unconfirmed"]
    assert result["previous_advisories"] == {"sha256": sha256(old).hexdigest(), "records": 1, "withdrawn": 0,
                                            "versions_checked": 1, "findings": 1}
    current = read(root / "next/summary.json")
    assert current["advisories"]["withdrawn"] == 1 and current["findings"] == 0
    assert len(current["unconfirmed"]) == 1
    for name in ("summary.md", "index.html"):
        text = (root / "next" / name).read_text(encoding="utf-8")
        assert "Previous OSV snapshot replayed" in text
        assert original.name not in text and missing.name not in text
    repeated = _check(root / "next", root / "again", missing, missing)
    assert repeated["previous_advisories"]["findings"] == 0
    assert repeated["previous_advisories"]["withdrawn"] == 1
    assert repeated["unconfirmed"] == 1 and not repeated["events"]
    assert original.read_bytes() == old
    assert read(previous / "summary.json")["advisories"]["sha256"] == sha256(old).hexdigest()


def test_no_implicit_replay_or_silent_switch_to_previous_snapshot(previous):
    root = previous.parent
    old = root / "snapshot.json"
    changed = write(root / "current.json", [advisory(fix="1.1")])
    old.unlink()
    result = _check(previous, root / "next", None, changed)
    assert [event["kind"] for event in result["events"]] == ["fix_hints_changed"]
    assert "previous_advisories" not in result
    for name in ("summary.md", "index.html"):
        assert "Previous OSV snapshot replayed" not in (root / "next" / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("case", ["missing", "extra_byte", "new_digest", "network", "inflated", "withdrawn"])
def test_failed_replay_stops_before_new_provider(previous, monkeypatch, case):
    root = previous.parent
    old = root / "snapshot.json"
    summary = read(previous / "summary.json")
    source = summary["advisories"]
    if case == "missing":
        old.unlink()
    elif case == "extra_byte":
        old.write_bytes(old.read_bytes() + b"\n")
    elif case == "new_digest":
        write(old, [advisory(fix="1.1")])
        source["sha256"] = sha256(old.read_bytes()).hexdigest()
    elif case == "network":
        summary["advisories"] = {"source": "osv", "mode": "network"}
    elif case == "inflated":
        source["records"] += 1
    else:
        source["withdrawn"] = 1
    write(previous / "summary.json", summary)
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("fresh provider opened"))
    dest = root / "new"
    result = _check(previous, dest, old, write(root / "current.json", []), code=4)
    assert result["error"]["stage"] == ("previous_report" if case == "withdrawn" else "previous_advisories")
    assert "previous_advisories" not in result and not result["events"]
    assert not (dest / "summary.json").exists() and old.name not in str(result)


@pytest.mark.parametrize("paths", [("one", "two"), ("../outside",), ("//remote/share/file",)])
def test_bad_old_snapshot_arguments_produce_no_report(tmp_path, paths):
    dest = tmp_path / "output"
    with pytest.raises(SystemExit) as exc:
        watch.main(["old", "-o", str(dest), "--offline",
                    *(arg for path in paths for arg in ("--previous-advisories", path))])
    assert exc.value.code == 2 and not dest.exists()
