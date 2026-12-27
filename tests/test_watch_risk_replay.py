"""Verify the original risk snapshots independently of the current watch inputs."""
import gzip

import pytest

from scripts import watch
from tests.test_ci_risk import (_OTHER, _PRIMARY, _PRIVATE, _SCORES, _epss, _finding, _kev, _project,
                                _read, _scan, _watch, _write, repo)
from tests.test_fleet import _digest, _snapshot


def _flags(prefix, files):
    return [arg for channel, path in files.items() for arg in ("--" + prefix + channel, path)]


def _refuse(previous, files, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("A failed historical verification cannot open the next provider")

    before = _snapshot(previous)
    monkeypatch.setattr(watch, "Advisories", forbidden)
    monkeypatch.setattr(watch.risk, "load", forbidden)
    capsys.readouterr()
    out, result = _watch(previous, "blocked", *_flags("previous-", files), expect=4)
    assert _snapshot(previous) == before
    assert result["status"] == "error" and not result["events"]
    assert result["error"]["stage"] in ("previous_risk", "previous_report")
    assert "previous_risk_sha256" not in result
    assert not (out / "summary.json").exists() and not list(out.rglob("findings.json"))
    text = "".join(capsys.readouterr()) + (out / "watch.json").read_text(encoding="utf-8")
    for token in (_PRIVATE, "private-snapshot", "private-payload"):
        assert token not in text
    return result


@pytest.mark.parametrize("kind", ["kev", "epss", "both", "gzip", "stale", "empty"])
def test_original_channels_replay_without_enabling_current_signals(repo, kind):
    if kind == "empty":
        _project(repo, version="1.1.0")
    age = 16 if kind == "stale" else 0
    files = {}
    if kind != "epss":
        files["kev"] = _kev(repo.parent, age=age)
    if kind != "kev":
        files["epss"] = _epss(repo.parent, age=age, compressed=kind == "gzip")
    previous, first = _scan(repo, *_flags("", files))
    assert first["findings"] == int(kind != "empty")
    assert (first["risk"]["coverage"] == "partial") == (kind == "stale")
    before = _snapshot(previous)
    out, result = _watch(previous, "checked", *_flags("previous-", files),
                         "--previous-advisories", repo.parent / "osv.json")
    assert result["previous_risk_sha256"] == {key: _digest(path) for key, path in files.items()}
    assert result["previous_advisories"]["findings"] == first["findings"]
    assert "risk" not in _read(out / "summary.json") and not result["events"]
    if first["findings"]:
        original, current = _finding(previous), _finding(out)
        assert "risk" not in current and "risk" in original
        assert current["reachability"] == original["reachability"]
        assert current["fingerprint"] == original["fingerprint"]
    plain, default = _watch(previous, "unverified")
    assert "previous_risk_sha256" not in default
    names = " and ".join(key.upper() for key in files)
    for filename in ("index.html", "summary.md"):
        assert f"Previous {names} evidence reproduced" in (out / filename).read_text(encoding="utf-8")
        assert "evidence reproduced" not in (plain / filename).read_text(encoding="utf-8")
    assert _snapshot(previous) == before
    assert all(_PRIVATE.encode() not in path.read_bytes() for path in out.rglob("*") if path.is_file())


def test_same_day_replacements_are_fresh_inputs_only(repo):
    old = {"kev": _kev(repo.parent), "epss": _epss(repo.parent, compressed=True)}
    previous, _ = _scan(repo, *_flags("", old), "--fail-on-kev", expect=1)
    folder = repo.parent / "new"
    folder.mkdir()
    new = {"kev": _kev(folder, cve=_OTHER),
           "epss": _epss(folder, rows=[(_PRIMARY, "0.91", "0.99"), _SCORES[1]])}
    out, result = _watch(previous, "checked", *_flags("previous-", old), *_flags("", new))
    assert result["previous_risk_sha256"] == {key: _digest(path) for key, path in old.items()}
    summary = _read(out / "summary.json")
    assert not summary["risk"]["triggered"] and not summary["risk"]["fail_on_kev"]
    for key, path in new.items():
        assert summary["risk"]["sources"][key]["sha256"] == _digest(path)
    risk = _finding(out)["risk"]
    assert risk["kev"]["status"] == "not_listed"
    assert risk["epss"]["cve"] == _PRIMARY and risk["epss"]["max_probability"] == 0.91
    repeated, again = _watch(out, "repeated", *_flags("previous-", new))
    assert again["previous_risk_sha256"] == {key: _digest(path) for key, path in new.items()}
    assert "risk" not in _finding(repeated)


@pytest.mark.parametrize("case", ["missing", "invalid", "inside", "omitted", "extra", "unrecorded",
                                  "changed_kev", "changed_epss", "new_gzip", "new_digest"])
def test_wrong_files_stop_before_current_signals_or_advisory_access(repo, monkeypatch, capsys, case):
    files = {"kev": _kev(repo.parent), "epss": _epss(repo.parent, compressed=True)}
    recorded = dict(files)
    if case == "unrecorded":
        recorded.clear()
    elif case == "extra":
        del recorded["epss"]
    previous, summary = _scan(repo, *_flags("", recorded))
    if case in ("missing", "invalid"):
        files["kev"] = repo.parent / "private-snapshot.json"
        if case == "invalid":
            files["kev"].write_bytes(b"private-payload")
    elif case == "inside":
        copied = previous / "private-snapshot.json"
        copied.write_bytes(files["kev"].read_bytes())
        files["kev"] = copied
    elif case == "omitted":
        del files["epss"]
    elif case == "changed_kev":
        files["kev"].write_bytes(files["kev"].read_bytes() + b"\n")
    elif case == "new_gzip":
        files["epss"].write_bytes(gzip.compress(gzip.decompress(files["epss"].read_bytes()), mtime=1))
    elif case in ("changed_epss", "new_digest"):
        files["epss"] = _epss(repo.parent, rows=[(_PRIMARY, "0.91", "0.99"), _SCORES[1]], compressed=True)
        if case == "new_digest":
            summary["risk"]["sources"]["epss"]["sha256"] = _digest(files["epss"])
            _write(previous / "summary.json", summary)
    result = _refuse(previous, files, monkeypatch, capsys)
    if case in ("missing", "invalid", "inside"):
        assert result["error"]["stage"] == "previous_risk"


@pytest.mark.parametrize("case", ["coverage", "stale", "count", "cves", "date", "percentile", "winning_cve"])
def test_changed_rows_and_coverage_are_checked_even_after_rehash(repo, monkeypatch, capsys, case):
    files = {"kev": _kev(repo.parent), "epss": _epss(repo.parent)}
    previous, summary = _scan(repo, *_flags("", files))
    row = _finding(previous)
    if case == "coverage":
        summary["risk"]["coverage"] = "partial"
    elif case == "stale":
        summary["risk"]["sources"]["kev"]["stale"] = True
    elif case == "count":
        summary["risk"]["epss_findings"] = True
    elif case == "cves":
        row["risk"]["cves"] = [_OTHER]
    elif case == "date":
        row["risk"]["kev"]["matches"][0]["date_added"] = summary["risk"]["sources"]["kev"]["date"]
    elif case == "percentile":
        row["risk"]["epss"]["percentile"] = 0.11
    else:
        row["risk"]["epss"].update(cve=_PRIMARY, max_probability=0.12, percentile=0.42)
    for name in ("findings.json", "project-0001/findings.json"):
        _write(previous / name, [row])
    summary["findings_sha256"] = _digest(previous / "findings.json")
    _write(previous / "summary.json", summary)
    # A plausible replacement value needs a trusted file to expose the discrepancy.
    replay = files if case in ("date", "percentile", "winning_cve") else {}
    _refuse(previous, replay, monkeypatch, capsys)


@pytest.mark.parametrize("flag", ["--previous-kev", "--previous-epss"])
def test_duplicate_snapshot_flags_are_usage_errors(tmp_path, flag):
    output = tmp_path / "out"
    with pytest.raises(SystemExit) as exc:
        watch.main(["before", "--offline", "-o", str(output), flag, "one", flag, "two"])
    assert exc.value.code == 2 and not output.exists()
