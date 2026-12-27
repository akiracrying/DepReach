"""Replay a protected CI comparison through watch and fleet without trusting a saved diff."""
from hashlib import sha256
import os

import pytest

from scripts import fleet, fleet_sources, risk_data, watch
from tests.test_ci_risk import _epss, _kev, _project, _read, _scan, _write, repo


def _pair(repo, *, extra=False, base_extra=False, strict=False, age=0):
    root = repo.parent
    _project(root / "before", nested=base_extra)
    _project(repo, nested=extra)
    kev, epss = _kev(root, age=age), _epss(root, compressed=True)
    opt = ["--require-complete"] if strict else []
    previous, summary = _scan(repo, "--kev", kev, "--epss", epss, "--fail-on-kev", "--new-only",
                              "--base-root", root / "before", *opt, name="runs/api",
                              expect=3 if age > 14 else int(extra and not base_extra))
    assert summary["risk_base_sha256"] == sha256((previous / "base/summary.json").read_bytes()).hexdigest()
    return previous, kev, epss


def _check(previous, kev, epss, command, *, code=0):
    root = previous.parent.parent
    output = root / command
    if command == "watch":
        argv = [previous, "--previous-kev", kev, "--previous-epss", epss, "--offline",
                "--advisories", root / "osv.json", "--previous-advisories", root / "osv.json"]
        assert watch.main([*map(str, argv), "-o", str(output)]) == code
    else:
        argv = [previous.parent, "--verify-kev", kev, "--verify-epss", epss]
        assert fleet.main([*map(str, argv), "-o", str(output)]) == code
    return output


@pytest.mark.parametrize("extra,base_extra,age", [
    (True, False, 0), (False, True, 0), (True, True, 0), (False, False, 0), (False, False, 16),
])
def test_original_comparison_scope_is_not_the_next_policy(repo, extra, base_extra, age):
    previous, kev, epss = _pair(repo, extra=extra, base_extra=base_extra, age=age)
    expected = {"kev": sha256(kev.read_bytes()).hexdigest(), "epss": sha256(epss.read_bytes()).hexdigest()}
    original = _read(previous / "summary.json")
    assert original["risk"]["triggered"] is (extra and not base_extra)
    assert original["risk"]["kev_findings"] == 1
    assert _read(previous / "base/summary.json")["risk"]["triggered"]
    # Rebuild from the two inventories. A display-only diff cannot authorize a policy decision.
    _write(previous / "diff.json", {"private-marker": "do not trust this file"})
    out = _check(previous, kev, epss, "watch")
    state = _read(out / "watch.json")
    assert state["previous_risk_sha256"] == expected and not state["events"]
    assert "risk" not in _read(out / "summary.json")
    for filename in ("index.html", "summary.md"):
        assert "Previous KEV and EPSS evidence reproduced" in (out / filename).read_text(encoding="utf-8")
    view = _check(previous, kev, epss, "fleet")
    result = _read(view / "fleet.json")
    service, = result["services"]
    assert service["verified_risk_sha256"] == expected
    assert ("risk_coverage_partial" in service["reasons"]) == (age > 14)
    assert result["counts"]["kev"] == 1 and not result["policy"]["triggered"]
    assert "Reproduced KEV and EPSS evidence" in (view / "index.html").read_text(encoding="utf-8")
    assert "original risk evidence reproduced" in (view / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("field,limit", [("projects", 5000), ("occurrences", 20_000)])
def test_comparison_uses_one_budget_for_both_inventories(repo, field, limit):
    previous, _, _ = _pair(repo)
    rejected = fleet_sources.Budget(**{field: limit - 1})
    with pytest.raises(ValueError, match="Invalid service report"):
        fleet_sources.load_service(previous, "api", rejected)
    assert getattr(rejected, field) == limit - 1
    accepted = fleet_sources.Budget(**{field: limit - 2})
    captured = {}
    fleet_sources.load_service(previous, "api", accepted, capture=captured)
    assert getattr(accepted, field) == limit
    assert {key for key in captured if key.startswith("base/")} == {"base/summary.json", "base/findings.json"}
    assert "diff.json" not in captured and sum(map(len, captured.values())) == accepted.bytes_read


@pytest.mark.parametrize("command", ["watch", "fleet"])
@pytest.mark.parametrize("name", ["kev", "epss"])
def test_check_bytes_again_before_export(repo, monkeypatch, command, name):
    previous, kev, epss = _pair(repo, extra=True)
    path = kev if name == "kev" else epss
    module, attr = (watch, "_recheck") if command == "watch" else (fleet.fleet_html, "render")
    original = getattr(module, attr)
    changed = []

    def replace(*args, **kwargs):
        result = original(*args, **kwargs)
        state, raw = path.stat(), bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)
        os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns))
        changed.append(True)
        return result

    monkeypatch.setattr(module, attr, replace)
    output = _check(previous, kev, epss, command, code=4)
    assert changed == [True]
    for filename in ("index.html", "summary.md", "summary.json", "fleet.json", "findings.json"):
        assert not (output / filename).exists()
    if command == "watch":
        state = _read(output / "watch.json")
        assert state["error"]["stage"] == "previous_risk" and "previous_risk_sha256" not in state


def test_reuse_one_pair_of_original_feeds_for_all_services(repo, monkeypatch):
    first, kev, epss = _pair(repo, extra=True)
    _scan(repo, "--kev", kev, "--epss", epss, name="runs/worker")
    calls = []

    def count(fn):
        def read(path):
            calls.append(path)
            return fn(path)
        return read

    for reader in ("read_kev", "read_epss"):
        monkeypatch.setattr(risk_data, reader, count(getattr(risk_data, reader)))
    view = _check(first, kev, epss, "fleet")
    assert calls == [kev, epss]
    result = _read(view / "fleet.json")
    assert result["counts"]["available"] == 2 and result["counts"]["groups"] == 1
    assert {row["instances"] for row in result["groups"][0]["occurrences"]} == {2}
    assert all("verified_risk_sha256" in row for row in result["services"])


@pytest.mark.parametrize("channel", ["kev", "epss", "records"])
def test_conflicting_shared_feed_cannot_select_a_winner_without_originals(repo, channel):
    root = repo.parent
    kev, epss = _kev(root), _epss(root)
    flags = ["--kev", kev, "--epss", epss]
    good, _ = _scan(repo, *flags, name="runs/api")
    # Use just one shared feed in the service that disagrees.
    one = flags[:2] if channel == "kev" else flags[2:]
    broken, summary = _scan(repo, *one, name="runs/worker")
    _scan(repo, name="runs/independent")
    rows = _read(broken / "findings.json")
    if channel == "kev":
        rows[0]["risk"]["kev"]["matches"][0]["date_added"] = summary["risk"]["sources"]["kev"]["date"]
    elif channel == "epss":
        rows[0]["risk"]["epss"]["max_probability"] = 0.99
    else:
        summary["risk"]["sources"]["epss"]["records"] += 1
    _write(broken / "project-0001/findings.json", rows)
    _write(broken / "findings.json", rows)
    summary["findings_sha256"] = sha256((broken / "findings.json").read_bytes()).hexdigest()
    _write(broken / "summary.json", summary)
    for service in (broken, good):
        assert fleet_sources.load_service(service, service.name, fleet_sources.Budget())[0]["status"] == "complete"
    output = root / "fleet-default"
    assert fleet.main([str(good.parent), "-o", str(output)]) == 4
    report = _read(output / "fleet.json")
    assert report["counts"]["available"] == 1
    assert report["groups"][0]["services"] == ["independent"]
    assert report["groups"][0]["epss"] is None
    assert [s["reasons"] for s in report["services"]] == [
        ["conflicting_risk_evidence"], [], ["conflicting_risk_evidence"]]
    result = _read(_check(good, kev, epss, "fleet", code=4) / "fleet.json")
    assert result["groups"][0]["services"] == ["api"]


def test_fleet_keeps_separate_feeds_and_independent_age_limits(repo):
    root = repo.parent
    old = _epss(root, age=2)
    _scan(repo, "--epss", old, "--risk-max-age-days", "1", name="runs/api")
    _scan(repo, "--epss", old, "--kev", _kev(root), name="runs/worker")
    from tests.test_ci_risk import _PRIMARY, _ALIAS
    today = _epss(root, compressed=True, rows=[(_PRIMARY, "0.66", "0.91"), (_ALIAS, "0.74", "0.94")])
    _scan(repo, "--epss", today, name="runs/new")
    output = root / "fleet-default"
    assert fleet.main([str(root / "runs"), "-o", str(output)]) == 0
    report = _read(output / "fleet.json")
    assert report["counts"]["available"] == 3 and report["counts"]["partial"] == 1
    assert report["groups"][0]["epss"] == 0.74


def test_risk_cannot_use_legacy_report_without_observation_digests(repo):
    root = repo.parent
    previous, summary = _scan(repo, "--kev", _kev(root))
    summary.pop("findings_sha256")
    for project in summary["projects"]:
        project.pop("open_risks_sha256")
    _write(previous / "summary.json", summary)
    with pytest.raises(ValueError):
        watch._load(previous)
