"""Exercise CI and watch with entirely synthetic, local OSV, KEV and EPSS data."""
import base64
import gzip
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from scripts import ci, watch
from scripts.ci_diff import fingerprint


_PRIMARY = "CVE-2025-999998"
_ALIAS = "CVE-2025-999999"
_OTHER = "CVE-2025-999997"
_MODEL = "v2025.03.14"
_PRIVATE = "fixture-description-not-for-export"
_SCORES = [(_PRIMARY, "0.12000", "0.42000"), (_ALIAS, "0.61000", "0.95000")]


def _read(path):
    return json.loads(path.read_bytes())


def _write(path, data):
    path.write_bytes((json.dumps(data, indent=2) + "\n").encode())
    return path


def _day(age=0):
    return datetime.now(timezone.utc).date() - timedelta(days=age)


def _kev(folder, *, age=0, cve=_ALIAS):
    issued = _day(age)
    entry = {"cveID": cve, "dateAdded": (issued - timedelta(days=2)).isoformat(),
             "vendorProject": "Demo", "product": "Demo", "vulnerabilityName": "Synthetic",
             "shortDescription": _PRIVATE, "requiredAction": "Update",
             "dueDate": (issued + timedelta(days=20)).isoformat()}
    return _write(folder / "kev.json", {"catalogVersion": issued.strftime("%Y.%m.%d"),
                                        "dateReleased": f"{issued}T00:00:00.000Z",
                                        "count": 1, "vulnerabilities": [entry]})


def _epss(folder, *, age=0, rows=_SCORES, compressed=False):
    csv = f"#model_version:{_MODEL},score_date:{_day(age)}T00:00:00+0000\ncve,epss,percentile\n"
    raw = (csv + "".join(",".join(row) + "\n" for row in rows)).encode()
    path = folder / ("scores.csv.gz" if compressed else "scores.csv")
    path.write_bytes(gzip.compress(raw, mtime=0) if compressed else raw)
    return path


def _dist(name, version):
    digest = hashlib.sha512(f"{name}-{version}".encode()).digest()
    return {"tarball": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
            "integrity": "sha512-" + base64.b64encode(digest).decode()}


def _installed(name, version):
    dist = _dist(name, version)
    return {"version": version, "resolved": dist["tarball"], "integrity": dist["integrity"]}


def _project(root, *, version="1.0.0", nested=False, wrapper="2.0.0"):
    root.mkdir(exist_ok=True)
    package = {"name": "app", "dependencies": {"demo": "^1", "wrapper": "^2"}}
    packages = {"": package, "node_modules/demo": _installed("demo", version),
                "node_modules/wrapper": {**_installed("wrapper", wrapper), "dependencies": {"demo": "^1"}}}
    if nested:
        packages["node_modules/wrapper/node_modules/demo"] = _installed("demo", version)
    _write(root / "package.json", package)
    _write(root / "package-lock.json", {"lockfileVersion": 3, "packages": packages})


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Risk signal integration cannot invoke a provider network or execute the project")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)
    root = tmp_path / "source"
    _project(root)
    # OSV sorts CVE identifiers. The only KEV listing is the second CVE,
    # which must remain an alias in each report and each installation delta.
    _write(tmp_path / "osv.json", [{"id": "TEST-001", "aliases": [_ALIAS, _PRIMARY],
        "database_specific": {"severity": "LOW"}, "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}]}]}])
    _write(tmp_path / "releases.json", [{"name": "demo", "version": "1.1.0", "dist": _dist("demo", "1.1.0")}])
    return root


def _scan(repo, *flags, name="report", expect=0):
    out = repo.parent / name
    status = ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "osv.json"),
                      "--npm-releases", str(repo.parent / "releases.json"), "-o", str(out), *map(str, flags)])
    summary = _read(out / "summary.json")
    assert status == summary["exit_code"] == expect, summary
    return out, summary


def _watch(previous, name, *flags, expect=0):
    out = previous.parent / name
    status = watch.main([str(previous), "--offline", "--advisories", str(previous.parent / "osv.json"),
                         "-o", str(out), *map(str, flags)])
    watch_report = _read(out / "watch.json")
    assert status == watch_report["exit_code"] == expect, watch_report
    return out, watch_report


def _finding(out):
    row, = _read(out / "findings.json")
    assert _read(out / "project-0001/findings.json") == [row]
    digest = hashlib.sha256((out / "findings.json").read_bytes()).hexdigest()
    assert digest == _read(out / "summary.json")["findings_sha256"]
    assert row["fingerprint"] == fingerprint(row)
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = _read(out / "results.sarif")["runs"][0]["results"]
    assert "codeFlows" not in item and item["partialFingerprints"]["depreachFinding/v1"] == row["fingerprint"]
    assert item["properties"].get("risk") == row.get("risk")
    risk, = _read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["mitigation_status"] == "none"
    return row


def test_kev_alias_policy_blocks_apply_independently_of_severity(repo):
    lock = repo / "package-lock.json"
    original = lock.read_bytes()
    baseline, summary = _scan(repo, name="baseline")
    plain = _finding(baseline)
    assert "risk" not in summary and "risk" not in plain
    assert plain["cve"] == _PRIMARY and _ALIAS in plain["aliases"]
    assert _read(baseline / "project-0001/proposal.json")["status"] == "proposed"

    kev, epss = _kev(repo.parent), _epss(repo.parent)
    flags = ["--kev", kev, "--epss", epss, "--apply", "--fail-on", "high"]
    blocked, summary = _scan(repo, *flags, "--fail-on-kev", name="blocked", expect=1)
    assert summary["status"] == "policy_failed" and not summary["policy"]["triggered"]
    assert lock.read_bytes() == original and summary["applied"] == []
    signals = summary["risk"]
    assert signals["max_age_days"] == 14 and signals["coverage"] == "complete_for_findings"
    assert signals["fail_on_kev"] is True and signals["triggered"] is True
    assert signals["kev_findings"] == signals["epss_findings"] == 1 and signals["unmapped_findings"] == 0
    assert set(signals["sources"]) == {"kev", "epss"}
    for key, path, version, records in (("kev", kev, _read(kev)["catalogVersion"], 1), ("epss", epss, _MODEL, 2)):
        source = signals["sources"][key]
        assert source["source"] == key and source["transport"] == "local"
        assert source["date"] == _read(kev)["dateReleased"][:10]
        assert source["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert source["version"] == version and source["records"] == records
        assert source["age_days"] == 0 and source["stale"] is False
    row = _finding(blocked)
    assert {key: value for key, value in row.items() if key != "risk"} == plain
    added = _read(kev)["vulnerabilities"][0]["dateAdded"]
    assert row["risk"]["cves"] == [_PRIMARY, _ALIAS]
    assert row["risk"]["kev"] == {"status": "listed", "matches": [{"cve": _ALIAS, "date_added": added}]}
    assert row["risk"]["epss"] == {"status": "scored", "cve": _ALIAS, "scored": 2,
                                   "max_probability": 0.61, "percentile": 0.95}
    assert all(_PRIVATE.encode() not in p.read_bytes() for p in blocked.rglob("*") if p.is_file())

    applied, summary = _scan(repo, *flags, name="applied")
    assert summary["risk"]["triggered"] is False and summary["risk"]["fail_on_kev"] is False
    assert summary["applied"] == ["package-lock.json"]
    assert _read(lock)["packages"]["node_modules/demo"]["version"] == "1.1.0"
    assert _finding(applied) == row


@pytest.mark.parametrize("aliases", [[_ALIAS.lower()], [_ALIAS.lower(), _ALIAS]])
def test_only_cve_identities_are_matched_and_canonicalized(repo, aliases):
    db = repo.parent / "osv.json"
    record, = _read(db)
    record.update(aliases=[*aliases, "GHSA-" + _PRIMARY], details=_PRIMARY)
    _write(db, [record])
    out, summary = _scan(repo, "--kev", _kev(repo.parent, cve=_PRIMARY), "--fail-on-kev",
                         "--epss", _epss(repo.parent), "--require-complete")
    row = _finding(out)
    assert row["risk"]["cves"] == [_ALIAS]
    assert row["risk"]["epss"]["scored"] == 1
    assert row["risk"]["kev"]["status"] == "not_listed"
    assert summary["risk"]["triggered"] is False


def test_epss_only_cannot_trigger_kev_and_keeps_percentile_attached_to_the_selected_cve(repo):
    scores = [(_ALIAS, "0.61000", "0.95000"), (_PRIMARY, "0.61000", "0.93000")]
    out, summary = _scan(repo, "--epss", _epss(repo.parent, rows=scores), "--require-complete")
    assert set(summary["risk"]["sources"]) == {"epss"}
    assert summary["risk"]["triggered"] is False and summary["risk"]["kev_findings"] == 0
    risk = _finding(out)["risk"]
    assert risk["kev"] == {"status": "not_checked", "matches": []}
    score = risk["epss"]
    assert score["max_probability"] == 0.61 and score["scored"] == 2
    assert score["percentile"] == {_ALIAS: 0.95, _PRIMARY: 0.93}[score["cve"]]


@pytest.mark.parametrize(("scenario", "expected"), [("unchanged", 0), ("added_copy", 1), ("new", 1),
                                                     ("new_other", 0), ("removed_copy", 0)])
def test_new_only_needs_a_new_kev_finding_or_new_kev_instance(repo, scenario, expected):
    base = repo.parent / "base"
    _project(base, version="1.1.0" if scenario == "new" else "1.0.0", nested=scenario == "removed_copy")
    _project(repo, nested=scenario == "added_copy", wrapper="2.1.0" if scenario == "new_other" else "2.0.0")
    if scenario == "new_other":
        db = repo.parent / "osv.json"
        _write(db, [*_read(db), {"id": _OTHER, "affected": [
            {"package": {"name": "wrapper", "ecosystem": "npm"}, "versions": ["2.1.0"]}]}])
    out, summary = _scan(repo, "--kev", _kev(repo.parent), "--fail-on-kev", "--new-only",
                         "--base-root", base, expect=expected)
    diff = _read(out / "diff.json")
    assert diff["comparable"] and not diff["uncertain"]
    assert len(diff["added_instances"]) == int(scenario == "added_copy")
    assert len(diff["removed_instances"]) == int(scenario == "removed_copy")
    assert len(diff["new"]) == int(scenario in ("new", "new_other"))
    assert summary["risk"]["triggered"] is bool(expected)
    assert not summary["policy"]["triggered"] and summary["risk"]["kev_findings"] == 1
    assert set(summary["risk"]["sources"]) == {"kev"}
    row = next(item for item in _read(out / "findings.json") if item["cve"] == _PRIMARY)
    assert row["risk"]["epss"]["status"] == "not_checked"


@pytest.mark.parametrize(("flags", "expected", "stale"), [
    ([], 0, True), (["--fail-on-kev"], 3, True), (["--require-complete"], 3, True),
    (["--risk-max-age-days", "15", "--fail-on-kev"], 1, False),
])
def test_stale_kev_abstains_when_the_signal_is_required(repo, flags, expected, stale):
    kev = _kev(repo.parent, age=15)
    out, summary = _scan(repo, "--kev", kev, *flags, expect=expected)
    source = summary["risk"]["sources"]["kev"]
    assert source["age_days"] == 15 and source["stale"] is stale
    assert summary["findings"] == 1 and _finding(out)["cve"] == _PRIMARY


def test_stale_negative_is_insufficient_for_kev_policy_and_apply(repo):
    lock = repo / "package-lock.json"
    original = lock.read_bytes()
    _, summary = _scan(repo, "--kev", _kev(repo.parent, age=15, cve=_OTHER),
                       "--fail-on-kev", "--apply", expect=3)
    assert summary["risk"]["kev_findings"] == 0 and not summary["risk"]["triggered"]
    assert summary["status"] == "incomplete" and not summary["applied"] and lock.read_bytes() == original


@pytest.mark.parametrize("scenario", ["no_cve", "no_score", "one_score", "stale_score", "not_listed", "complete"])
def test_strict_coverage_checks_every_requested_signal_and_alias(repo, scenario):
    if scenario == "no_cve":
        db = repo.parent / "osv.json"
        record, = _read(db)
        _write(db, [{**record, "aliases": []}])
    if scenario == "no_score":
        rows = [(_OTHER, "0.12000", "0.41000")]
    elif scenario == "one_score":
        rows = _SCORES[:1]
    else:
        rows = _SCORES
    kev = _kev(repo.parent, cve=_OTHER if scenario == "not_listed" else _ALIAS)
    epss = _epss(repo.parent, rows=rows, age=15 if scenario == "stale_score" else 0)
    expected = 0 if scenario in ("complete", "not_listed") else 3
    out, summary = _scan(repo, "--require-complete", "--kev", kev, "--epss", epss, expect=expected)
    assert summary["projects"][0]["completeness"] == "complete"
    assert summary["risk"]["coverage"] == ("partial" if expected else "complete_for_findings")
    assert summary["risk"]["missing_scores"] == {"no_score": 2, "one_score": 1}.get(scenario, 0)
    row = _finding(out)
    if scenario == "no_cve":
        assert summary["risk"]["unmapped_findings"] == 1 and row["risk"]["cves"] == []
        assert row["risk"]["kev"]["status"] == row["risk"]["epss"]["status"] == "unknown"
    elif scenario == "no_score":
        assert row["risk"]["epss"]["status"] == "unknown" and row["risk"]["epss"]["max_probability"] is None
    elif scenario == "one_score":
        assert row["risk"]["epss"]["scored"] == 1 and row["risk"]["epss"]["cve"] == _PRIMARY
    elif scenario == "not_listed":
        assert row["risk"]["kev"] == {"status": "not_listed", "matches": []}


@pytest.mark.parametrize("kind", ["kev", "epss"])
@pytest.mark.parametrize("future", [True, False])
def test_invalid_signals_stop_before_provider_access_in_ci_and_watch(repo, kind, future, monkeypatch):
    previous, _ = _scan(repo, name="previous")

    def forbidden(*args, **kwargs):
        pytest.fail("advisory source was opened before signal validation")

    monkeypatch.setattr(ci, "Advisories", forbidden)
    monkeypatch.setattr(watch, "Advisories", forbidden)
    path = (_kev if kind == "kev" else _epss)(repo.parent, age=-1 if future else 0)
    if not future:
        path.write_bytes(b"malformed secret-input")
    _, summary = _scan(repo, "--" + kind, path, expect=4)
    assert summary["errors"][0]["stage"] == "risk" and not summary["applied"]
    _, state = _watch(previous, "recheck", "--" + kind, path, expect=4)
    assert state["error"]["stage"] == "risk" and not state["events"]
    assert "secret-input" not in json.dumps([summary, state])


def test_watch_recomputes_fresh_signals_without_changing_or_closing_a_finding(repo):
    previous, initial = _scan(repo, "--kev", _kev(repo.parent), "--epss", _epss(repo.parent),
                              "--fail-on-kev", name="previous", expect=1)
    old = _finding(previous)
    parent = repo.parent
    repo.rename(parent / "removed-checkout")
    kev = _kev(parent, cve=_OTHER)
    epss = _epss(parent, rows=[(_PRIMARY, "0.91000", "0.99000"), _SCORES[1]], compressed=True)
    options = ["--kev", kev, "--epss", epss, "--risk-max-age-days", "0"]
    current, _ = _watch(previous, "recheck", *options)
    repeated, state = _watch(current, "repeated", *options)
    assert state["events"] == []
    for output in (current, repeated):
        summary = _read(output / "summary.json")
        risk = summary["risk"]
        assert summary["inventory_reused"] and not summary["applied"]
        assert not risk["fail_on_kev"] and not risk["triggered"] and not risk["kev_findings"]
        assert risk["sources"]["kev"]["sha256"] != initial["risk"]["sources"]["kev"]["sha256"]
        assert risk["sources"]["epss"]["sha256"] == hashlib.sha256(epss.read_bytes()).hexdigest()
        row = _finding(output)
        for key in ("fingerprint", "cve", "aliases", "reachability", "severity", "component_refs"):
            assert row[key] == old[key]
        assert row["risk"]["kev"]["status"] == "not_listed"
        assert row["risk"]["epss"]["cve"] == _PRIMARY and row["risk"]["epss"]["max_probability"] == 0.91
        assert not _read(output / "diff.json")["resolved"]
    assert _finding(previous) == old
    plain, _ = _watch(repeated, "plain")
    assert "risk" not in _read(plain / "summary.json") and "risk" not in _finding(plain)


@pytest.mark.parametrize("flags", [["--fail-on-kev"], ["--risk-max-age-days", "-1"],
                                    ["--risk-max-age-days", "3651"]])
def test_invalid_policy_arguments_are_usage_errors(repo, flags):
    with pytest.raises(SystemExit) as exc:
        ci.main([str(repo), "--offline", "-o", str(repo.parent / "unused"), *flags])
    assert exc.value.code == 2


@pytest.mark.parametrize("command", [ci, watch])
@pytest.mark.parametrize("flag", ["--fetch-kev", "--fetch-epss"])
def test_offline_never_falls_back_to_downloads(repo, command, flag):
    out = repo.parent / "unused"
    with pytest.raises(SystemExit) as exc:
        command.main([str(repo), "--offline", "-o", str(out), flag])
    assert exc.value.code == 2 and not out.exists()
