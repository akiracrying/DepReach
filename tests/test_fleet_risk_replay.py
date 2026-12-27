"""Replay protected snapshots for each service before ranking fleet findings."""
import gzip

import pytest

from scripts import fleet, watch
from tests.test_ci import read, write
from tests.test_ci_risk import _OTHER, _PRIVATE, _epss, _kev
from tests.test_fleet import _ci, _digest, _record, _snapshot, offline, reports


pytestmark = pytest.mark.usefixtures("offline")


def _flags(files, prefix=""):
    return [arg for channel, path in files.items() for arg in ("--" + prefix + channel, str(path))]


def _view(reports, files, capsys, *, name="view", expected=0, strict=False):
    dest = reports.parent / name
    before = _snapshot(reports)
    capsys.readouterr()
    options = ["--require-complete"] if strict else []
    assert fleet.main([str(reports), "-o", str(dest), *_flags(files, "verify-"), *options]) == expected
    assert _snapshot(reports) == before
    report = read(dest / "fleet.json")
    assert report["exit_code"] == expected
    html = (dest / "index.html").read_text(encoding="utf-8")
    markdown = (dest / "summary.md").read_text(encoding="utf-8")
    verified = sum("verified_risk_sha256" in service for service in report["services"])
    names = " and ".join(key.upper() for key in files)
    assert html.count("evidence from the original snapshots") == verified
    assert ("Services with original risk evidence reproduced" in markdown) == bool(verified)
    if verified:
        assert html.count(f"Reproduced {names} evidence") == verified
        assert f"risk evidence reproduced · {verified}" in markdown
    text = "".join(capsys.readouterr()) + "".join(
        (dest / file).read_text(encoding="utf-8") for file in ("index.html", "summary.md", "fleet.json"))
    assert not any(token in text for token in (_PRIVATE, "private-", reports.parent.name))
    return report, {service["name"]: service for service in report["services"]}


@pytest.mark.parametrize("kind", ["kev", "epss", "both", "gzip", "stale"])
def test_verified_sources_are_scoped_to_each_service(reports, capsys, kind):
    age = 16 if kind == "stale" else 0
    files = {}
    if kind != "epss":
        files["kev"] = _kev(reports.parent, age=age)
    if kind != "kev":
        files["epss"] = _epss(reports.parent, age=age, compressed=kind == "gzip")
    _ci(reports / "api", [_record()], flags=_flags(files), nested=True)
    _ci(reports / "empty", [], flags=_flags(files))
    verified, services = _view(reports, files, capsys, expected=3 if kind == "stale" else 0, strict=True)
    assert verified["counts"]["available"] == 2 and verified["counts"]["findings"] == 1
    assert services["empty"]["findings"] == 0
    for service in services.values():
        assert service["verified_risk_sha256"] == {key: _digest(path) for key, path in files.items()}
        assert ("risk_coverage_partial" in service["reasons"]) == (kind == "stale")
    group, = verified["groups"]
    assert group["kev"] == ("kev" in files)
    assert group["epss"] == (0.61 if "epss" in files else None)
    assert group["occurrences"][0]["instances"] == 2
    default, services = _view(reports, {}, capsys, name="default")
    assert all("verified_risk_sha256" not in service for service in services.values())
    assert default["groups"] == verified["groups"]


def test_watch_service_does_not_promote_pending_history_to_verified_risk(reports, capsys):
    files = {"kev": _kev(reports.parent), "epss": _epss(reports.parent)}
    before = _ci(reports / "api", [_record()], flags=_flags(files))
    current = write(reports.parent / "empty.json", [])
    output = reports / "rechecked"
    assert watch.main([str(before), "--offline", "--advisories", str(current), "-o", str(output),
                       *_flags(files, "previous-"), *_flags(files)]) == 0
    report, services = _view(reports, files, capsys)
    assert services["rechecked"]["verified_risk_sha256"] == services["api"]["verified_risk_sha256"]
    assert services["rechecked"]["source"] == "watch" and services["rechecked"]["unconfirmed"] == 1
    group, = report["groups"]
    rows = {row["service"]: row for row in group["occurrences"]}
    assert rows["api"]["kev"] and rows["api"]["epss"] == 0.61
    assert rows["rechecked"]["state"] == "unconfirmed"
    assert not rows["rechecked"]["kev"] and rows["rechecked"]["epss"] is None


@pytest.mark.parametrize("case", ["missing_kev", "extra_epss", "unrecorded", "gzip_header", "new_kev",
                                  "changed_score", "changed_listing", "stale", "coverage", "cves", "records"])
def test_invalid_service_cannot_inflate_or_remove_sibling_evidence(reports, capsys, case):
    files = {"kev": _kev(reports.parent), "epss": _epss(reports.parent, compressed=True)}
    recorded = dict(files)
    if case == "missing_kev":
        del files["kev"]
    elif case == "extra_epss":
        del recorded["epss"]
    elif case == "unrecorded":
        recorded.clear()
    elif case == "gzip_header":
        original = files["epss"].read_bytes()
        recorded["epss"] = reports.parent / "private-history.csv.gz"
        recorded["epss"].write_bytes(gzip.compress(gzip.decompress(original), mtime=1))
    elif case == "new_kev":
        old = reports.parent / "private-old"
        old.mkdir()
        recorded["kev"] = _kev(old, cve=_OTHER)
    bad = _ci(reports / "bad", [_record("CRITICAL")], flags=_flags(recorded))
    _ci(reports / "good", [_record("LOW")], flags=_flags(files))
    summary = read(bad / "summary.json")
    row, = read(bad / "findings.json")
    if case == "changed_score":
        row["risk"]["epss"].update(max_probability=0.99, percentile=1.0)
    elif case == "changed_listing":
        row["risk"]["kev"].update(status="not_listed", matches=[])
        summary["risk"]["kev_findings"] = 0
    elif case == "stale":
        summary["risk"]["sources"]["epss"]["stale"] = True
    elif case == "coverage":
        summary["risk"]["coverage"] = "partial"
    elif case == "cves":
        row["risk"]["cves"] = [_OTHER]
    elif case == "records":
        summary["risk"]["sources"]["epss"]["records"] += 1
    for name in ("findings.json", "project-0001/findings.json"):
        write(bad / name, [row])
    summary["findings_sha256"] = _digest(bad / "findings.json")
    write(bad / "summary.json", summary)

    check = {} if case in ("stale", "coverage", "cves") else files
    report, services = _view(reports, check, capsys, expected=4)
    assert services["bad"]["reasons"] == ["invalid_service_report"]
    assert "verified_risk_sha256" not in services["bad"]
    assert services["good"]["status"] == "complete"
    if check:
        assert services["good"]["verified_risk_sha256"] == {key: _digest(path) for key, path in check.items()}
    assert report["counts"]["available"] == report["counts"]["unavailable"] == 1
    group, = report["groups"]
    assert group["services"] == ["good"] and group["severity"] == "LOW"
    assert group["epss"] == 0.61 and group["kev"] == ("kev" in files)


@pytest.mark.parametrize("case", ["missing", "malformed", "inside"])
def test_invalid_external_snapshot_never_discloses_its_contents(reports, capsys, case):
    kev = _kev(reports.parent)
    folder = _ci(reports / "api", [_record()], flags=["--kev", str(kev)])
    path = (folder if case == "inside" else reports.parent) / "private-snapshot"
    if case == "inside":
        path.write_bytes(kev.read_bytes())
    elif case == "malformed":
        path.write_bytes(b"private-input")
    dest = reports.parent / "blocked"
    capsys.readouterr()
    assert fleet.main([str(reports), "-o", str(dest), "--verify-kev", str(path)]) == 4
    text = "".join(capsys.readouterr()) + "".join(
        file.read_text(encoding="utf-8") for file in dest.rglob("*") if file.is_file())
    assert "private-" not in text and _PRIVATE not in text
    assert "verified_risk_sha256" not in text


@pytest.mark.parametrize("flag", ["--verify-kev", "--verify-epss"])
def test_duplicate_snapshot_flags_are_usage_errors(reports, flag):
    dest = reports.parent / "out"
    with pytest.raises(SystemExit) as exc:
        fleet.main([str(reports), "-o", str(dest), flag, "one", flag, "two"])
    assert exc.value.code == 2 and not dest.exists()
