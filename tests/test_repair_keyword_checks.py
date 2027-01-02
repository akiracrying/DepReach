import json

import pytest

from scripts import repair_keyword_checks as api
from tests.test_fleet import offline
from tests.test_python_keyword_migrate import SOURCE
from tests.test_repair_keyword_rule import upgrade
from tests.test_repair_keyword_selection import selected


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def staged(tmp_path, selected):
    target = tmp_path / "output"
    api.preview.stage(selected, target)
    return target


def test_replay_declaration(selected, staged):
    raw = api.regression(selected, staged)
    case = json.loads(raw)
    assert case["sites"] == [dict(receiver="d", expression_sha256=api._digest(b"text"))]
    assert (case["old"], case["new"]) == ("width", "size")
    assert api.validate_case(selected, staged, raw)
    for old, new in ((b'"d"', b'"demo"'), (b'"size"', b'"height"'), (b'"width"', b'"length"')):
        assert not api.validate_case(selected, staged, raw.replace(old, new))
    for file in (selected["root"] / "app.py", staged / "candidate/app.py"):
        data = file.read_bytes()
        file.write_bytes(data.replace(b"=text", b"=None"))
        with pytest.raises(ValueError):
            api.regression(selected, staged)
        file.write_bytes(data)


@pytest.fixture
def checks(staged, selected):
    from tests.test_ci import read
    from tests.test_repair_adaptation_checks import pair

    plan = read(staged / "review.json")
    case = api.regression(selected, staged)
    args = dict(inputs=selected, destination=staged, attempt_id=selected["attempt_id"], tests=3,
                suite_sha256="a" * 64, environment_sha256="e" * 64, original_build_sha256="1" * 64,
                adapted_build_sha256="2" * 64)
    for side, snapshot in (("original", plan["evidence"]["baseline_sha256"]), ("adapted", plan["adapted_sha256"])):
        common = dict(schema="depreach.keyword-check.v1", side=side, attempt_id=args["attempt_id"],
                      revision=selected["revision"], review_sha256=api._digest((staged / "review.json").read_bytes()),
                      environment_sha256=args["environment_sha256"], snapshot_sha256=snapshot,
                      build_sha256=args[side + "_build_sha256"], status="passed", exit_code=0, skipped=0)
        args[side + "_suite"] = pair(dict(common, suite_sha256=args["suite_sha256"], tests=3))
        args[side + "_regression"] = pair(dict(common, regression_sha256=api._digest(case), tests=1))
    return args


def test_receipts(checks):
    from tests.test_repair_adaptation_checks import pair

    assert api.compare_results(**checks) == "recommend_human_review_and_fresh_rescan"
    for key in ("original_suite", "original_regression", "adapted_suite", "adapted_regression"):
        record = json.loads(checks[key][0])
        for bad in (None, pair(dict(record, skipped=1)), pair(dict(record, status="failed"))):
            with pytest.raises(ValueError):
                api.compare_results(**dict(checks, **{key: bad}))
    with pytest.raises(ValueError):
        api.compare_results(**dict(checks, adapted_build_sha256=checks["original_build_sha256"]))


@pytest.mark.parametrize("upgrade", [(SOURCE, "builtin")], indirect=True)
def test_recorded_suite(checks):
    from tests.test_repair_adaptation_checks import recorded_suite

    assert api.compare_results(**checks) == "recommend_human_review_and_fresh_rescan"
    for count, letter in ((2, "a"), (3, "f"), (2, "f")):
        with pytest.raises(ValueError):
            api.compare_results(**recorded_suite(checks, count, letter))


@pytest.fixture
def scan(tmp_path, checks):
    from datetime import datetime, timezone
    from tests.test_ci import read
    from tests.test_repair_adaptation import digest
    from tests.test_repair_adaptation_checks import pair
    from scripts import ci

    folder = checks["destination"]
    plan = read(folder / "review.json")
    db, metadata = tmp_path / "db.json", tmp_path / "releases.json"
    report = tmp_path / "fresh"
    version = read(checks["inputs"]["run"] / "summary.json")["python_version"]
    assert ci.main([str(folder / "candidate"), "--offline", "--advisories", str(db), "--releases", str(metadata),
                    "--python-version", version, "--fail-on", "any", "-o", str(report)]) == 0
    receipt, pin = pair(dict(schema="depreach.keyword-rescan.v1", attempt_id=checks["attempt_id"], run_id="scan-1",
                             scanned_on=datetime.now(timezone.utc).date().isoformat(), installed_sha256=None,
                             review_sha256=digest(folder / "review.json"), snapshot_sha256=plan["adapted_sha256"],
                             build_sha256=checks["adapted_build_sha256"], environment_sha256=checks["environment_sha256"],
                             summary_sha256=digest(report / "summary.json")))
    return dict(checks=checks, report=report, advisories=db, releases=metadata, run_id="scan-1",
                receipt=receipt, receipt_sha256=pin)


def test_installed_when_attested(scan):
    from tests.test_repair_adaptation_checks import pair

    assert api.eligible(**scan)
    host = json.loads(scan["receipt"])
    for extra in ([], ["pkg:pypi/demo@1.2.0"]):
        installed = pair(dict(schema="depreach.keyword-installed.v1", run_id="scan-1",
                              build_sha256=host["build_sha256"], snapshot_sha256=host["snapshot_sha256"],
                              packages=["pkg:pypi/demo@1.3.0", *extra]))
        receipt, pin = pair(dict(host, installed_sha256=installed[1]))
        inputs = dict(scan, receipt=receipt, receipt_sha256=pin)
        assert not api.eligible(**inputs)
        assert api.eligible(**inputs, installed=installed) is (not extra)


def test_no_contradictory_scan(scan):
    from tests.test_ci import read, write
    from tests.test_repair_adaptation import digest
    from tests.test_repair_adaptation_checks import pair

    path = scan["report"] / "summary.json"
    write(path, dict(read(path), verification="failed"))
    raw, pin = pair(dict(json.loads(scan["receipt"]), summary_sha256=digest(path)))
    assert not api.eligible(**dict(scan, receipt=raw, receipt_sha256=pin))
