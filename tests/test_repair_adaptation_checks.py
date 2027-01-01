"""Simulated authenticated runner records over real disposable snapshot bytes."""
import json

import pytest

from scripts import repair_adaptation, repair_adaptation_checks as api
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, digest, failed


pytestmark = pytest.mark.usefixtures("offline")


def pair(fields):
    raw = json.dumps(fields).encode()
    return raw, api._digest(raw)


@pytest.fixture
def results(failed, tmp_path):
    destination = tmp_path / "output"
    review = repair_adaptation.export(destination=destination, **failed)
    args = dict(inputs=failed, destination=destination, attempt_id="trial-1", environment_sha256="e" * 64,
                suite_sha256="f" * 64, tests=2, original_build_sha256="1" * 64, adapted_build_sha256="2" * 64)
    for side, identity in (("original", review["evidence"]["baseline_sha256"]), ("adapted", review["adapted_sha256"])):
        shared = dict(schema="depreach.rename-check.v1", attempt_id="trial-1", side=side,
                      revision=failed["revision"], review_sha256=digest(destination / "review.json"),
                      environment_sha256=args["environment_sha256"], snapshot_sha256=identity,
                      build_sha256=args[side + "_build_sha256"], status="passed", exit_code=0, skipped=0)
        args[side + "_suite"] = pair(dict(shared, suite_sha256=args["suite_sha256"], tests=2))
        args[side + "_regression"] = pair(dict(shared, regression_sha256=review["regression_sha256"], tests=1))
    return args


def refuse(args):
    with pytest.raises(ValueError, match="^Adaptation review withheld$") as exc:
        api.compare_results(**args)
    assert exc.value.__context__ is None


def test_recommendation_only(results, tmp_path):
    before = snapshot(tmp_path)
    assert api.compare_results(**results) == "recommend_human_review_and_fresh_rescan"
    refuse(dict(results, adapted_suite=results["original_suite"]))
    refuse(dict(results, adapted_build_sha256=results["original_build_sha256"]))
    refuse(dict(results, attempt_id="different"))
    assert snapshot(tmp_path) == before


def test_even_repinned_records_must_match(results):
    for name in ("original_suite", "original_regression", "adapted_suite", "adapted_regression"):
        raw, pin = results[name]
        refuse(dict(results, **{name: None}))
        refuse(dict(results, **{name: (raw + b" ", pin)}))
        record = json.loads(raw)
        key = "suite_sha256" if name.endswith("_suite") else "regression_sha256"
        for field, value in ((key, "b" * 64), ("skipped", 1), ("exit_code", False), ("status", "failed"),
                             ("review_sha256", "0" * 64), ("snapshot_sha256", "0" * 64),
                             ("build_sha256", "c" * 64), ("tests", True), ("command", "private")):
            refuse(dict(results, **{name: pair(dict(record, **{field: value}))}))


def test_changed_candidate_or_suite(results):
    folder = results["destination"]
    for path in (folder / "review.json", folder / "candidate/app.py", folder / "candidate/test_app.py",
                 folder / "candidate/requirements.txt", results["inputs"]["root"] / "test_app.py"):
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        refuse(results)
        path.write_bytes(raw)
    (folder / "candidate/extra.py").write_bytes(b"pass")
    refuse(results)


def test_placeholder_revision_even_with_matching_receipt(failed):
    from tests.test_repair_adaptation import attest

    for size in (40, 64):
        revision = "0" * size
        assert not repair_adaptation.eligible(**attest(dict(failed, revision=revision), revision=revision))


def test_consistent_but_unusable_host_identities(results):
    regression = json.loads(results["original_regression"][0])["regression_sha256"]

    def repin(**changes):
        args = dict(results, **changes)
        for side in ("original", "adapted"):
            for kind in ("suite", "regression"):
                key = side + "_" + kind
                row = json.loads(results[key][0])
                row.update(environment_sha256=args["environment_sha256"], build_sha256=args[side + "_build_sha256"])
                if kind == "suite":
                    row.update(suite_sha256=args["suite_sha256"], tests=args["tests"])
                args[key] = pair(row)
        return args

    assert api.compare_results(**repin(tests=1)) == "recommend_human_review_and_fresh_rescan"
    refuse(repin(tests=1, suite_sha256=regression))
    for name in ("environment_sha256", "suite_sha256", "original_build_sha256", "adapted_build_sha256"):
        refuse(repin(**{name: "0" * 64}))


def recorded_suite(results, count, letter):
    args = dict(results, tests=count, suite_sha256=letter * 64)
    for side in ("original_suite", "adapted_suite"):
        args[side] = pair(dict(json.loads(results[side][0]), tests=count, suite_sha256=letter * 64))
    return args


@pytest.mark.parametrize("failed", [(SOURCE, "builtin")],
                         indirect=True)
def test_recorded_baseline(results):
    assert api.compare_results(**recorded_suite(results, 3, "a")) == "recommend_human_review_and_fresh_rescan"
    for count, letter in ((2, "a"), (3, "f"), (2, "f")):
        refuse(recorded_suite(results, count, letter))


@pytest.mark.parametrize("failed", [(SOURCE, "builtin")], indirect=True)
def test_incomplete_recorded_suite(results):
    from tests.test_ci import read, write

    path = results["inputs"]["run"] / "verification.json"
    initial = path.read_bytes()
    for key in ("tests", "suite_sha256"):
        record = read(path)
        del record["before"][key]
        write(path, record)
        refuse(recorded_suite(results, 3, "a"))
        path.write_bytes(initial)
