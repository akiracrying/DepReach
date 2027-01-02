"""Replay authenticated local evidence without executing a project."""
from scripts import repair_adaptation_checks, repair_keyword_checks, repair_upgrade_planner as planner
from scripts.protection_checks import _authenticated
from scripts.temporary_protection import _require


def _comparison(job, options, selection, checks):
    row, args = planner._selected(job, options, selection)
    planner._suite(job)
    _require(checks["attempt_id"] == job["attempt_id"])
    bound = dict(inputs=args, **checks)
    verifier = repair_keyword_checks if row["family"] == "keyword" else repair_adaptation_checks
    _require(verifier.compare_results(**bound) == "recommend_human_review_and_fresh_rescan")
    receipt = _authenticated(checks["adapted_suite"])
    return dict(family=row["family"], original="after_failed", suite="passed", tests=checks["tests"],
                regression="passed", candidate_sha256=receipt["snapshot_sha256"], rescan="pending",
                approval="pending", risk="open", transitive="unverified"), bound


def compare(job, options, selection, checks):
    try:
        return _comparison(job, options, selection, checks)[0]
    except Exception:
        pass
    raise ValueError("Upgrade comparison withheld")


def handoff(job, options, selection, checks, rescan):
    from scripts import repair_adaptation_handoff, repair_keyword_review

    try:
        result, bound = _comparison(job, options, selection, checks)
        verify = (repair_keyword_review.owner_packet if result["family"] == "keyword"
                  else repair_adaptation_handoff.handoff)
        packet = verify(checks=bound, **rescan)
        _require(packet["adapted_sha256"] == result["candidate_sha256"])
        return dict(result, rescan="verified", merge="pending", coverage="declared_pins_only",
                    installed=packet.get("installed", "unavailable"), receipt_sha256=packet["receipt_sha256"])
    except Exception:
        pass
    raise ValueError("Upgrade handoff withheld")


def draft(**inputs):
    result = handoff(**inputs)
    view = planner.plan(inputs["job"], inputs["options"])
    _require(view["choices"])
    kind = "call rename" if result["family"] == "call" else "keyword migration"
    text = (
        f"Local review draft for revision {inputs['job']['revision']}\n"
        f"Upgrade {view['purl']} to {view['target_purl']} with a Python {kind}.\n"
        f"The dependency-only upgrade failed. Both isolated runs passed the same {result['tests']} tests "
        "and the independent regression with zero skips. The declared pins passed a fresh offline rescan.\n"
        "Transitive coverage remains unverified. Review the change and installed inventory. "
        "Risk remains open. Owner approval and merge are pending."
    )
    _require(len(text) <= 1200)
    return text


def changes(*, allow_local=False, **inputs):
    _require(allow_local is True)
    view = handoff(**inputs)
    job = inputs["job"]
    folder = planner._local(inputs["checks"]["destination"])
    tests = planner._suite(job)
    _require(all(planner._read(folder / "candidate" / name, 1 << 20) == raw for name, raw in tests.items()))
    row, args = planner._selected(job, inputs["options"], inputs["selection"])
    verified = planner._verify(row, args, folder)
    _require(verified["adapted_sha256"] == view["candidate_sha256"])
    return dict(roles=["dependency_manifest", "python_wrapper"], family=view["family"],
                edits=len(verified["edits"]), tests_retained=True, risk=view["risk"],
                transitive=view["transitive"], installed=view["installed"], approval=view["approval"])
