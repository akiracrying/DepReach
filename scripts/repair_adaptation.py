"""Bind a failed dependency-only upgrade to one independently reviewed rename."""
import re

from scripts import isolated_tests, migration, repair_diagnosis, repair_rank
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _bound(*, root, run, upgraded, recipe, rule_sha256, revision, failure, failure_sha256):
    root, run = (_root(_local(p)) for p in (root, run))
    upgraded, recipe = _local(upgraded), _local(recipe)
    _require(not root.is_relative_to(run) and not run.is_relative_to(root))
    _require(all(not p.is_relative_to(d) for d in (root, run) for p in (upgraded, recipe)))
    _require(type(revision) is str and re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", revision))
    attested = _authenticated((failure, failure_sha256))
    rule, pin = migration.load_rule(recipe, [root, run])
    _require(pin == rule_sha256)
    reader = repair_rank._Reader(repair_rank._MAX_RUN)
    summary, summary_pin = reader(run / "summary.json")
    _require(repair_diagnosis.diagnose(run)["diagnosis"] == "after_failed")
    verification, verification_pin = reader(run / "verification.json")
    proposal, proposal_pin = reader(run / "project-0001/proposal.json")
    _require(repair_rank._receipt(run, summary, lambda path: reader(path)[1]) == summary["repair_evidence"])
    action, = proposal["actions"]
    _require(action["status"] == "proposed" and action["purl"] == rule["purl"]
             and action["target_purl"] == rule["target_purl"] and verification["excluded_entries"] == 0)
    manifest = root / "requirements.txt"
    before = migration._source(manifest, proposal["before_sha256"])
    after = migration._source(upgraded, proposal["after_sha256"])
    changes = [(manifest, before, after)]
    migration._bind(root, summary, changes, rule)
    wrapper = root / rule["file"]
    raw = migration._source(wrapper, rule["sha256"])
    snapshots, excluded, _ = isolated_tests._snapshots(root, changes, (None, None), set())
    _require(not excluded and snapshots == [verification[s]["snapshot_sha256"] for s in ("before", "after")])
    identity = dict(schema="depreach.rename-failure.v1", revision=revision, diagnosis="after_failed",
                    summary_sha256=summary_pin, verification_sha256=verification_pin,
                    proposal_sha256=proposal_pin, rule_sha256=pin, source_sha256=rule["sha256"],
                    baseline_sha256=snapshots[0], failed_sha256=snapshots[1],
                    purl=rule["purl"], target_purl=rule["target_purl"])
    _require(attested == identity and migration._source(wrapper, rule["sha256"]) == raw)
    reader.confirm()
    return identity, rule, raw, changes


def eligible(**inputs):
    """Report only whether the evidence supports evaluating this rule."""
    try:
        _bound(**inputs)
        return True
    except Exception:
        return False
