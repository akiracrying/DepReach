"""Bind a failed dependency-only upgrade to one independently reviewed rename."""
import re

from scripts import isolated_tests, migration, repair_diagnosis, repair_rank
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _bound(*, root, run, upgraded, recipe, rule_sha256, revision, failure, failure_sha256):
    return _checked_failure(None, root=root, run=run, upgraded=upgraded, recipe=recipe, rule_sha256=rule_sha256,
                            revision=revision, failure=failure, failure_sha256=failure_sha256)


def _checked_failure(keyword_ids, /, *, root, run, upgraded, recipe, rule_sha256, revision, failure, failure_sha256):
    root, run = (_root(_local(p)) for p in (root, run))
    upgraded, recipe = _local(upgraded), _local(recipe)
    _require(not root.is_relative_to(run) and not run.is_relative_to(root))
    _require(all(not p.is_relative_to(d) for d in (root, run) for p in (upgraded, recipe)))
    _require(type(revision) is str and revision.strip("0") and re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", revision))
    attested = _authenticated((failure, failure_sha256))
    if keyword_ids is None:
        rule, pin = migration.load_rule(recipe, [root, run])
        _require(pin == rule_sha256)
    else:
        from scripts import repair_keyword_rule
        pin = rule_sha256
        rule = repair_keyword_rule.external(recipe, pin, [root, run])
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
    if keyword_ids is not None:
        identity.update(schema="depreach.keyword-failure.v1", **keyword_ids)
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


def _plan(inputs, candidate=None):
    from scripts.python_migrate import rename_calls

    identity, rule, raw, changes = _bound(**inputs)
    updated, edits = rename_calls(raw, **{k: rule[k] for k in ("module", "old", "new", "wrapper")})
    _require(len(edits) == 1 and updated != raw)
    wrapper = changes[0][0].parent / rule["file"]
    snapshots, excluded, _ = isolated_tests._snapshots(
        wrapper.parent, changes + [(wrapper, raw, updated)], (None, candidate), set())
    _require(not excluded and snapshots[0] == identity["baseline_sha256"])
    review = dict(schema="depreach.rename-preview.v1", failure_sha256=inputs["failure_sha256"],
                  adapted_sha256=snapshots[1], wrapper_sha256=_digest(updated),
                  regression_sha256=_digest(migration.regression_case(rule)), edits=edits,
                  file=rule["file"], status="requires_isolated_checks", evidence=identity)
    return review, raw, updated


def _payload(review):
    import json
    return (json.dumps(review, sort_keys=True) + "\n").encode()


def _verify(folder, inputs):
    review, raw, updated = _plan(inputs)
    _require({p.name for p in folder.iterdir()} == {"candidate", "review.json"})
    _require(_read(folder / "review.json", 16384) == _payload(review))
    candidate = _root(folder / "candidate")
    snapshots, excluded, _ = isolated_tests._snapshots(
        candidate, [(candidate / review["file"], updated, raw)], (None, None), set())
    _require(not excluded and snapshots == [review["adapted_sha256"], review["evidence"]["failed_sha256"]])
    return review


def export(*, destination, **inputs):
    """Stage a separate project and exact edit record without running either snapshot."""
    import os
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from scripts.temporary_protection_demo import _publish

    try:
        target = _local(destination)
        parent = _root(target.parent)
        _require(not os.path.lexists(target))
        for key in ("root", "run"):
            _require(not parent.resolve().is_relative_to(_root(_local(inputs[key])).resolve()))
        with TemporaryDirectory(prefix=".adapt-", dir=parent) as work:
            folder = Path(work) / "export"
            folder.mkdir(mode=0o700)
            review, _, _ = _plan(inputs, folder / "candidate")
            with (folder / "review.json").open("xb") as stream:
                stream.write(_payload(review))
            _require(_verify(folder, inputs) == review)
            _publish(folder, target)
            return review
    except Exception:
        pass
    raise ValueError("Adaptation withheld")


def main(argv=None):
    import argparse
    import sys

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            self.exit(2, "Invalid adaptation arguments.\n")

    parser = Parser(prog="python -m scripts.repair_adaptation", description=__doc__, allow_abbrev=False)
    for key in ("root", "run", "upgraded", "recipe", "rule-sha256", "revision", "failure", "failure-sha256",
                "destination"):
        parser.add_argument("--" + key, required=True, action="append")
    options = vars(parser.parse_args(argv))
    if any(len(values) != 1 for values in options.values()):
        parser.error("Repeated option")
    inputs = {key: values[0] for key, values in options.items()}
    try:
        path = _local(inputs["failure"])
        for key in ("root", "run"):
            _require(not path.resolve().is_relative_to(_root(_local(inputs[key])).resolve()))
        inputs["failure"] = _read(path, 8192)
        export(**inputs)
    except Exception:
        print("Adaptation withheld.", file=sys.stderr)
        return 1
    print("Candidate staged for isolated checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
