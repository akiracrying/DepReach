"""Read-only owner review for one verified forward byte limit."""
import argparse
import json
import re
import sys

from scripts import protection_checks as checks
from scripts import protection_evidence as evidence
from scripts.discovery import check_path
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require, _rule


_RESULTS = ("before_suite", "before_regression", "after_suite", "after_regression")


def owner_packet(root, **inputs):
    """Use the same trusted host arguments as protection_checks.compare_results.

    Keep all evidence immutable. The result is a summary for a human, never
    an approval or a substitute for the independently authenticated inputs.
    """
    try:
        root = _local(root)
        for key in ("rule_path", "risk_scope", "risk_report", "candidate_dir"):
            inputs[key] = _local(inputs[key])
        decision = checks.compare_results(root, **inputs)
        _require(decision == "recommend_owner_review")

        # The four authenticated results agree on these exact artifact pins.
        before = checks._authenticated(inputs["before_suite"])
        after = checks._authenticated(inputs["after_suite"])
        selection = _read(inputs["risk_scope"], 8192)
        _require(checks._digest(selection) == before["scope_sha256"])
        scope = evidence._json(selection)
        trusted = _read(inputs["rule_path"], 8192)
        _require(checks._digest(trusted) == scope["rule_sha256"])
        rule = _rule(trusted, inputs["source"])
        _require(rule["advisory"] == scope["advisory"] and rule["original_sha256"] == before["original_sha256"])
        project = re.fullmatch(r"project-([0-9]{4,8})", scope["project"])
        _require(project and int(project[1]) > 0)

        packet = dict(
            schema="depreach.protection-review.v1", recommendation=decision,
            approval="outstanding", risk="open", advisory=rule["advisory"],
            installation=dict(project_number=int(project[1]), purl=scope["purl"], component_ref=scope["component_ref"]),
            owner=rule["owner"], review_by=rule["review_by"], max_bytes=rule["max_bytes"],
            revision=inputs["revision"], rule_sha256=scope["rule_sha256"],
            results_sha256={name: inputs[name][1] for name in _RESULTS},
            **{name: before[name] for name in checks._ARTIFACTS},
        )
        # Close the interval between comparison and projection without trusting
        # a later file just because it has the same name.
        artifacts, snapshots = checks._artifacts(
            root, inputs["source"], inputs["rule_path"], inputs["risk_report"],
            inputs["risk_scope"], inputs["candidate_dir"])
        _require(artifacts == {name: before[name] for name in checks._ARTIFACTS}
                 and snapshots == [before["snapshot_sha256"], after["snapshot_sha256"]])
        return packet
    except Exception:
        pass
    raise ValueError("Protection packet withheld")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid protection review arguments.\n")


def _packet(args):
    root, report, folder = (_root(_local(p)) for p in (args.root, args.risk_report, args.candidate_dir))
    locations = tuple(p.resolve(strict=True) for p in (root, report, folder))
    paths = {}
    pairs = {}
    for key in ("manifest", *_RESULTS):
        path = _local(getattr(args, key))
        check_path(path)
        resolved = path.resolve(strict=True)
        _require(all(not resolved.is_relative_to(base) for base in locations))
        _require(resolved not in paths.values())
        paths[key] = resolved
        pairs[key] = (_read(path, 8192), getattr(args, key + "_sha256"))

    manifest = checks._authenticated(pairs["manifest"])
    _require(manifest.keys() == {"revision", "environment_sha256", "suite_sha256", "tests", "regression_sha256"})
    packet = owner_packet(root, source=args.source, rule_path=args.rule, risk_report=report,
                          risk_scope=args.risk_scope, candidate_dir=folder, **manifest,
                          **{key: pairs[key] for key in _RESULTS})
    for key, (raw, _) in pairs.items():
        _require(_read(_local(getattr(args, key)), 8192) == raw)
    return packet


def main(argv=None):
    parser = _Parser(prog="python -m scripts.protection_review", description=__doc__, allow_abbrev=False)
    parser.add_argument("root")
    for option in ("source", "rule", "risk-report", "risk-scope", "candidate-dir"):
        parser.add_argument("--" + option, action="append", required=True)
    for name in ("manifest", *_RESULTS):
        option = "--" + name.replace("_", "-")
        parser.add_argument(option, action="append", required=True)
        parser.add_argument(option + "-sha256", action="append", required=True)
    args = parser.parse_args(argv)
    for key, values in vars(args).items():
        if key != "root":
            if len(values) != 1:
                parser.error("Repeated option")
            setattr(args, key, values[0])
    try:
        payload = json.dumps(_packet(args), sort_keys=True)
    except Exception:
        print("Protection packet withheld.", file=sys.stderr)
        return 1
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
