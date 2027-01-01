"""Link a pinned historical forward review to verified inverse checks."""
from difflib import unified_diff
import json
from pathlib import Path
import re
import sys

from scripts import isolated_tests as runner
from scripts import protection_checks as checks
from scripts import protection_cleanup_checks as cleanup
from scripts import protection_evidence as evidence
from scripts.discovery import check_path
from scripts.protection_review import _Parser, _RESULTS
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _date, _local, _read, _require, _rule


def _number(item):
    match = re.fullmatch("project-([0-9]{4,8})", item["project"])
    _require(match and int(match[1]) > 0)
    return int(match[1])


def _history(packet, results, inputs):
    # The independent packet pin authenticates the four archived fingerprints.
    _require(type(results) is dict and results.keys() == set(_RESULTS))
    pairs = {key: (results[key], packet["results_sha256"][key]) for key in _RESULTS}
    artifacts, before = checks._separate("before", pairs["before_suite"], pairs["before_regression"])
    other, after = checks._separate("after", pairs["after_suite"], pairs["after_regression"])
    _require(artifacts == other and runner._matching_suites(dict(before=before, after=after)))
    _require(re.fullmatch("[0-9a-f]{40}", before["revision"]) and before["revision"] != "0" * 40)
    _require(before["snapshot_sha256"] != after["snapshot_sha256"])
    for row in (before, after):
        for key in ("snapshot_sha256", "environment_sha256"):
            _require(runner._HEX.fullmatch(row[key]) and row[key] != "0" * 64)
        _require(row["revision"] == before["revision"] and row["environment_sha256"] == before["environment_sha256"]
                 and row["suite_sha256"] == inputs["suite_sha256"] and row["tests"] == inputs["tests"]
                 and row["regression_sha256"] == inputs["regression_sha256"] and row["status"] == "passed"
                 and type(row["exit_code"]) is int and row["exit_code"] == 0
                 and type(row["skipped"]) is int and row["skipped"] == 0)
    _require(before["regression"] == "failed" and before["reason"] == "oversize_forwarded"
             and after["regression"] == "passed" and after["reason"] is None)
    return artifacts, before["revision"]


def owner_packet(root, *, forward_packet, forward_sha256, forward_scope, forward_results, **inputs):
    """Require the pinned forward packet, archived scope and results, and fresh inverse evidence."""
    try:
        forward = checks._authenticated((forward_packet, forward_sha256))
        artifacts, revision = _history(forward, forward_results, inputs)
        _require(revision != inputs["revision"])
        selected = checks._authenticated((forward_scope, artifacts["scope_sha256"]))
        _require(selected.keys() == evidence._FIELDS)
        inverse = checks._authenticated(inputs["before_suite"])
        raw = _read(_local(inputs["scope"]), 65536)
        _require(checks._digest(raw) == inverse["scope_sha256"])
        scope = evidence._json(raw)
        source = inputs["source"]
        trusted = _read(_local(inputs["rule_path"]), 8192)
        rule = _rule(trusted, source)
        _require(selected["rule_sha256"] == scope["rule_sha256"] == checks._digest(trusted)
                 and selected["summary_sha256"] == scope["prior_sha256"]
                 and selected["advisory"] == rule["advisory"]
                 and _date(selected["scanned_on"]) <= _date(scope["scanned_on"]))
        _require(cleanup.compare_results(root, **inputs) == "recommend_owner_review")
        owner, = [item for item in scope["installations"] if Path(source).is_relative_to(Path(item["manifest"]).parent)]
        _require(all(selected[k] == owner[k] for k in ("project", "manifest"))
                 and selected["purl"] == owner["affected_purl"] and selected["component_ref"] == owner["affected_ref"])

        # Reconstruct the historical forward diff in its original direction.
        original = _read(_local(inputs["candidate_dir"]) / "candidate.py", 16384)
        protected = _read(_local(root) / source, 32768)
        _require(checks._digest(original) == artifacts["original_sha256"] == inverse["candidate_sha256"]
                 and checks._digest(protected) == artifacts["candidate_sha256"] == inverse["original_sha256"])
        diff = unified_diff(original.decode().splitlines(True), protected.decode().splitlines(True),
                            "a/" + source, "b/" + source)
        review = dict(original_sha256=artifacts["original_sha256"], candidate_sha256=artifacts["candidate_sha256"],
                      diff="".join(diff))
        _require(checks._digest((json.dumps(review, sort_keys=True) + "\n").encode()) == artifacts["review_sha256"])
        common = dict(advisory=rule["advisory"], owner=rule["owner"], review_by=rule["review_by"],
                      max_bytes=rule["max_bytes"], rule_sha256=scope["rule_sha256"],
                      recommendation="recommend_owner_review", approval="outstanding")
        expected = dict(schema="depreach.protection-review.v1", risk="open", revision=revision,
                        installation=dict(project_number=_number(owner), purl=selected["purl"],
                                          component_ref=selected["component_ref"]),
                        results_sha256={k: checks._digest(forward_results[k]) for k in _RESULTS},
                        **common, **artifacts)
        _require(json.dumps(forward, sort_keys=True) == json.dumps(expected, sort_keys=True))
        copies = [dict(project_number=_number(item), **{key: item[key] for key in (
            "affected_purl", "affected_ref", "fixed_purl", "fixed_ref")}) for item in scope["installations"]]
        _require(cleanup.compare_results(root, **inputs) == "recommend_owner_review")
        return dict(schema="depreach.protection-cleanup-review.v1", forward_sha256=forward_sha256,
                    project_number=_number(owner), installations=copies, revision=inputs["revision"],
                    prior_sha256=scope["prior_sha256"], current_sha256=scope["current_sha256"],
                    results_sha256={key: inputs[key][1] for key in _RESULTS},
                    **common, **{key: inverse[key] for key in checks._ARTIFACTS})
    except Exception:
        pass
    raise ValueError("Cleanup packet withheld")


_HISTORY = tuple("forward_" + key for key in _RESULTS)
_FILES = ("manifest", "forward_packet", "forward_scope", *_HISTORY, *_RESULTS)


def _packet(args):
    root, prior, current, folder = (_root(_local(p)) for p in (
        args.root, args.prior_report, args.current_report, args.candidate_dir))
    locations = tuple(p.resolve(strict=True) for p in (root, prior, current, folder))
    paths, raw = {}, {}
    for key in _FILES:
        path = _local(getattr(args, key))
        check_path(path)
        resolved = path.resolve(strict=True)
        _require(resolved not in paths.values() and all(not resolved.is_relative_to(p) for p in locations))
        paths[key] = resolved
        raw[key] = _read(path, 8192)

    manifest = checks._authenticated((raw["manifest"], args.manifest_sha256))
    _require(manifest.keys() == {"revision", "environment_sha256", "suite_sha256", "tests",
                                 "regression_sha256", "results_sha256"})
    pins = manifest.pop("results_sha256")
    _require(type(pins) is dict and pins.keys() == set(_RESULTS))
    packet = owner_packet(
        root, source=args.source, rule_path=args.rule, prior_report=prior, current_report=current,
        snapshot=args.snapshot, scope=args.scope, candidate_dir=folder,
        forward_packet=raw["forward_packet"], forward_sha256=args.forward_sha256,
        forward_scope=raw["forward_scope"], forward_results={key: raw["forward_" + key] for key in _RESULTS},
        **manifest, **{key: (raw[key], pins[key]) for key in _RESULTS})
    for key in _FILES:
        _require(_read(_local(getattr(args, key)), 8192) == raw[key])
    return packet


def main(argv=None):
    parser = _Parser(prog="python -m scripts.protection_cleanup_review", description=__doc__, allow_abbrev=False)
    parser.add_argument("root")
    for key in ("source", "rule", "prior_report", "current_report", "snapshot", "scope",
                "candidate_dir", "manifest_sha256", "forward_sha256", *_FILES):
        parser.add_argument("--" + key.replace("_", "-"), action="append", required=True)
    args = parser.parse_args(argv)
    for key, values in vars(args).items():
        if key != "root":
            if len(values) != 1:
                parser.error("Repeated option")
            setattr(args, key, values[0])
    try:
        payload = json.dumps(_packet(args), sort_keys=True)
    except Exception:
        print("Cleanup packet withheld.", file=sys.stderr)
        return 1
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
