"""Inspect a trusted GitLab job export locally without reading logs."""
import argparse
import json
import sys
from pathlib import Path
import re

from scripts import build_calls
from scripts.build_calls import require
from scripts.ci_data import _unique

STATES = {"created", "pending", "preparing", "running", "scheduled", "manual", "skipped",
          "failed", "success", "canceled", "waiting_for_resource", "waiting_for_callback", "canceling"}


def _id(value):
    require(type(value) is int and 0 < value < 2**63)
    return value


def _jobs(path, project, pipeline, revision):
    require(type(revision) is str and re.fullmatch("[a-f0-9]{40}", revision))
    scope = (_id(project), _id(pipeline), revision)
    reader = build_calls.Inputs(path.parent, path.parent)
    raw, digest = reader.capture(path, 2 * 1024 * 1024, inventory=True)
    require(raw.count(b"{") + raw.count(b"[") <= 20000)
    rows = json.loads(raw.decode("utf8"), object_pairs_hook=_unique,
                      parse_constant=build_calls._invalid, parse_float=build_calls._finite)
    require(type(rows) is list and len(rows) <= 500)
    jobs = {}
    for row in rows:
        require(type(row) is dict and type(row.get("pipeline")) is dict)
        run = row["pipeline"]
        if ((_id(run["project_id"]), _id(run["id"]), run["sha"]) != scope
                or ("commit" in row and row["commit"]["id"] != revision)
                or ("project_id" in row and _id(row["project_id"]) != project)):
            raise ValueError("Wrong run")
        key = _id(row["id"])
        require(key not in jobs and type(row["name"]) is str and 0 < len(row["name"]) <= 255
                and row["status"] in STATES and type(row["allow_failure"]) is bool)
        jobs[key] = row
    reader.confirm()
    return jobs, digest


def _critical(brief):
    items = []
    for index, row in enumerate(brief["entries"]):
        if row["severity"] != "CRITICAL":
            continue
        version = row["candidate_version"]
        if version and not re.fullmatch(r"v?[0-9][a-zA-Z0-9.+_-]{0,95}", version):
            version = None
        items.append(dict(project_index=row["project_index"], finding_index=row["finding_index"],
                          preview_index=index, fix_status=row["fix_status"], candidate_version=version,
                          action=row["action"], risk_open=True, runtime_proven=False))
    count = brief["counts"]["critical"]
    return dict(critical_instances=count, critical=items, omitted_critical=count - len(items),
                affected_instances=brief["counts"]["affected_instances"], runtime_proven=False)


def _artifact(row, directory, pin):
    from scripts import fleet_sources, sca_brief

    if directory is None and pin is None:
        return {"artifact": "absent"}
    require(directory is not None and type(pin) is str and re.fullmatch("[0-9a-f]{64}", pin))
    root = Path(directory).absolute()
    if (not row or root.parent.name != ".depreach-ci" or root.name != str(row["id"])
            or row["status"] not in {"success", "failed"}):
        return {"artifact": "wrong_run"}
    try:
        require(".." not in root.parts and not str(root).startswith(("//", "\\\\")))
        reader = fleet_sources._Reader(root, fleet_sources.Budget())
        _, digest = reader(root / "summary.json")
        require(digest == pin)
        brief = sca_brief._brief(root, reader)
        require(brief["summary_sha256"] == digest)
        sca_brief._confirm_report(root, reader)
        return dict(**_critical(brief), artifact="verified", summary_sha256=digest, scanner_exit=brief["scan_exit_code"],
                    policy_triggered=brief["policy_triggered"], coverage=brief["coverage"])
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError, OverflowError):
        return {"artifact": "invalid"}


def _guidance(result):
    actions = []
    blocked = result.get("policy_triggered") or result.get("scanner_exit") in (1, 3)
    if result["publish"] == "success" and (blocked or result["scan"] != "success"):
        actions.append("Investigate the successful publish job and verify actual publication and gate dependencies.")
    if result["allow_failure"]:
        actions.append("Remove allow_failure from the scan and verify mandatory publish needs.")
    if result["pipeline_status"] == "canceled" or result["scan"] == "canceled":
        actions.append("Review cancellation and obtain a complete run.")
    if result["scan"] in ("missing", "skipped"):
        actions.append("Check scan job selection and pipeline rules.")
    if result["artifact"] != "verified":
        actions.append("Obtain the selected job artifact and its independent summary digest.")
    else:
        if result["coverage"] != "complete_for_inputs" or result["scanner_exit"] == 3:
            actions.append("Resolve incomplete inventory and scan gaps before relying on coverage.")
        if result["policy_triggered"]:
            actions.append("Review the triggered scanner threshold and all affected copies.")
        if result["scan"] == "success" and blocked:
            actions.append("Check scanner exit propagation in the job script.")
        if result["scan"] == "failed" and result["scanner_exit"] == 0:
            actions.append("Inspect job failure outside the scanner decision.")
        if result["critical_instances"]:
            actions.append("Review Critical risks and verify updates or containment for every copy.")
    if result["publish"] in {"missing", "ambiguous"}:
        actions.append("Confirm the intended publish attempt in GitLab.")
    return actions or ["Verify merged configuration and actual release state independently."]


def inspect(export, *, project, pipeline, revision, scan_job, publish=None, artifact=None, summary_sha256=None):
    jobs, digest = _jobs(Path(export), project, pipeline, revision)
    row = jobs.get(_id(scan_job))
    if row and row["name"] != "depreach-sca":
        raise ValueError("Wrong job")
    state = "not_requested"
    if publish is not None:
        require(type(publish) is str and publish != "depreach-sca"
                and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}", publish))
        matches = [job for job in jobs.values() if job["name"] == publish]
        state = "missing" if not matches else matches[0]["status"] if len(matches) == 1 else "ambiguous"
    statuses = {job["pipeline"]["status"] for job in jobs.values() if "status" in job["pipeline"]}
    require(len(statuses) <= 1 and statuses <= STATES | {"blocked"})
    result = dict(**_artifact(row, artifact, summary_sha256), pipeline_status=next(iter(statuses), "unknown"),
                publish=state, dependency_proven=False, schema_version=1, project=project, pipeline=pipeline, revision=revision, jobs_sha256=digest,
                scan_job=scan_job, scan=row["status"] if row else "missing",
                allow_failure=row["allow_failure"] if row else None, release_approved=None)
    return dict(result, next_steps=_guidance(result))


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError()


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("export")
    for option in ("project", "pipeline", "scan-job"):
        parser.add_argument("--" + option, type=int, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--publish-job", dest="publish")
    parser.add_argument("--artifact")
    parser.add_argument("--summary-sha256")
    parser.add_argument("--json", action="store_true")
    try:
        args = sys.argv[1:] if argv is None else argv
        options = [arg.split("=")[0] for arg in args if arg.startswith("--")]
        require(len(options) == len(set(options)))
        params = vars(parser.parse_args(args))
        as_json = params.pop("json")
    except ValueError:
        print("Invalid inspection arguments. See --help.", file=sys.stderr)
        return 2
    try:
        result = inspect(**params)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError, OverflowError):
        print("Cannot verify job export or inspection scope.", file=sys.stderr)
        return 4
    if as_json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("Local inspection only. Release approval is unknown.")
        for key in ("pipeline_status", "scan_job", "scan", "allow_failure", "publish", "artifact",
                    "scanner_exit", "coverage", "policy_triggered", "critical_instances", "omitted_critical"):
            if key in result:
                print(f"{key} = {result[key]}")
        for item in result.get("critical", []):
            print("Critical", item["project_index"], item["finding_index"], item["fix_status"],
                  item["candidate_version"] or "-", item["action"])
        for action in result["next_steps"]:
            print("-", action)
    return 4 if result["artifact"] in ("wrong_run", "invalid") else 0


if __name__ == "__main__":
    raise SystemExit(main())
