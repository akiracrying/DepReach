"""Reconcile saved before/after checks for advisory-only repair comparisons."""
import hashlib
import re

from scripts import isolated_tests as runner


_SIDES = ("before", "after")
_PROFILES = {"python_checks", "node_checks", "go_checks"}
_BASE = {"schema_version", "image", "timeout_seconds", "status", "reasons", *_SIDES}
_RUNTIME_CODES = (125, 126, 127)


def _require(ok):
    if not ok:
        raise ValueError("Inconsistent project checks")


def _digest(value):
    return type(value) is str and runner._HEX.fullmatch(value)


def _distinct(pair):
    return all(_digest(value) for value in pair) and pair[0] != pair[1]


def _outcome(row, command, builtin):
    status, code = row["status"], row["exit_code"]
    fields = {"status", "exit_code", "command", "snapshot_sha256"}
    _require(row["command"] == command and (code is None or type(code) is int))
    if status == "passed":
        _require(code == 0)
        if builtin:
            fields.update(("tests", "suite_sha256"))
            _require(runner._valid_suite(row))
    elif status == "failed":
        _require(code is not None and code > 0 and code not in _RUNTIME_CODES)
    elif status == "runtime_error":
        _require(code is None or code < 0 or code in _RUNTIME_CODES)
    elif status == "timeout":
        fields.add("cleanup_confirmed")
        _require(code is None and type(row["cleanup_confirmed"]) is bool)
    else:
        _require(status == "not_run" and code is None)
    _require(row.keys() == fields)
    return status


def _prepared(report, profile, project, proposal):
    """Match the built-in checker, the staged package set and the paired manifests."""
    node = profile == "node:test"
    field = "module_preparation" if node else "wheel_preparation"
    checker = runner._NODE_CHECKER if node else runner._CHECKER
    _require(report["checker_sha256"] == hashlib.sha256(checker.read_bytes()).hexdigest())
    data = report[field]
    count = "packages" if node else "wheels"
    targets = {a["target_purl"] for a in proposal["actions"] if a["status"] == "proposed"}
    _require(data["status"] == "prepared" and data["reasons"] == []
             and data["source"] in (("npm", "archive_cache") if node else ("pypi", "wheelhouse"))
             and type(data["unique_releases"]) is int
             and data["unique_releases"] == len(set(project["packages"]) | targets)
             and _distinct([data[s]["manifest_sha256"] for s in _SIDES]))
    for side in _SIDES:
        _require(type(data[side][count]) is int and data[side][count] == project["instances"])
    if not node:
        _require(data.get("declared_hashes_verified", False) is ("hash_mode" in project))


def _profile(summary, report, fields):
    profile = None
    if "python_profile" in report:
        profile = report["python_profile"]
        fields.add("python_profile")
        _require(profile in ("pytest", "unittest") and re.fullmatch(r"3\.11(?:\.[0-9]{1,3})?", summary["python_version"]))
        if "python_source_root" in report:
            fields.add("python_source_root")
            _require(profile == "pytest" and report["python_source_root"] == "src")
    elif "node_profile" in report:
        profile = "node:test"
        fields.add("node_profile")
        _require(report["node_profile"] is True and summary["include_dev"] is True
                 and summary["target_os"] == "linux" and summary["target_cpu"] == "x64"
                 and summary["libc"] == "glibc" and summary["node_version"] == runner.NODE_VERSION)
    return profile


def _receipts(summary, report, proposals):
    fields = set(_BASE)
    image = report["image"]
    _require(type(report["schema_version"]) is int and report["schema_version"] == 1
             and type(image) is str and len(image) <= 320
             and (runner._IMAGE.fullmatch(image) or runner._LOCAL_ID.fullmatch(image))
             and type(report["timeout_seconds"]) is int and 1 <= report["timeout_seconds"] <= 3600)
    if report["status"] == "passed":
        fields.add("verified_inputs")
    profile = _profile(summary, report, fields)
    node = profile == "node:test"
    command = list(runner._command(None if node else profile, node))
    before, after = (_outcome(report[s], command, profile is not None) for s in _SIDES)
    _require(before == "passed" or after == "not_run")
    snapshots = [report[s]["snapshot_sha256"] for s in _SIDES]
    if snapshots != [None, None]:
        fields.add("excluded_entries")
        _require(_distinct(snapshots) and type(report["excluded_entries"]) is int
                 and 0 <= report["excluded_entries"] <= 25000)
    else:
        _require(before == "not_run")

    if profile:
        prep = "module_preparation" if node else "wheel_preparation"
        fields.update({prep, "checker_sha256"} & report.keys())
        if before != "not_run" or report.get(prep, {}).get("status") == "prepared":
            (project, proposal), = proposals
            _require(project["provider"] == ("npm" if node else "pinned_requirements")
                     and project["manifest"] == ("package-lock.json" if node else "requirements.txt"))
            _prepared(report, profile, project, proposal)
        elif prep in report:
            _require(report["reasons"] == [prep + "_failed"] and report[prep]["status"] == "blocked"
                     and report[prep]["reasons"] and snapshots[0] is not None)
    _require(report.keys() == fields)
    return profile, before, after


def _status(summary, report, proposals):
    status = report["status"]
    _require(status in ("passed", "failed", "blocked") and status == summary["verification"]
             and type(summary["exit_code"]) is int and summary["exit_code"] == (0 if status == "passed" else 3))
    if status != "passed":
        reasons = set()
        for source in (report, report.get("wheel_preparation", {"reasons": []}),
                       report.get("module_preparation", {"reasons": []})):
            _require(type(source["reasons"]) is list and all(
                re.fullmatch(r"[a-z][a-z0-9_]{0,79}", value) for value in source["reasons"]))
            reasons.update(source["reasons"])
        _require(report["reasons"] and summary["verification_reasons"] == sorted(reasons)[:8]
                 and not (_PROFILES | {"verified_inputs"}).intersection(summary)
                 and "verified_inputs" not in report)
        if report == {"status": "blocked", "reasons": ["unconfirmed_verification_inputs"]}:
            return ("blocked", "not_run")

    profile, before, after = _receipts(summary, report, proposals)
    if status == "passed":
        inputs = report["verified_inputs"]
        _require(report["reasons"] == [] and "verification_reasons" not in summary
                 and inputs.keys() == set(_SIDES) and _distinct([inputs[s] for s in _SIDES])
                 and inputs == summary["verified_inputs"] and before == after == "passed")
        if profile:
            name = "node_checks" if profile == "node:test" else "python_checks"
            detail = summary[name]
            _require(_PROFILES.intersection(summary) == {name} and runner._matching_suites(report)
                     and runner._valid_suite(detail)
                     and detail == {"profile": profile, "tests": report["after"]["tests"],
                                    "suite_sha256": report["after"]["suite_sha256"]})
        else:
            _require(not _PROFILES.intersection(summary))
        return before, after

    # A bad baseline blocks the candidate. A nonzero test exit *after* a
    # successful baseline is the only result that records a regression.
    _require((status == "failed") == (after == "failed"))
    side = "after" if before == "passed" else "before"
    outcome = report[side]
    state = outcome["status"]
    if state == "passed":
        _require(profile and not runner._matching_suites(report) and report["reasons"] == ["test_suite_changed"])
    elif state == "not_run":
        reason, = report["reasons"]
        if reason == "invalid_test_evidence":
            _require(profile and outcome["snapshot_sha256"] is not None)
        elif reason in ("image_id_mismatch", "image_inspection_failed"):
            _require(runner._LOCAL_ID.fullmatch(report["image"]) and outcome["snapshot_sha256"] is not None)
        else:
            _require(reason == "snapshot_error" or (side == "before" and reason in (
                "docker_unavailable", "unsafe_file", "snapshot_size_limit", "snapshot_drift", "invalid_update",
                "no_updates", "snapshot_depth_limit", "snapshot_file_limit", "linked_input", "stale_update",
                "missing_or_excluded_update", "unsafe_temporary_directory", "unsupported_python_path",
                "python_source_layout_changed", "requires_single_root_npm_lock", "missing_or_changed_package_manifest",
                "module_preparation_failed", "requires_single_root_requirements", "wheel_preparation_failed",
                "wheel_manifest_mismatch")))
    else:
        reasons = [f"{side}_{state}"]
        if outcome.get("cleanup_confirmed") is False:
            reasons.append("container_cleanup_unconfirmed")
        _require(report["reasons"] == reasons)
    result = "failed" if state == "failed" else "blocked"
    return (result, "not_run") if side == "before" else ("passed", result)


def validate(summary, verification, proposals) -> tuple[str, str]:
    """Return bounded test states for the whole run, never an authorization."""
    try:
        if verification is None:
            _require(not (_PROFILES | {"verification", "verification_reasons", "verified_inputs"}).intersection(summary))
            states = ("not_run", "not_run")
        else:
            states = _status(summary, verification, proposals)
        status = summary.get("verification", "not_run")
        for project, proposal in proposals:
            eligible = proposal["apply_eligible"]
            _require(project["update"] == proposal["status"] == "proposed"
                     and proposal["project_tests"] == status and type(eligible) is bool)
            # Ordinary previews may permit staging without running tests.
            # Archive-backed locked patches and hashed pins always require a passing check.
            if (status != "not_run" or project["provider"] in ("composer", "bundler", "pub", "yarn")
                    or "hash_mode" in project):
                _require(eligible is (status == "passed"))
            hashed = "hash_mode" in project
            _require(project.get("declared_hashes_verified", False) is hashed
                     and proposal.get("declared_hashes_verified", False) is hashed)
            if hashed or "wheel_validation" in proposal:
                _require("python_checks" in summary and proposal["wheel_validation"] == "passed")
            if "python_checks" in summary:
                _require(proposal["verification"] == "verified_wheels"
                         and proposal.get("archive_verified", False) is False
                         and proposal["transitive_resolution"] == "offline_pip")
            elif "node_checks" in summary:
                _require(proposal["verification"] == "verified_tarballs" and proposal["archive_verified"] is True
                         and proposal["transitive_resolution"] == "checked_lock_tree")
            elif project["provider"] in ("composer", "bundler", "pub", "yarn"):
                kind = "gem" if project["provider"] == "bundler" else project["provider"]
                _require(proposal["verification"] == f"verified_{kind}_archives" and proposal["archive_verified"] is True)
            else:
                _require(proposal["verification"] == "metadata_only" and proposal.get("archive_verified", False) is False
                         and proposal.get("transitive_resolution", "not_run") == "not_run")
        return states
    except (AttributeError, TypeError, KeyError, ValueError, OSError):
        raise ValueError("Inconsistent project checks") from None
