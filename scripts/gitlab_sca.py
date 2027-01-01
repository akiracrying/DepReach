"""Build a read-only GitLab job from validated setup inputs."""
import shlex
from pathlib import Path
from typing import NamedTuple

_SETUP = """\
set -eu
umask 077
case "${CI_JOB_ID-}" in
  ''|*[!0-9]*)
    echo "DepReach requires a numeric CI_JOB_ID for job artifacts." >&2
    exit 2 ;;
esac
case "${CI_PROJECT_DIR-}" in
  /?*) ;;
  *) echo "DepReach requires an absolute CI_PROJECT_DIR." >&2; exit 4 ;;
esac
if [ ! -d "$CI_PROJECT_DIR" ] || [ ! -r "$CI_PROJECT_DIR" ] || [ ! -x "$CI_PROJECT_DIR" ]; then
  echo "DepReach requires an accessible checkout directory." >&2
  exit 4
fi
if [ ! -w "$CI_PROJECT_DIR" ]; then
  echo "DepReach needs a checkout writable by the non-root image user for job artifacts." >&2
  exit 4
fi
work="$(mktemp -d /tmp/depreach.XXXXXXXX)"
cd "$work"
"""
_ENV = """\
env -i HOME="$work" XDG_CACHE_HOME="$work/cache" VDB_HOME="$work/vdb" VDB_CACHE="$work/vdb-cache" \\
  PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 \\
"""
_INTERPRETER = "  /opt/depreach/bin/python -I -B -m "
_PYTHON = _ENV + _INTERPRETER
_CALLS_ENV = '  DEPREACH_CALLS_ROOT="$CI_PROJECT_DIR" DEPREACH_CALLS_REVISION="${CI_COMMIT_SHA-}" \\\n'


_PREVIEW = f"""\
if ! {_PYTHON}depreach explain "$report" --scope dependencies \\
  --provider deepseek --model synthetic-offline-preview --dry-run \\
  --output "$report/deepseek-preview.json" --html "$report/deepseek-preview.html" >/dev/null 2>&1 ||
   [ ! -s "$report/deepseek-preview.json" ] || [ ! -s "$report/deepseek-preview.html" ]; then
  echo "DepReach dependency preview unavailable. The scan result is unchanged." >&2
fi
"""


def valid_review(provider, model):
    import re

    return (provider in ("deepseek", "openai", "claude") and type(model) is str
            and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", model))
            and not model.lower().startswith(("sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
                                              "glpat-", "glrt-", "gldt-", "glcbt-")))


# Runtime metadata only narrows eligibility. A trusted host must protect the configuration
# and issue the matching project opt-in and credential exclusively to this push context.
_REVIEW_GUARD = """\
review_allowed() {
  case "$-" in *x*|*v*) return 1 ;; esac
  case "${CI_PROJECT_ID-}" in ''|0*|*[!0-9]*) return 1 ;; esac
  [ "${DEPREACH_AI_REVIEW_PROJECT_ID-}" = "$CI_PROJECT_ID" ] &&
  [ "${CI_PIPELINE_SOURCE-}" = push ] &&
  [ "${CI_COMMIT_REF_PROTECTED-}" = true ] &&
  [ -n "${CI_DEFAULT_BRANCH-}" ] &&
  [ "${CI_COMMIT_BRANCH-}" = "$CI_DEFAULT_BRANCH" ] &&
  [ "${CI_COMMIT_REF_NAME-}" = "$CI_DEFAULT_BRANCH" ] &&
  [ -z "${CI_COMMIT_TAG-}" ] &&
  [ -z "${CI_MERGE_REQUEST_IID-}${CI_MERGE_REQUEST_ID-}${CI_MERGE_REQUEST_SOURCE_PROJECT_ID-}" ] &&
  [ -z "${CI_MERGE_REQUEST_PROJECT_ID-}${CI_MERGE_REQUEST_EVENT_TYPE-}" ] &&
  [ "${CI_DEBUG_TRACE:-false}" = false ] &&
  [ "${CI_DEBUG_SERVICES:-false}" = false ]
}
"""


def _advice():
    from scripts.sca_brief import NEXT_STEPS

    # Suppress assignment traces until the reply is allowlisted. Leave parent tracing intact.
    choices = "\n".join(f"    {shlex.quote(text)}) echo {shlex.quote('DepReach next step: ' + text)} ;;"
                        for text in NEXT_STEPS.values())
    return f"""\
(
set +x
if ! suggestion=$({_PYTHON}scripts.sca_brief --next-step 2>/dev/null < "$report/sca-brief.json"); then
  suggestion=''
fi
case "$suggestion" in
{choices}
    *) echo "DepReach next step unavailable. Review the job artifacts." ;;
esac
)
"""


def _review_step(provider, model, *, prioritize=False):
    if not valid_review(provider, model):
        raise ValueError("Invalid dependency review configuration")
    selection = " --prioritize-brief" if prioritize else ""
    environment = _ENV + ('  DEPREACH_AI_BRIEF_SHA256="$brief_digest" ' if prioritize else "")
    # Keep the protected key out of env(1) arguments and skip the step under shell tracing.
    return _REVIEW_GUARD + f"""\
if review_allowed; then
  if ! {environment}  DEPREACH_AI_TRUSTED_PUSH=1 /usr/bin/timeout -k 2s 25s \\
{_INTERPRETER}scripts.gitlab_sca --review-dependencies "$report" "$status" {provider} {model}{selection} \\
    >/dev/null 2>&1 <<DEPREACH_PRIVATE_INPUT
${{DEPREACH_AI_KEY-}}
DEPREACH_PRIVATE_INPUT
  then
    echo "DepReach dependency advice unavailable. The scan result is unchanged." >&2
  fi
fi
"""


def _script(scan, sca, preview, application_calls, review="", *, prioritize=False):
    if not sca:
        return _SETUP + scan + "\n"

    brief_python = _ENV + _CALLS_ENV + _INTERPRETER if application_calls else _PYTHON
    brief_command = f'{brief_python}scripts.sca_brief "$report" >/dev/null 2>&1'
    if prioritize:
        # Capture the digest directly from the isolated producer. The review never receives the checkout.
        environment = _ENV + (_CALLS_ENV if application_calls else "")
        brief_command = (f'brief_digest=$({environment}  DEPREACH_BRIEF_DIGEST=1 '
                         f'{_INTERPRETER}scripts.sca_brief "$report" 2>/dev/null)')
    html = " sca-brief.html" if application_calls else ""
    # A policy block or incomplete scan still has evidence. Keep command
    # output away from the runner log and emit only fixed diagnostics and codes.
    return _SETUP + f"""\
report="$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID"
report_failure() {{
  # Keep a policy block or incomplete scan visible. Missing evidence cannot pass a clean scan.
  if [ "$status" -eq 0 ]; then exit 4; fi
  exit "$status"
}}
require_reports() {{
  for file do
    if [ -L "$report/$file" ] || [ ! -f "$report/$file" ] || [ ! -r "$report/$file" ] || [ ! -s "$report/$file" ]; then
      case "$file" in
        sca-brief.*) echo "DepReach brief missing a required artifact (scan exit $status). Check the required brief outputs in this job." >&2 ;;
        *) echo "DepReach scan missing a required artifact (scan exit $status). Check free space and report write permissions." >&2 ;;
      esac
      report_failure
    fi
  done
}}
status=0
{scan} >/dev/null 2>&1 || status=$?
case "$status" in
  0|1|3) ;;
  *) echo "DepReach scan failed (exit $status). Check for a fresh checkout and advisory source access. Review any inventory errors in the job summary." >&2
     exit "$status" ;;
esac
require_reports summary.json findings.json results.sarif index.html summary.md
if ! {brief_command}; then
  echo "DepReach could not generate the local agent brief (scan exit $status). Check this job's scan reports for missing or invalid data." >&2
  report_failure
fi
require_reports sca-brief.json sca-brief.md{html}
{_advice()}{_PREVIEW if preview else ""}{review}case "$status" in
  0) echo "DepReach scan exit 0. See the job artifacts for the report and local agent brief." ;;
  1) echo "DepReach scan exit 1. Policy blocked release. Review the findings and local agent brief." ;;
  3) echo "DepReach scan exit 3. Scan incomplete. Review inventory coverage and gaps." ;;
esac
exit "$status"
"""


def generate(args, included, inputs):
    # A standalone pipeline must have at least one regular stage. In an
    # include, use the built-in .pre stage regardless of custom stage names.
    signals = "".join(f" --{key}" + ("" if value == "true" else f" {value}")
                      for key, value in inputs.items())
    if args.python_version:
        signals += " --python-version " + args.python_version
    if args.require_complete:
        signals += " --require-complete"
    scan = _PYTHON + 'depreach ci "$CI_PROJECT_DIR" \\\n  --output "$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID" --fail-on '
    prioritize = bool(args.ai_review and getattr(args, "ai_prioritize_brief", False))
    review = _review_step(args.ai_provider, args.ai_model, prioritize=prioritize) if args.ai_review else ""
    name = "depreach-sca" if args.sca else "depreach-review"
    rules = [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'},
             {"if": '$CI_PIPELINE_SOURCE == "web"'}, {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}]
    if args.include_tags:
        rules.append({"if": "$CI_COMMIT_TAG"})
    return {name: {
        "stage": ".pre" if included else "test",
        "inherit": {"default": False, "variables": False},
        "dependencies": [],
        "image": {"name": args.image, "entrypoint": [""]},
        "variables": {"GIT_STRATEGY": "clone", "FF_DISABLE_UMASK_FOR_DOCKER_EXECUTOR": "true"},
        "rules": rules,
        **({"allow_failure": False} if args.sca else {}),
        "script": [_script(scan + args.fail_on + signals, args.sca, args.ai_preview, args.application_calls, review, prioritize=prioritize)],
        "artifacts": {"when": "always", "paths": [".depreach-ci/$CI_JOB_ID/"], "expire_in": "7 days"},
    }}


def draft_prerequisites(report, *, root, revision, approval):
    """Check a trusted local repair run without granting permission to create a draft.

    The caller independently authenticates the checkout revision and supplies an
    approved (revision, repair_evidence.sha256) pair from a trusted job. The saved
    report alone proves neither Git identity nor the origin of its own receipt.
    """
    return _draft_checks(report, root=root, revision=revision, approval=approval)


def candidate_files(report, *, root, candidate, revision, approval):
    """Match only the approved root lock or pins and their companion declaration.

    Keep both checkouts immutable throughout the check. Bounded rechecks
    can detect changes but cannot guarantee an atomic snapshot.
    Use a separate disposable candidate. The same independently trusted revision
    and receipt as draft_prerequisites are required. A match says nothing about
    other files, branch identity, test success, or permission to submit a draft.
    """
    if candidate is None:
        return "unknown"
    checks = _draft_checks(report, root=root, revision=revision, approval=approval, candidate=candidate)
    return checks.get("candidate_files", "unknown")


class PythonApproval(NamedTuple):
    """Trusted in-memory approval for one exact root pin and an external OSV snapshot."""
    revision: str
    receipt_sha256: str
    before_sha256: str
    after_sha256: str
    advisories: Path


class HashedPinApproval(NamedTuple):
    """Independent host pins for a read-only comparison. Never a draft authorization."""
    revision: str
    receipt_sha256: str
    before_sha256: str
    after_sha256: str
    before_wheel_sha256: str
    after_wheel_sha256: str
    advisories: Path
    releases: Path
    wheelhouse: Path


def verify_hashed_pin(report, *, root, candidate, revision, approval):
    """Verify one canonical LF-terminated pin update in two immutable exports.

    Supply a trusted checker receipt, both file hashes and both wheel hashes
    independently of the exports. Keep the local snapshots and wheelhouse
    immutable throughout. True covers only this isolated selection. Project
    coverage stays partial and no proposal bytes or delivery identity are returned.
    """
    if type(approval) is not HashedPinApproval or candidate is None:
        return False
    result = _draft_checks(report, root=root, candidate=candidate, revision=revision, approval=approval,
                           hashed_proof=True)
    return result.get("hashed_pin") == "verified"


def _canonical_hashed_pin(raw, wheel_sha256):
    from scripts.hashed_pins import parse_hashed
    from scripts.reach_explain import _check, _hash

    _hash(wheel_sha256)
    pins = parse_hashed(raw)
    _check(pins and len(pins) == 1)
    (name, pin), = pins.items()
    _check(raw == f"{name}=={pin.version} --hash=sha256:{wheel_sha256}\n".encode("ascii"))
    return name, pin.version


def _check_hashed_wheels(reader, report, root, candidate, inputs, summary, proposal, approval, pins, verification):
    """Replay the release selection and hash the actual wheel files, without importing them."""
    from packaging.version import Version
    from scripts import checked_wheels, ci_data, discovery, evidence_bundle
    from scripts.reach_explain import _check, _same

    project, = summary["projects"]
    _check(summary["python_version"] == "3.11" and summary["include_dev"] is True
           and all(summary[key] is None for key in ("target_os", "target_cpu", "node_version", "libc"))
           and summary["python_checks"]["profile"] == "unittest" and not project["lookup_issues"]
           and proposal["strategy"] == "hashed_python_pins" and proposal["updated_sha256"] == approval.after_sha256)
    _check(pins[0][0] == pins[1][0] and Version(pins[0][1]) < Version(pins[1][1])
           and approval.before_wheel_sha256 != approval.after_wheel_sha256)
    external = [root, candidate, report]
    for path, directory in ((approval.advisories, False), (approval.releases, False), (approval.wheelhouse, True)):
        _check(type(path) is type(Path()) and path.is_absolute() and path.name)
        external.append(evidence_bundle._checked(evidence_bundle._absolute(path), external,
                                                 directory=directory))
    _, metadata, cache = external[-3:]
    _, digest = inputs.capture(metadata)
    releases = ci_data.Releases(snapshot=metadata)
    _same(releases.info, summary["releases"]["pypi"])
    _check(releases.info["sha256"] == digest)
    folder = report / "project-0001"
    size = 0
    for (name, version), tree, prefix, expected in zip(
            pins, (root, candidate), ("", "proposed-"), (approval.before_wheel_sha256, approval.after_wheel_sha256)):
        bom, inventory, *_ = discovery.load_inventory(tree / "requirements.txt", include_dev=True,
                                                     python_version="3.11", pin_lookup=releases.lookup)
        _same(inventory["pin_graph"], project["pin_graph"])
        _same(reader(folder / (prefix + "sbom.json"))[0], bom)
        if tree == root:
            _same(reader(folder / "inventory.json")[0], inventory)
        component, = bom["components"]
        _check(component["purl"] == f"pkg:pypi/{name}@{version}")
        try:
            wheel = checked_wheels._select(name, version, releases.lookup, False)
            raw, actual = inputs.capture(cache / wheel.filename, limit=checked_wheels._MAX_WHEEL)
            checked_wheels._size(wheel, len(raw), checked_wheels._MAX_WHEEL)
        except checked_wheels._Blocked:
            raise ValueError("Unverified wheel") from None
        _check(actual == expected == wheel.sha256)
        size += len(raw)
        if tree == candidate:
            action, = proposal["actions"]
            _check(action["wheel_filename"] == wheel.filename and action["changes_sha256"] is True)
    _same(verification["wheel_preparation"]["staged_bytes"], size)


def _python_scope(summary):
    return _python_root(summary) and "hash_mode" not in summary["projects"][0]


def _python_root(summary):
    """A resolved root and one locked distribution are necessary but not sufficient."""
    if len(summary.get("projects", ())) != 1:
        return False
    project, = summary["projects"]
    return (project.get("provider") == "pinned_requirements" and project.get("manifest") == "requirements.txt"
            and bool(project.get("manifest_sha256")) and project.get("instances") == 1
            and project.get("pin_graph", {}).get("status") == "resolved"
            and project.get("inventory_reasons") == ["transitive_closure_not_established"]
            and summary.get("coverage") == project.get("completeness") == "partial"
            and "python_checks" in summary and "migration" not in summary)


def _python_rescan(reader, report, root, inputs, summary, proposal, approval, before, after, *, candidate=None):
    """Rescan the entire isolated one-wheel selection. The project inventory stays partial."""
    import hashlib
    import re
    from packaging.requirements import Requirement
    from scripts import ci_data, evidence_bundle, isolated_tests
    from scripts.reach_explain import _check, _same

    project, = summary["projects"]
    rescan = proposal["rescan"]
    hashed = type(approval) is HashedPinApproval
    if hashed:
        _check(_python_root(summary) and project["hash_mode"] == "declared")
    else:
        _check(_python_scope(summary))
    _check(summary["exit_code"] == 0 and summary["verification"] == "passed"
           and summary["applied"] == [] and "delivery" not in summary and "project_directory" not in summary
           and rescan["status"] == "passed" and not rescan["remaining"] and rescan["removed"]
           and rescan["completeness"] == "partial" and proposal["apply_eligible"] is True)
    graph = dict(status="resolved", reasons=[], pins=1, roots=1, reachable=1, metadata_checked=1, edges=1)
    for record in (project, rescan):
        _same(record["pin_graph"], graph)
        _same([record["instances"], record["versions_checked"]], [1, 1])
    declaration, digest = inputs.capture(root / "requirements.in", inventory=True, limit=4096)
    _check(digest == project["manifest_sha256"])
    line, = declaration.decode("ascii").splitlines()
    requirement = Requirement(line)
    _check(not requirement.extras and not requirement.url and not requirement.marker)
    purls, pins = [], []
    for raw, approved, record in ((before, approval.before_sha256, project), (after, approval.after_sha256, rescan)):
        _check(type(approved) is str and hashlib.sha256(raw).hexdigest() == approved == record["input_sha256"])
        _check(len(raw) <= 512)
        if hashed:
            wheel_hash = approval.before_wheel_sha256 if record is project else approval.after_wheel_sha256
            name, version = _canonical_hashed_pin(raw, wheel_hash)
            pins.append((name, version))
        else:
            match = re.fullmatch(rb"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*)\r?\n?", raw)
            _check(match)
            name, version = (value.decode("ascii") for value in match.groups())
        _check(name == requirement.name and version in requirement.specifier)
        purls.append(f"pkg:pypi/{name}@{version}")
    action, = proposal["actions"]
    _check(project["packages"] == [purls[0]] and action["purl"] == purls[0] and action["target_purl"] == purls[1])
    verification, _ = reader(report / "verification.json")
    _check(verification["wheel_preparation"]["source"] == "wheelhouse")
    verified = isolated_tests.confirm(root, [(root / "requirements.txt", before, after)], verification,
                                      image=isolated_tests.PYTHON_IMAGE, timeout=verification["timeout_seconds"],
                                      exclude=(), python_profile=summary["python_checks"]["profile"])
    _check(verified is not None)
    _same(verified, summary["verified_inputs"])
    if hashed:
        _check_hashed_wheels(reader, report, root, candidate, inputs, summary, proposal, approval, pins, verification)
    # The checker requires the installed set to equal the pins on each side.
    # Replay every selected advisory lookup independently of the proposal.
    path = approval.advisories
    _check(type(path) is type(Path()) and path.is_absolute())
    path = evidence_bundle._checked(evidence_bundle._absolute(path), (root, report))
    _, digest = inputs.capture(path, inventory=True)
    provider = ci_data.Advisories(snapshot=path, offline=True)
    _same(provider.info, summary["advisories"])
    _check(provider.info["sha256"] == digest and not provider.info["withdrawn"])
    findings = provider.checked(purls[0])
    if hashed:
        _check(all(item["purl"] == purls[0] for item in rescan["removed"]))
    _same(sorted(row["cve"] for row in findings), sorted(item["advisory"] for item in rescan["removed"]))
    _check(not provider.checked(purls[1]))


def _verified_tree(tree, name, before, after, verification, *, staged):
    """Replay the isolated file selection, reversing only the approved edit on the staged side."""
    from scripts import isolated_tests
    from scripts.reach_explain import _check, _same

    path = tree / name
    _check(not path.lstat().st_mode & 0o111)
    update = (path, after, before) if staged else (path, before, after)
    try:
        hashes, excluded, identities = isolated_tests._snapshots(tree, [update], (None, None), set())
    except isolated_tests._Blocked:
        raise ValueError("Unverified repair tree") from None
    # Python approval covers the entire export. npm still relies on the host
    # for files the isolated checker excludes, such as Git metadata.
    if name == "requirements.txt":
        _check(not excluded and verification["excluded_entries"] == 0)
    sides = ("after", "before") if staged else ("before", "after")
    _same(hashes, [verification[side]["snapshot_sha256"] for side in sides])
    _same(identities, dict(before=verification["verified_inputs"][sides[0]],
                           after=verification["verified_inputs"][sides[1]]))


class HostChange(NamedTuple):
    """One host-observed path transition with Git modes and SHA-256 of raw bytes."""
    kind: str
    old_path: str
    new_path: str
    old_mode: str
    new_mode: str
    before_sha256: str
    after_sha256: str


class HostDelta(NamedTuple):
    """Complete, unfiltered comparison supplied in memory by the trusted host."""
    original_revision: str
    candidate_revision: str
    complete: bool
    total_changes: int
    changes: tuple[HostChange, ...]


def _validate_host_delta(delta, *, revision, candidate_revision, name, before, after):
    """Compare independent host evidence with already validated proposal facts."""
    import re
    from scripts.reach_explain import _check, _hash

    _check(type(delta) is HostDelta and delta.complete is True)
    _check(type(delta.total_changes) is int and delta.total_changes == 1
           and type(delta.changes) is tuple and len(delta.changes) == delta.total_changes)
    for pin in (revision, candidate_revision, delta.original_revision, delta.candidate_revision):
        _check(type(pin) is str and re.fullmatch(r"[a-f0-9]{40}", pin) and pin != "0" * 40)
    _check(delta.original_revision == revision and delta.candidate_revision == candidate_revision
           and revision != candidate_revision)
    change, = delta.changes
    _check(type(change) is HostChange and all(type(field) is str for field in change))
    _check(name in ("package-lock.json", "requirements.txt") and change.kind == "modified"
           and change.old_path == change.new_path == name and change.old_mode == change.new_mode == "100644")
    _check(_hash(change.before_sha256) == before and _hash(change.after_sha256) == after and before != after)


def candidate_delta(report, *, root, candidate, revision, candidate_revision, approval, delta):
    """Match one independently pinned host change against a complete repair comparison.

    The trusted caller authenticates the original revision and its approval pair,
    pins a distinct candidate revision and supplies an unfiltered HostDelta for
    exactly those immutable checkouts. Recheck the files covered by the isolated
    comparison on both sides. The host remains responsible for excluded paths
    and complete history. Neither result authorizes delivery or running any job.

    Supply disjoint absolute Paths for the report, original and candidate trees.
    Approval is (revision, repair_evidence.sha256). Both revision pins must be
    nonzero lowercase 40-hex IDs. HostDelta requires complete=True, total_changes=1
    and a tuple containing one modified root lock or pins file, unchanged path
    and mode 100644, with raw before/after SHA-256 digests. Return "matched" only
    for a complete rescan and passing comparison. Otherwise return "unknown".
    """
    if candidate is None or type(delta) is not HostDelta:
        return "unknown"
    checks = _draft_checks(report, root=root, revision=revision, approval=approval, candidate=candidate,
                           host=(candidate_revision, delta))
    return checks.get("candidate_delta", "unknown")


def hashed_pin_delta(report, *, root, candidate, revision, candidate_revision, approval, delta):
    """Match the read-only hashed-pin proof to one complete, trusted host comparison.

    Authenticate both immutable exports and supply their distinct revisions
    independently of HostDelta. A match is evidence only, never permission to
    stage, deliver or merge a draft. Missing evidence cannot fall back to the
    local proof.
    """
    if candidate is None or type(approval) is not HashedPinApproval or type(delta) is not HostDelta:
        return "unknown"
    checks = _draft_checks(report, root=root, candidate=candidate, revision=revision, approval=approval,
                           hashed_proof=True, host=(candidate_revision, delta))
    return checks.get("hashed_pin_delta", "unknown")


class PythonMergeInputs(NamedTuple):
    """Independent host pins and local sources for one immutable GitLab merge job."""

    revision: str
    job_id: str
    brief_sha256: str
    before_sha256: str
    after_sha256: str
    declaration_sha256: str
    export_sha256: str
    python_version: str
    image: str
    releases_sha256: str
    advisories_sha256: str
    wheel_sha256: str
    releases: Path
    advisories: Path
    wheelhouse: Path


def _python_merge_job(job, trusted, reader):
    from collections import Counter
    from scripts import fleet_sources, repair_rank, sca_brief
    from scripts.reach_explain import _check, _same

    _check(job.name == trusted.job_id)
    brief, digest = reader(job / "sca-brief.json")
    _check(digest == trusted.brief_sha256)
    sca_brief._validate_decision(brief)
    _same(brief["application_calls"], dict(workflow_revision=trusted.revision,
                                            scope="syntactic_import_calls", projects=[]))
    # The producer analyzes only projects with findings. A clean job has neither
    # per-project call details nor hidden hints, even when local calls are enabled.
    _same(brief["counts"], dict.fromkeys(("affected_instances", "critical", "critical_with_path",
                                         "inconclusive", *sca_brief._ACTIONS, "package_call", "parent_call"), 0))
    fresh, digest = reader(job / "summary.json")
    fleet_sources._preflight(fresh, fleet_sources.Budget())
    _same([fresh["errors"], fresh["skipped"], fresh["applied"]], [[], [], []])
    _check(brief["verification"] == "not_run" and brief["delivery"] is None)
    _check(digest == brief["summary_sha256"] and not brief["entries"] and not brief["omitted"]
           and fresh["exit_code"] == brief["scan_exit_code"] == 0 and fresh["policy"]["triggered"] is False
           and fresh["status"] == "observed" and fresh["projects_scanned"] == 1
           and fresh["scope"] == "declarative_inventory" and not fresh.get("inventory_reused", False)
           and fresh["python_version"] == trusted.python_version and fresh["include_dev"] is True
           and fresh["coverage"] == brief["coverage"] == "partial"
           and not {"delivery", "verification", "project_directory", "repair_evidence"} & fresh.keys())
    project, = fresh["projects"]
    _check(project["manifest"] == "requirements.txt" and project["provider"] == "pinned_requirements"
           and project["update"] == "not_requested" and project["lookup_issues"] == []
           and project["status"] == "scanned" and project["artifacts"] == "project-0001"
           and project["completeness"] == "partial"
           and project["inventory_reasons"] == ["transitive_closure_not_established"])
    _same([fresh["findings"], project["findings"], fresh["versions_checked"], project["versions_checked"],
           project["instances"]], [0, 0, 1, 1, 1])
    code, _, _, candidates = repair_rank._candidates(job, 1, reader, Counter())
    _check(code == 0 and not candidates)
    folder = job / "project-0001"
    _check(reader(folder / "open-risks.json")[1] == project["open_risks_sha256"])
    for path in (job / "findings.json", folder / "findings.json", folder / "open-risks.json"):
        _same(reader(path)[0], [])
    return fresh, project, folder


def _observe_python_merge(root, merged, job, trusted, reader, inputs, *, exclude=(), hashed_approval=None):
    """Reconstruct the declared selection. Nothing here observes a running interpreter or deployment."""
    import hashlib
    import json
    import re
    from packaging.requirements import Requirement
    from scripts import checked_wheels, ci_data, discovery, evidence_bundle, isolated_tests
    from scripts.reach_explain import _check, _same

    _check(type(trusted) is PythonMergeInputs and all(type(value) is str for value in trusted[:-3]))
    _check(re.fullmatch("[0-9a-f]{40}", trusted.revision) and trusted.revision != "0" * 40
           and re.fullmatch("[1-9][0-9]{0,19}", trusted.job_id)
           and trusted.python_version == "3.11" and trusted.image == isolated_tests.PYTHON_IMAGE)
    checked = []
    for path in (root, merged, job, trusted.wheelhouse, trusted.advisories, trusted.releases):
        _check(type(path) is type(Path()) and path.is_absolute() and path.name)
        checked.append(evidence_bundle._checked(evidence_bundle._absolute(path), (*exclude, *checked),
                                                directory=len(checked) < 4))
    root, merged, job, cache, database, metadata = checked
    fresh, project, folder = _python_merge_job(job, trusted, reader)
    layout = _checkout_layout(merged)
    pin = merged / "requirements.txt"
    _check(discovery.discover(merged) == ([pin], []) and not pin.lstat().st_mode & 0o111)
    before, initial = inputs.capture(root / pin.name, inventory=True, limit=512)
    raw, current = inputs.capture(pin, inventory=True, limit=512)
    declaration, manifest = inputs.capture(merged / "requirements.in", inventory=True, limit=4096)
    _check(initial == trusted.before_sha256 and current == trusted.after_sha256 == project["input_sha256"]
           and manifest == trusted.declaration_sha256 == project["manifest_sha256"])
    if hashed_approval is not None:
        _check(project["hash_mode"] == "declared" and trusted.wheel_sha256 == hashed_approval.after_wheel_sha256
               and all(fresh[key] is None for key in ("target_os", "target_cpu", "node_version", "libc")))
        old_name, old_version = _canonical_hashed_pin(before, hashed_approval.before_wheel_sha256)
        name, version = _canonical_hashed_pin(raw, trusted.wheel_sha256)
        _check(old_name == name and old_version != version)
    else:
        exact = re.compile(rb"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*)\r?\n?")
        old, new = exact.fullmatch(before), exact.fullmatch(raw)
        _check(old and new and old[1] == new[1] and old[2] != new[2])
        name, version = (value.decode("ascii") for value in new.groups())
    line, = declaration.decode("ascii").splitlines()
    requirement = Requirement(line)
    _check(requirement.name == name and not requirement.url and not requirement.marker and not requirement.extras
           and version in requirement.specifier)
    purl = f"pkg:pypi/{name}@{version}"
    _check(project["packages"] == [purl])
    _check(inputs.capture(metadata, inventory=True)[1] == trusted.releases_sha256
           and inputs.capture(database, inventory=True)[1] == trusted.advisories_sha256)
    releases = ci_data.Releases(snapshot=metadata)
    advisories = ci_data.Advisories(snapshot=database, offline=True)
    _check(releases.info["sha256"] == trusted.releases_sha256
           and advisories.info["sha256"] == trusted.advisories_sha256 and not advisories.info["withdrawn"])
    _same(advisories.info, fresh["advisories"])
    options = dict(include_dev=True, python_version=trusted.python_version)
    plain, inventory, *_ = discovery.load_inventory(pin, **options)
    _same(reader(folder / "inventory.json")[0], inventory)
    _same(reader(folder / "sbom.json")[0], plain)
    _same(project["pin_graph"], inventory["pin_graph"])
    resolved, selection, *_ = discovery.load_inventory(pin, pin_lookup=releases.lookup, **options)
    _same(selection["pin_graph"], dict(status="resolved", reasons=[], pins=1, roots=1,
                                       reachable=1, metadata_checked=1, edges=1))
    component, = resolved["components"]
    _check(component["purl"] == purl)
    try:
        wheel = checked_wheels._select(name, version, releases.lookup, False)
        data, digest = inputs.capture(cache / wheel.filename, inventory=True, limit=checked_wheels._MAX_WHEEL)
        checked_wheels._size(wheel, len(data), checked_wheels._MAX_WHEEL)
    except checked_wheels._Blocked:
        raise ValueError("Unverified wheel") from None
    _check(digest == trusted.wheel_sha256 == wheel.sha256 and not advisories.checked(purl))
    locked = f"{name}=={version} --hash=sha256:{digest}\n".encode("ascii")
    manifest = hashlib.sha256(locked).hexdigest()
    try:
        hashes, excluded, _ = isolated_tests._snapshots(merged, [(pin, raw, before)], (None, None), set())
    except isolated_tests._Blocked:
        raise ValueError("Unverified export") from None
    _check(not excluded and hashes[0] == trusted.export_sha256 and discovery.discover(merged) == ([pin], []))
    _check(_checkout_layout(merged) == layout)
    scope = ["python-merge-v1"] if hashed_approval is None else ["hashed-python-merge-v1", *hashed_approval[:-3]]
    evidence = [*scope, *trusted[:-3], hashes[1], purl, wheel.filename, manifest, selection["pin_graph"]]
    digest = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return digest, resolved, manifest


def observe_python_merge(*, root, merged, job, trusted):
    """Return a fresh selection digest or None. The host authenticates the job and all expected values."""
    from scripts import build_calls, repair_rank

    try:
        if not all(type(path) is type(Path()) and path.is_absolute() for path in (root, merged, job)):
            return None
        reader = repair_rank._Reader(repair_rank._MAX_RUN)
        inputs = build_calls.Inputs(merged, job)
        digest, _, _ = _observe_python_merge(root, merged, job, trusted, reader, inputs)
        inputs.confirm()
        reader.confirm()
        return digest
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError):
        return None


def observe_hashed_pin_merge(report, *, root, revision, approval, merged, job, trusted):
    """Observe one approved hashed selection in a host-authenticated job, or return None."""
    if (type(approval) is not HashedPinApproval or type(trusted) is not PythonMergeInputs
            or type(revision) is not str or type(trusted.revision) is not str or trusted.revision == revision
            or any(type(path) is not type(Path()) or not path.is_absolute() or not path.name
                   for path in (root, report, merged, job))):
        return None
    checks = _draft_checks(report, root=root, revision=revision, approval=approval, candidate=merged,
                           merge=(job, trusted.revision, trusted.brief_sha256), python_observation=trusted,
                           hashed_proof=True)
    return checks.get("hashed_pin_observation")


def hashed_pin_merge(report, *, root, revision, approval, merged, merge_revision, job, brief_sha256,
                     python_observation):
    """Repeat an independent observation. A match covers only the approved selection."""
    if type(python_observation) is not tuple or len(python_observation) != 2:
        return "unknown"
    trusted, expected = python_observation
    if (type(trusted) is not PythonMergeInputs or type(expected) is not str
            or type(merge_revision) is not str or type(brief_sha256) is not str
            or type(trusted.revision) is not str or type(trusted.brief_sha256) is not str
            or trusted.revision != merge_revision or trusted.brief_sha256 != brief_sha256):
        return "unknown"
    digest = observe_hashed_pin_merge(report, root=root, revision=revision, approval=approval,
                                      merged=merged, job=job, trusted=trusted)
    return "matched" if digest == expected else "unknown"


def merged_candidate(report, *, root, revision, approval, merged, merge_revision, job, brief_sha256,
                     python_observation=None):
    """Compare one approved root repair with a trusted, independently pinned GitLab scan.

    A PythonApproval also requires (PythonMergeInputs, observation_sha256) from
    an independent observe_python_merge run. The same selection is checked again.

    The caller authenticates the repository, immutable checkouts and job provenance.
    For npm supply the approved (base revision, repair receipt digest) and the independently
    recorded SHA-256 of that merge job's sca-brief.json. The brief binds its workflow
    revision to summary.json. A self-reported digest cannot authenticate the job.
    Return "matched" for consistent evidence or "unknown". No delivery authority,
    deployment or runtime safety is implied.
    """
    import re
    from pathlib import Path

    if (any(type(path) is not type(Path()) or not path.is_absolute() or not path.name
            for path in (root, report, merged, job))
            or type(merge_revision) is not str or not re.fullmatch("[a-f0-9]{40}", merge_revision)
            or type(revision) is not str or merge_revision in (revision, "0" * 40)
            or type(brief_sha256) is not str or not re.fullmatch("[a-f0-9]{64}", brief_sha256)):
        return "unknown"
    if (type(approval) is PythonApproval) != (python_observation is not None):
        return "unknown"
    checks = _draft_checks(report, root=root, revision=revision, approval=approval, candidate=merged,
                           merge=(job, merge_revision, brief_sha256), python_observation=python_observation)
    return checks.get("merge_evidence", "unknown")


def _match_python_merge(reader, report, root, merged, merge, approved, verification, approval, observation):
    from scripts import build_calls, evidence_bundle
    from scripts.reach_explain import _check, _same

    job, revision, pin = merge
    hashed = type(approval) is HashedPinApproval
    if hashed:
        # The host records this digest, then hashed_pin_merge repeats the entire proof.
        trusted = observation
        evidence_bundle._external(job, (approval.advisories, approval.releases, approval.wheelhouse))
    else:
        _check(type(observation) is tuple and len(observation) == 2)
        trusted, expected = observation
        _check(type(expected) is str)
    inputs = build_calls.Inputs(merged, job)
    digest, bom, manifest = _observe_python_merge(root, merged, job, trusted, reader, inputs, exclude=(report,),
                                                 hashed_approval=approval if hashed else None)
    if not hashed:
        _check(digest == expected)
    _check(trusted.revision == revision and trusted.brief_sha256 == pin
           and trusted.before_sha256 == approval.before_sha256 and trusted.after_sha256 == approval.after_sha256
           and trusted.declaration_sha256 == approved["projects"][0]["manifest_sha256"]
           and trusted.export_sha256 == verification["after"]["snapshot_sha256"]
           and trusted.python_version == approved["python_version"] and trusted.image == verification["image"]
           and trusted.releases_sha256 == approved["releases"]["pypi"]["sha256"])
    _same(verification["wheel_preparation"]["after"], dict(wheels=1, manifest_sha256=manifest))
    _same(reader(report / "project-0001/proposed-sbom.json")[0], bom)
    return inputs, digest


def _validate_merge_job(reader, report, root, merged, merge, approved, proposal, manifest):
    """Use the same bounded reader and final confirmations for both immutable reports."""
    from collections import Counter
    from scripts import evidence_bundle, fleet_sources, repair_rank, sca_brief
    from scripts.reach_explain import _check, _same

    job, revision, pin = merge
    job = evidence_bundle._checked(evidence_bundle._absolute(job), (root, report), directory=True)
    _check(not merged.is_relative_to(job))
    if job.is_relative_to(merged):
        _check(job.parent == merged / ".depreach-ci" and job.name.isascii() and job.name.isdecimal())
    brief, digest = reader(job / "sca-brief.json")
    _check(digest == pin)
    sca_brief._validate_decision(brief)
    _same(brief["application_calls"], dict(workflow_revision=revision, scope="syntactic_import_calls", projects=[]))
    fresh, digest = reader(job / "summary.json")
    _check(brief["summary_sha256"] == digest and brief["scan_exit_code"] == 0 and not brief["entries"]
           and not brief["omitted"] and brief["coverage"] == "complete_for_inputs"
           and brief["verification"] == "not_run" and brief["delivery"] is None)
    fleet_sources._preflight(fresh, fleet_sources.Budget())
    project, = fresh["projects"]
    _check(fresh["coverage"] == "complete_for_inputs" and not fresh["skipped"] and not fresh["findings"]
           and "project_directory" not in fresh and "project_directory" not in approved
           and "verification" not in fresh and "repair_evidence" not in fresh
           and approved["advisories"]["source"] == "osv" and approved["advisories"]["mode"] == "snapshot")
    for field in ("advisories", "node_version", "target_os", "target_cpu", "libc", "include_dev"):
        _same(fresh[field], approved[field])
    rescan = proposal["rescan"]
    _check(project["manifest"] == "package-lock.json" and project["provider"] == "npm"
           and project["update"] == "not_requested" and project["completeness"] == "complete"
           and not project["inventory_reasons"] and not project["lookup_issues"] and not project["findings"]
           and project["manifest_sha256"] in (None, manifest)
           and project["input_sha256"] == rescan["input_sha256"] and project["instances"] == rescan["instances"]
           and fresh["versions_checked"] == project["versions_checked"] == len(project["packages"])
           == rescan["versions_checked"])
    # Revalidate the fresh inventory, policy and rollup. The approved SBOM was
    # already reconstructed from per-location repair actions by repair_changes.
    code, _, _, candidates = repair_rank._candidates(job, 1, reader, Counter())
    _check(code == 0 and not candidates)
    folder = job / "project-0001"
    for path in (job / "findings.json", folder / "findings.json", folder / "open-risks.json"):
        _same(reader(path)[0], [])
    _check(reader(folder / "open-risks.json")[1] == project["open_risks_sha256"])
    _same(reader(folder / "sbom.json")[0], reader(report / "project-0001/proposed-sbom.json")[0])
    inventory, _ = reader(folder / "inventory.json")
    _check(inventory["provider"] == "npm" and inventory["evidence"] == "lockfile"
           and inventory["version_range_validation"] == "checked_supported_ranges"
           and inventory["input_sha256"] == project["input_sha256"] and inventory["completeness"] == "complete"
           and inventory["reasons"] == [] and inventory["include_dev"] is fresh["include_dev"]
           and inventory["installed_tree_verified"] is False and inventory["source_artifacts_verified"] is False)
    _same(inventory["selection"], dict(omit_dev=not fresh["include_dev"], omit_optional=False,
                                       target_os=fresh["target_os"], target_cpu=fresh["target_cpu"],
                                       node_version=fresh["node_version"], libc=fresh["libc"]))


def prepare_candidate(*, root, output, revision, advisories, releases, cache, profile, approval, mitigations=None):
    """Run one trusted offline repair comparison and return an approved immutable proposal or None.

    The caller provides a fresh external output directory, local snapshots,
    cached archives and an immutable authenticated checkout. The built-in
    isolated checker runs project tests. No candidate is staged or delivered.
    After the ordinary reports are complete, approval() must independently
    supply the approved (revision, receipt digest) pair or decline with None.
    Supply the current external mitigations policy when applicable. Conflicting
    evidence requires reassessment before requesting approval or returning bytes.
    Never authorize a receipt solely because this run produced it.
    """
    from pathlib import Path
    import re
    from scripts import ci, discovery, evidence_bundle

    if (type(revision) is not str or not re.fullmatch(r"[a-f0-9]{40}", revision) or revision == "0" * 40
            or not callable(approval) or type(profile) is not str or profile not in ("node:test", "unittest", "pytest")):
        return None
    try:
        paths = (root, output, advisories, releases, cache)
        if mitigations is not None:
            paths += (mitigations,)
        for path in paths:
            if type(path) is not type(Path()) or not path.is_absolute() or not path.name:
                return None
            evidence_bundle._absolute(path)
        root = evidence_bundle._checked(root, (), directory=True)
        discovery.check_path(output, allow_missing=True)
        output = output.resolve()
        evidence_bundle._external(output, (root,))
        external = (root, output)
        advisories = evidence_bundle._checked(advisories, external, directory=False)
        releases = evidence_bundle._checked(releases, external, directory=False)
        cache = evidence_bundle._checked(cache, external, directory=True)
        name = "package-lock.json" if profile == "node:test" else "requirements.txt"
        if discovery.discover(root) != ([root / name], []):
            return None
        argv = [str(root), "--offline", "--output", str(output), "--advisories", str(advisories)]
        if mitigations is not None:
            policy = evidence_bundle._checked(mitigations, external, directory=False)
            argv += ["--mitigations", str(policy)]
        if profile == "node:test":
            argv += ["--npm-releases", str(releases), "--verify-node", "--npm-archive-cache", str(cache)]
        else:
            argv += ["--releases", str(releases), "--verify-python", profile, "--wheelhouse", str(cache)]
        return ci._main(argv, candidate_request=(revision, approval))
    except (ValueError, TypeError, OSError, RuntimeError, OverflowError):
        return None


def request_draft(*, root, output, revision, advisories, releases, cache, profile, approval,
                  stage, lookup, request_once, mitigations=None):
    """Run one trusted local repair and hand a verified identity to a repository-scoped host.

    stage(proposal) must return an immutable disposable checkout, its authenticated
    revision and the full independent HostDelta. Reuse the same revision on retry.
    lookup(identity) must confirm presence or absence with a bool. request_once
    must atomically deduplicate, check delivery permission and return True on
    confirmation. Neither callback receives proposal bytes. Unknown delivery
    requires reconciliation. Never retry by issuing a blind second request.
    """
    from pathlib import Path

    if not all(map(callable, (approval, stage, lookup, request_once))):
        return "refused"
    approved = None

    def authorize():
        nonlocal approved
        approved = approval()
        return approved

    proposal = prepare_candidate(root=root, output=output, revision=revision, advisories=advisories,
                                 releases=releases, cache=cache, profile=profile, approval=authorize,
                                 mitigations=mitigations)
    if proposal is None:
        return "refused"
    try:
        candidate, pin, delta = stage(proposal)
        if type(candidate) is not type(Path()):
            return "refused"

        def current():
            pair = approval()
            valid = (type(pair) is PythonApproval and type(approved) is PythonApproval
                     and all(type(v) is str for v in pair[:4]) and type(pair.advisories) is type(Path()))
            if type(approved) is tuple:
                valid = type(pair) is tuple and len(pair) == 2 and all(type(v) is str for v in pair)
            return (valid and pair == approved and candidate_delta(
                        output, root=root, candidate=candidate, revision=revision, candidate_revision=pin,
                        approval=pair, delta=delta) == "matched")

        if not current():
            return "refused"
    except Exception:
        return "refused"

    identity = (revision, pin, approved[1])
    try:
        exists = lookup(identity)
    except Exception:
        return "unknown"
    if exists is True:
        return "existing"
    if exists is not False:
        return "unknown"
    # The lookup can take time. Revalidate before asking the host to deliver.
    try:
        if not current():
            return "refused"
    except Exception:
        return "refused"
    try:
        return "confirmed" if request_once(identity) is True else "unknown"
    except Exception:
        return "unknown"


def request_hashed_pin_draft(report, *, root, candidate, revision, candidate_revision, delta, approval,
                             delivery, instance, ledger, current, get_page, create, observe):
    """Request one draft with a fixed wheel checklist for an authenticated, already staged pin.

    The host owns both immutable exports, the complete comparison, protected ledger,
    live approvals and all transport. No staging, execution or credentials here.
    """
    return _request_hashed_pin_draft(
        report, root=root, candidate=candidate, revision=revision, candidate_revision=candidate_revision,
        delta=delta, approval=approval, delivery=delivery, instance=instance, ledger=ledger, current=current,
        get_page=get_page, create=create, observe=observe, https=False)


def request_hashed_pin_draft_https(report, *, root, candidate, revision, candidate_revision, delta,
                                   approval, delivery, instance, ledger, current, read_connect,
                                   write_connect, authenticated_record):
    """Use dedicated host TLS connections and independent evidence for one staged pin."""
    from scripts import gitlab_observe

    if not all(map(callable, (read_connect, write_connect, authenticated_record))):
        return "refused"

    def observe():
        return gitlab_observe.observe_draft(
            instance=instance, approved=delivery, creation=authenticated_record(delivery),
            current=current, connect=read_connect)

    return _request_hashed_pin_draft(
        report, root=root, candidate=candidate, revision=revision, candidate_revision=candidate_revision,
        delta=delta, approval=approval, delivery=delivery, instance=instance, ledger=ledger, current=current,
        get_page=read_connect, create=write_connect, observe=observe, https=True)


def _request_hashed_pin_draft(report, *, root, candidate, revision, candidate_revision, delta, approval,
                              delivery, instance, ledger, current, get_page, create, observe, https):
    import re
    from scripts import evidence_bundle, gitlab_create, gitlab_lookup
    from scripts.gitlab_ledger import DraftLedger

    if (type(delivery) is not gitlab_create.DraftApproval or type(ledger) is not DraftLedger
            or type(instance) is not str or not all(map(callable, (approval, current, get_page, create, observe)))
            or any(type(path) is not type(Path()) or not path.is_absolute() for path in (root, candidate, report))):
        return "refused"
    try:
        # Validate the delivery scope before exposing even a read-only lookup to the host.
        host = re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::([1-9][0-9]{0,4}))?", instance)
        source, target = delivery.source_branch, delivery.target_branch
        if (not host or int(host[1] or "0") > 65535 or type(delivery.instance) is not str
                or delivery.instance != instance or delivery.project_id != ledger.project_id
                or not gitlab_lookup._valid_inputs(delivery.project_id, source, target, candidate_revision)
                or not gitlab_create._branch(source) or not gitlab_create._branch(target)):
            return "refused"
        approved = approval()
        if type(approved) is not HashedPinApproval:
            return "refused"
        identity = (revision, candidate_revision, approved.receipt_sha256)
        if ledger._key(identity) != ledger._key(delivery.identity):
            return "refused"
        database = evidence_bundle._absolute(ledger.path)
        excluded = (root, candidate, report, approved.advisories, approved.releases, approved.wheelhouse)
        evidence_bundle._external(database, excluded)

        def recheck(proof):
            state = current()
            if (gitlab_create._current(state, delivery) and type(proof) is HashedPinApproval
                    and proof == approved and hashed_pin_delta(
                        report, root=root, candidate=candidate, revision=revision,
                        candidate_revision=candidate_revision, approval=proof, delta=delta) == "matched"):
                # The export comparison can take time. Refresh live refs after it for the TLS sender.
                if https:
                    state = current()
                    if not gitlab_create._current(state, delivery):
                        return None
                return state
            return None

        if recheck(approved) is None:
            return "refused"
    except Exception:
        return "refused"

    try:
        ledger = DraftLedger(evidence_bundle._checked(database, excluded), delivery.project_id)
        if https:
            from scripts import gitlab_read
            exists = gitlab_read.lookup_for_request(
                identity, ledger=ledger, instance=instance, approved=delivery, current=current, connect=get_page)
        else:
            exists = gitlab_lookup.lookup_for_request(
                identity, approved_identity=delivery.identity, ledger=ledger, get_page=get_page,
                project_id=delivery.project_id, source_branch=source, target_branch=target)
    except Exception:
        return "unknown"
    if exists is not False:
        return "existing" if exists is True else "unknown"
    try:
        if recheck(approval()) is None:
            return "refused"
    except Exception:
        return "refused"
    try:
        # Recheck inside the durable reservation too. Failure now needs reconciliation.
        options = dict(ledger=ledger, instance=instance, approved=delivery, current=lambda: recheck(approval()),
                       observe=observe, include_description=True, review_kind="python-hash-pin")
        if https:
            from scripts import gitlab_write
            sent = gitlab_write.request_once(identity, connect=create, **options)
        else:
            sent = gitlab_create.request_once(identity, create=create, **options)
        return "confirmed" if sent is True else "unknown"
    except Exception:
        return "unknown"


def _check_assessment(report, summary, reader):
    """Reuse the brief's decision and expiry checks before a trusted handoff."""
    from scripts import sca_brief
    from scripts.reach_explain import _check, _hash

    if "mitigations_sha256" not in summary:
        return
    _hash(summary["mitigations_sha256"])
    project, = summary["projects"]
    folder = report / "project-0001"
    rows, _ = reader(folder / "findings.json")
    plan, _ = reader(folder / "plan.json")
    risks, digest = reader(folder / "open-risks.json")
    _check(digest == project["open_risks_sha256"])
    sca_brief._validate_risks(summary, rows, plan, risks)
    _check(all(risk["fix_status"] != "conflicting" and risk["mitigation_status"] != "ambiguous" for risk in risks))


def _finish_candidate(report, root, output, proposals, request):
    """Keep retained bytes inside this process until the host independently approves the completed run."""
    revision, approve = request
    if (report.get("exit_code") != 0 or report.get("verification") != "passed"
            or (report.get("coverage") != "complete_for_inputs" and not _python_scope(report)) or len(proposals) != 1
            or "repair_evidence" not in report or report.get("applied") != [] or "delivery" in report):
        return None
    digest = report["repair_evidence"]["sha256"]
    try:
        if "mitigations_sha256" in report:
            from scripts import repair_rank
            reader = repair_rank._Reader(repair_rank._MAX_RUN)
            _check_assessment(output, report, reader)
            reader.confirm()
        approval = approve()
    except Exception:
        return None
    pair = approval[:2] if type(approval) is PythonApproval else approval
    if (type(pair) is not tuple or len(pair) != 2 or any(type(value) is not str for value in pair)
            or pair != (revision, digest)):
        return None
    return select_proposal(output, root=root, revision=revision, approval=approval, proposals=proposals)


def select_proposal(report, *, root, revision, approval, proposals):
    """Select one retained (absolute Path, before bytes, after bytes) tuple for a trusted host.

    Supply the immutable tuple of proposals retained by the local repair caller
    and independently authenticate the checkout revision and receipt as for
    draft_prerequisites. Keep the checkout and report immutable. A result is
    (root filename, original bytes, proposed bytes) or None. Keep it in memory.
    No staging, execution, delivery permission or report reconstruction is implied.
    """
    if type(proposals) is not tuple or len(proposals) != 1:
        return None
    item, = proposals
    if type(item) is not tuple or len(item) != 3:
        return None
    _, before, after = item
    if type(before) is not bytes or type(after) is not bytes or not 0 < len(after) <= 16 * 1024 * 1024:
        return None
    checks = _draft_checks(report, root=root, revision=revision, approval=approval, retained=item)
    name = checks.get("selected")
    if name is None:
        return None
    return name, before, after


def _checkout_layout(tree):
    """Bound a pass over directory identities and names. Immutable checkouts are still required."""
    import os
    import stat
    from scripts import discovery
    from scripts.reach_explain import _check

    remaining = discovery.MAX_FILES
    pending = [(tree, 0)]
    layout = {}
    while pending:
        parent, depth = pending.pop()
        discovery.check_path(parent)
        info = parent.lstat()
        _check(stat.S_ISDIR(info.st_mode) and not discovery.redirected(info))
        entries = {}
        with os.scandir(parent) as children:
            for child in children:
                remaining -= 1
                _check(remaining >= 0)
                if child.name in discovery.EXCLUDED:
                    continue
                state = child.stat(follow_symlinks=False)
                _check(not discovery.redirected(state))
                entries[child.name] = state.st_mode
                if stat.S_ISDIR(state.st_mode):
                    _check(depth < discovery.MAX_DEPTH)
                    pending.append((parent / child.name, depth + 1))
        layout[parent] = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, entries)
    return layout


def _draft_checks(report, *, root, revision, approval, candidate=None, host=None, retained=None, merge=None,
                  python_observation=None, hashed_proof=False):
    from collections import Counter
    import hashlib
    import re
    from scripts import build_calls, discovery, evidence_bundle, npm_inventory, repair_rank
    from scripts.reach_explain import _check, _hash

    unknown = dict.fromkeys(("binding", "scope", "inputs", "comparison", "rescan"), "unknown")
    try:
        if hashed_proof:
            _check(type(approval) is HashedPinApproval and candidate is not None and retained is None)
            if merge is not None:
                _check(host is None and type(python_observation) is PythonMergeInputs)
            else:
                _check(python_observation is None)
        python_approval = hashed_proof or type(approval) is PythonApproval
        _check(python_approval or (type(approval) is tuple and len(approval) == 2))
        original, digest = approval[:2]
        _check(type(original) is str and type(revision) is str and revision == original
               and re.fullmatch(r"[a-f0-9]{40}", revision) and revision != "0" * 40)
        _hash(digest)
        _check(report.is_absolute() and root.is_absolute() and root.name and report.name)
        root = evidence_bundle._checked(evidence_bundle._absolute(root), (), directory=True)
        report = evidence_bundle._checked(evidence_bundle._absolute(report), (root,), directory=True)
        reader = repair_rank._Reader(repair_rank._MAX_RUN)
        summary, _ = reader(report / "summary.json")
        _check(summary["repair_evidence"]["sha256"] == digest and not summary["errors"] and not summary["skipped"])
        project, = summary["projects"]
        npm = project["provider"] == "npm"
        _check(not python_approval or (not npm and (retained is not None or candidate is not None)))
        name = {"npm": "package-lock.json", "pinned_requirements": "requirements.txt"}[project["provider"]]
        _check(project["manifest"] == name and project["update"] == "proposed")
        # Reuse the complete receipt, inventory, repair_changes and repair_checks
        # validation on one reader. No priority score or candidate flag is authority.
        repair_rank._candidates(report, 1, reader, Counter())
        proposal, _ = reader(report / "project-0001" / "proposal.json")
        if candidate is not None:
            _check(candidate.is_absolute() and candidate.name
                   and summary["applied"] == [] and "delivery" not in summary)
            candidate = evidence_bundle._checked(evidence_bundle._absolute(candidate), (root, report), directory=True)
        trees = (root, candidate) if candidate is not None else (root,) if retained is not None else ()
        if trees:
            _check_assessment(report, summary, reader)
        layouts = {tree: _checkout_layout(tree) for tree in trees}
        paths, gaps = discovery.discover(root)
        _check(paths == [root / name] and not gaps)
        inputs = build_calls.Inputs(root, report)
        raw, before = inputs.capture(root / name, inventory=True)
        _check(before == proposal["before_sha256"])
        if npm:
            package, manifest = inputs.capture(root / "package.json", inventory=True)
            options = dict(omit_dev=not summary["include_dev"], omit_optional=False,
                           target_os=summary["target_os"], target_cpu=summary["target_cpu"])
            # npm binds both declarations and the selected environment in input_sha256.
            _check(project["manifest_sha256"] in (None, manifest)
                   and npm_inventory.input_digest(package, raw, options) == project["input_sha256"])
        else:
            _check(before == project["input_sha256"])
            roots = root / "requirements.in"
            if project["manifest_sha256"] is None:
                _check(not repair_rank._exists(roots))
            elif not python_approval:
                _check(inputs.capture(roots, inventory=True)[1] == project["manifest_sha256"])
        result = dict(unknown, binding="confirmed", scope="confirmed", inputs="confirmed")
        if summary.get("verification") == "passed" and ("node_checks" if npm else "python_checks") in summary:
            _check(proposal["apply_eligible"] is True)
            result["comparison"] = "passed"
        elif summary.get("verification") == "failed":
            result["comparison"] = "failed"
        rescan = proposal["rescan"]
        if (summary["coverage"] == "complete_for_inputs" and project["completeness"] == "complete"
                and rescan["completeness"] == "complete" and rescan["instances"] == project["instances"]
                and rescan["status"] == "passed" and not rescan["remaining"] and rescan["removed"]):
            result["rescan"] = "passed"
        if trees:
            if retained is not None:
                path, original_bytes, updated = retained
                _check(type(path) is type(root) and str(path) == str(root / name))
                _check(summary["applied"] == [] and "delivery" not in summary and summary["exit_code"] == 0)
                _check(original_bytes == raw and updated != raw)
                after = hashlib.sha256(updated).hexdigest()
            else:
                _check(discovery.discover(candidate) == ([candidate / name], []))
                updated, after = inputs.capture(candidate / name, inventory=True)
                if npm:
                    _check(inputs.capture(candidate / "package.json", inventory=True)[0] == package)
                elif project["manifest_sha256"] is not None:
                    _check(inputs.capture(candidate / "requirements.in", inventory=True)[1] == project["manifest_sha256"])
                else:
                    _check(not repair_rank._exists(candidate / "requirements.in"))
            _check(after == proposal["after_sha256"])
            if python_approval:
                if candidate is not None:
                    evidence_bundle._external(approval.advisories, (candidate,))
                _python_rescan(reader, report, root, inputs, summary, proposal, approval, raw, updated,
                               candidate=candidate)
                result["rescan"] = "passed"
            verify_exports = python_approval or (npm and host is not None)
            if verify_exports:
                verification, _ = reader(report / "verification.json")
            if retained is not None:
                _check(result["comparison"] == result["rescan"] == "passed")
            if npm:
                _check(npm_inventory.input_digest(package, updated, options) == rescan["input_sha256"])
            elif retained is not None:
                _check(after == rescan["input_sha256"])
            if merge is not None:
                _check(result["comparison"] == result["rescan"] == "passed" and summary["exit_code"] == 0)
                if npm:
                    _validate_merge_job(reader, report, root, candidate, merge, summary, proposal, manifest)
                else:
                    _check(python_approval)
                    observed, observation_digest = _match_python_merge(
                        reader, report, root, candidate, merge, summary, verification, approval, python_observation)
            if host is not None:
                candidate_revision, delta = host
                _validate_host_delta(delta, revision=revision, candidate_revision=candidate_revision,
                                     name=name, before=before, after=after)
                _check(result["comparison"] == result["rescan"] == "passed")
            for tree in trees:
                _check(discovery.discover(tree) == ([tree / name], []))
                if not npm and project["manifest_sha256"] is None:
                    _check(not repair_rank._exists(tree / "requirements.in"))
            # Discovery can take time. Recheck report and checkout bytes after the last walk.
            for path, state in reader.states.items():
                _check(discovery.declaration_digest(path, state[2], expected_file=state[:2]) == reader.files[path][1])
        inputs.confirm()
        reader.confirm()
        if trees:
            # One side may change while the other is being walked or confirmed.
            for tree, layout in layouts.items():
                if verify_exports:
                    _verified_tree(tree, name, raw, updated, verification, staged=tree == candidate)
                _check(_checkout_layout(tree) == layout)
            inputs.confirm()
            for tree in trees:
                if npm:
                    _check(not repair_rank._exists(tree / "requirements.txt"))
                elif project["manifest_sha256"] is None:
                    _check(not repair_rank._exists(tree / "requirements.in"))
            if merge is not None and python_approval:
                observed.confirm()
                reader.confirm()
            if hashed_proof:
                _check(result["comparison"] == result["rescan"] == "passed")
                if merge is not None:
                    return {"hashed_pin_observation": observation_digest}
                if host is not None:
                    return {"hashed_pin_delta": "matched"}
                return {"hashed_pin": "verified"}
            if retained is not None:
                result["selected"] = name
            else:
                result["candidate_files"] = "matched"
            if host is not None:
                result["candidate_delta"] = "matched"
            if merge is not None:
                result["merge_evidence"] = "matched"
        return result
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError):
        return unknown


class _PinnedCalls:
    """Replay only the producer's visible tie breakers. Never resolve a checkout or open a source file."""

    index = None

    def __init__(self, brief):
        import re
        from scripts.reach_explain import _check

        calls = brief["application_calls"]
        _check(type(calls) is dict and type(calls["projects"]) is list)
        self.revision = calls["workflow_revision"]
        _check(type(self.revision) is str and re.fullmatch("[0-9a-f]{40}", self.revision)
               and self.revision != "0" * 40 and calls["scope"] == "syntactic_import_calls")
        self.records = calls["projects"]
        self.omitted_with_sources = 0
        self.projects = []
        self.hints = {}
        for entry in brief["entries"]:
            key = entry["project_index"], entry["finding_index"], entry["component_ref"]
            _check(all(type(i) is int and i > 0 for i in key[:2]) and type(key[2]) is str and key not in self.hints)
            self.hints[key] = entry["application"]

    def start(self, number, project, bom, summary):
        from scripts import auto_evidence, sca_brief
        from scripts.reach_explain import _check, _hash, _same

        record = self.records[len(self.projects)]
        files, gaps = record["files"], record["gaps"]
        _check(type(files) is int and 0 <= files <= auto_evidence._MAX_FILES and type(gaps) is list
               and all(type(gap) is str and gap for gap in gaps) and len(gaps) == len(set(gaps)))
        expected = dict(project_index=number, manifest=project["manifest"], input_sha256=project["input_sha256"],
                        files=files, gaps=gaps)
        if files:
            expected["snapshot_sha256"] = _hash(record["snapshot_sha256"])
        else:
            _check(bool(gaps))
        _same(record, expected)
        self.projects.append(expected)
        self.can_supply_sites = sca_brief._capture_can_supply_sites(files, gaps, project["provider"])
        self.number, self.position, self.previous = number, 0, None

    def match(self, row, ref):
        from scripts.reach_explain import _check, _hash

        if row is not self.previous:
            self.previous = row
            self.position += 1
        key = self.number, self.position, ref
        if key not in self.hints:
            # Omitted installations get the lowest hint rank. They still compete on every scan field.
            if self.can_supply_sites:
                self.omitted_with_sources += 1
            return {"kind": "unknown", "sites": []}
        hint = self.hints[key]
        _check(type(hint) is dict and set(hint) == {"kind", "sites"})
        kind, sites = hint["kind"], hint["sites"]
        _check(kind in ("package_call", "parent_call", "unsupported", "unknown")
               and type(sites) is list and len(sites) <= 5
               and bool(sites) == (kind in ("package_call", "parent_call")))
        project = self.projects[-1]
        _check((kind == "unsupported") == (project["gaps"] == ["unsupported_manifest"]))
        for site in sites:
            _check(project["files"] and type(site) is dict
                   and set(site) == {"file", "line", "package", "symbol", "source_sha256"}
                   and all(type(site[name]) is str and site[name] for name in ("package", "symbol", "file"))
                   and type(site["line"]) is int and site["line"] > 0)
            _hash(site["source_sha256"])
        return hint


def _validate_pinned_brief(root, reader, brief):
    from scripts import sca_brief
    from scripts.reach_explain import _check, _same

    try:
        calls = _PinnedCalls(brief) if "application_calls" in brief else None
        baseline = sca_brief._brief(root, reader, calls)
        if calls:
            summary, _ = reader(root / "summary.json")
            sca_brief._validate_call_sites(brief, summary)
            # Only aggregate hint counts survive outside the preview.
            hidden = 0
            for kind in ("package_call", "parent_call"):
                total = brief["counts"][kind]
                visible = baseline["counts"][kind]
                _check(type(total) is int and total >= visible)
                hidden += total - visible
                baseline["counts"][kind] = total
            _check(hidden <= calls.omitted_with_sources <= baseline["omitted"])
        _same(brief, baseline)
    except (KeyError, TypeError, IndexError, AttributeError, RecursionError, OverflowError):
        raise ValueError("Invalid pinned brief") from None


def _brief_selection(root, fingerprint):
    """Bind the producer ranking to the original scan without opening checkout sources."""
    import os
    from scripts import action_explain, fleet_sources, repair_rank, sca_brief

    require = action_explain._require
    saved = repair_rank._Reader(sca_brief._MAX_BRIEF_BYTES)
    brief, digest = saved(root / "sca-brief.json")
    require(digest == os.environ.pop("DEPREACH_AI_BRIEF_SHA256", ""))
    sca_brief._validate_decision(brief)
    require(brief["summary_sha256"] == fingerprint.hex())
    reader = fleet_sources._Reader(root, fleet_sources.Budget())
    _validate_pinned_brief(root, reader, brief)
    priority = []
    if brief["entries"]:
        top = brief["entries"][0]
        number, index = top["project_index"], top["finding_index"]
        summary, _ = reader(root / "summary.json")
        require(type(number) is int and 1 <= number <= len(summary["projects"]))
        project = summary["projects"][number - 1]
        rows, _ = reader(root / f"project-{number:04d}" / "findings.json")
        require(type(index) is int and 1 <= index <= len(rows))
        row = rows[index - 1]
        require(row["manifest"] == project["manifest"] and row["purl"] == top["purl"]
                and row["cve"] == top["advisory"] and row["component_refs"].count(top["component_ref"]) == 1)
        priority.append((number, index))

    def confirm():
        reader.confirm()
        saved.confirm()

    confirm()
    return priority, confirm


def _prioritized_review(root, fingerprint, code, provider, model):
    """Use the ordinary dependency packet and budgets. Only local indices affect selection."""
    import json
    from types import SimpleNamespace
    from scripts import action_explain, ci_explain, dependency_explain, explain_html

    priority, confirm = _brief_selection(root, fingerprint)
    actual, packets, omitted = dependency_explain.packets(root, 1, priority=priority)
    action_explain._require(actual == code and [item[:2] for item in packets] == priority)
    confirm()
    options = SimpleNamespace(provider=provider, model=model, scope="dependencies", dry_run=False,
                              max_tokens=500, max_total_tokens=500, max_input_chars=12000, timeout=10)
    data = ci_explain._explain(options, actual, packets, omitted)
    confirm()
    return json.dumps(data), explain_html.render(data), priority, confirm


def _review_coverage(root, fingerprint, data, priority=None):
    """Count findings and their installation references, never model-provided totals."""
    from scripts import action_explain, fleet_sources

    require = action_explain._require
    # Bind the totals to the same summary and rollup validated by the dependency reader.
    reader = fleet_sources._Reader(root, fleet_sources.Budget())
    summary, digest = reader(root / "summary.json")
    require(digest == fingerprint.hex() and summary["coverage"] in ("partial", "complete_for_inputs"))
    rows, checksum = reader(root / "findings.json")
    require(checksum == summary["findings_sha256"] and len(rows) == summary["findings"])
    reader.confirm()
    attempts = len(data["entries"])
    require(all(type(count) is int and count >= 0 for count in data["omitted"].values()))
    require(sum(data["omitted"].values()) == len(rows) - attempts)
    usable = selected = 0
    if attempts:
        entry, = data["entries"]
        first = next((i for i, project in enumerate(summary["projects"], 1) if project["findings"]), None)
        expected, = priority if priority is not None else [(first, 1)]
        number, index = expected
        require(type(entry["project_index"]) is int and entry["project_index"] == number
                and type(entry["finding_index"]) is int and entry["finding_index"] == index
                and 1 <= number <= len(summary["projects"]) and 1 <= index <= summary["projects"][number - 1]["findings"])
        require(entry["status"] in ("completed", "error"))
        usable = int(entry["status"] == "completed")
        require(bool(usable) == ("opinion" in entry))
        offset = sum(project["findings"] for project in summary["projects"][:number - 1])
        selected = len(rows[offset + index - 1]["component_refs"])
    total = sum(len(row["component_refs"]) for row in rows)
    return {
        "scan_coverage": summary["coverage"], "skipped_inputs": len(summary["skipped"]),
        "findings": len(rows), "attempted": attempts, "usable": usable, "skipped": len(rows) - attempts,
        "finding_installations": total, "attempted_installations": selected,
        "usable_installations": selected * usable, "skipped_installations": total - selected,
    }


def _coverage_notice(counts):
    return (
        '<p id="review-coverage" class="notice"><strong>Dependency review coverage</strong><br>'
        f'Review attempts {counts["attempted"]} of {counts["findings"]}. '
        f'Findings with usable advice {counts["usable"]}. Skipped findings {counts["skipped"]}. '
        f'Installation references in findings with advice {counts["usable_installations"]} '
        f'of {counts["finding_installations"]}. Each installation counts once per finding. '
        f'Scanner coverage {counts["scan_coverage"]}. Skipped inputs {counts["skipped_inputs"]}. '
        'Unavailable inputs are outside these finding counts. Advice applies only to the listed finding.</p>'
    )


def _review_dependencies(args, stream):
    """Run only in the isolated review process. Keep provider output private until validated."""
    import html
    import json
    import os
    from pathlib import Path
    import re
    import tempfile
    from scripts import action_explain as explain, ai_review, ci_explain, evidence_bundle

    report, status, provider, model, *options = args
    require = explain._require
    require(not options or options == ["--prioritize-brief"])
    require(os.environ.pop("DEPREACH_AI_TRUSTED_PUSH", "") == "1" and valid_review(provider, model))
    require(status in ("0", "1", "3") and Path(report).is_absolute())
    root = evidence_bundle._checked(evidence_bundle._absolute(Path(report)), (), directory=True)
    raw = stream.read(4098)
    require(re.fullmatch(rb"[!-~]{8,4096}\n", raw))
    key = raw[:-1].decode("ascii")
    require(not key.lower().startswith((*explain._GITHUB_PREFIXES, "glpat-", "glrt-", "gldt-", "glcbt-")))
    require(key not in model and not any(name in os.environ for name in explain._PROVIDER_KEYS))
    code, fingerprint, scope = explain._summary(root, {key}, "dependencies")
    require(code == int(status))
    variable = ai_review.PROVIDERS[provider][1]
    destinations = [root / name for name in explain._OUTPUTS]
    # Do not leave empty public artifacts if the host timeout stops a provider request.
    for path in destinations:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise FileExistsError
    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder)
        require(not stage.resolve().is_relative_to(root))
        files = [stage / name for name in explain._OUTPUTS]
        argv = [str(root), "--scope", "dependencies", "--provider", provider, "--model", model,
                "--output", str(files[0]), "--html", str(files[1]), "--limit", "1", "--max-input-chars", "12000",
                "--max-tokens", "500", "--max-total-tokens", "500", "--timeout", "10"]
        priority = None
        os.environ[variable] = key
        try:
            if options:
                text, page, priority, confirm = _prioritized_review(root, fingerprint, code, provider, model)
            else:
                require(ci_explain.main(argv) == 0)
                text, page = (explain._read(path, explain._MIB).decode("utf-8") for path in files)
        finally:
            os.environ.pop(variable, None)
        data = explain._document(text, {key})
        require(data["format"] == "depreach.explain" and data["scope"] == scope and data["provider"] == provider
                and data["model"] == model and data["dry_run"] is False and data["advisory_only"] is True
                and data["includes_code"] is False and data["scan_unchanged"] is True
                and type(data["scan_exit_code"]) is int and data["scan_exit_code"] == code
                and data["status"] in ("completed", "partial") and len(data["entries"]) <= 1
                and data["reserved_output_tokens"] == len(data["entries"]) * 500 and data["input_chars"] <= 12000)
        counts = _review_coverage(root, fingerprint, data, priority)
        data["review_coverage"] = counts
        text = json.dumps(data, indent=2)
        require(page.count("<main>") == 1)
        page = page.replace("<main>", "<main>" + _coverage_notice(counts), 1)
        require(max(len(value.encode("utf-8")) for value in (text, page)) <= explain._MIB)
        explain._document(text, {key})
        explain._clean(page, {key})
        explain._clean(html.unescape(page), {key})
        require(explain._summary(root, {key}, scope) == (code, fingerprint, scope))
        if options:
            confirm()
        with ci_explain._outputs(*destinations) as outputs:
            outputs[0].write(text)
            outputs[1].write(page)
    # Omitted findings are normal at a one-request limit.
    return 3 if any(entry["status"] == "error" for entry in data["entries"]) else 0


def _private_review(args):
    from contextlib import redirect_stderr, redirect_stdout
    import os
    import sys

    try:
        if not sys.flags.isolated or not sys.dont_write_bytecode:
            return 4
        with open(os.devnull, "w", encoding="utf-8") as sink, redirect_stdout(sink), redirect_stderr(sink):
            return _review_dependencies(args, sys.stdin.buffer)
    except (Exception, SystemExit):
        return 4


def _checklist_args(argv, *, merge=False):
    import argparse
    from pathlib import Path
    import re
    from scripts import evidence_bundle
    from scripts.reach_explain import _check, _hash

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError("invalid_checklist_arguments")

    parser = Parser(prog="scripts.gitlab_sca", add_help=False, allow_abbrev=False)
    options = ["--checkout", "--checkout-revision", "--approved-revision", "--approved-evidence-sha256"]
    if merge:
        options += ["--merged-candidate", "--merged-checkout", "--merge-revision", "--merge-job",
                    "--approved-brief-sha256"]
    else:
        options.append("--draft-prerequisites")
        parser.add_argument("--candidate-directory", action="append")
    for option in options:
        parser.add_argument(option, required=True, action="append")
    args = parser.parse_args(argv)
    current, = args.checkout_revision
    original, = args.approved_revision
    digest, = args.approved_evidence_sha256
    for revision in (current, original):
        _check(re.fullmatch(r"[a-f0-9]{40}", revision) and revision != "0" * 40)
    _hash(digest)
    paths = []
    for values in (args.merged_candidate if merge else args.draft_prerequisites, args.checkout):
        name, = values
        path = Path(name)
        _check(path.is_absolute() and path.name and not name.startswith(("//", "\\\\")))
        paths.append(evidence_bundle._checked(evidence_bundle._absolute(path), paths, directory=True))
    if merge:
        revision, = args.merge_revision
        brief, = args.approved_brief_sha256
        _check(re.fullmatch(r"[a-f0-9]{40}", revision) and revision != "0" * 40)
        _hash(brief)
        extra = []
        for values in (args.merged_checkout, args.merge_job):
            name, = values
            path = Path(name)
            _check(path.is_absolute() and path.name and not name.startswith(("//", "\\")))
            path = evidence_bundle._absolute(path)
            evidence_bundle._external(path, paths)
            extra.append(path)
        merged, job = extra
        _check(not merged.is_relative_to(job))
        return (*paths, current, (original, digest), merged, revision, job, brief)
    candidate = None
    if args.candidate_directory is not None:
        name, = args.candidate_directory
        candidate = Path(name)
        _check(candidate.is_absolute() and candidate.name and not name.startswith(("//", "\\\\")))
        candidate = evidence_bundle._absolute(candidate)
        evidence_bundle._external(candidate, paths)
    return (*paths, current, (original, digest), candidate)


def main(argv=None):
    """Exit zero means a check was printed, even for failed or unknown prerequisites."""
    import json
    import sys

    args = sys.argv[1:] if argv is None else argv
    if any(isinstance(arg, str) and arg.partition("=")[0] == "--merged-candidate" for arg in args):
        try:
            report, root, revision, approval, merged, pin, job, digest = _checklist_args(args, merge=True)
            result = merged_candidate(report, root=root, revision=revision, approval=approval,
                                      merged=merged, merge_revision=pin, job=job, brief_sha256=digest)
            if type(result) is not str or result not in ("matched", "unknown"):
                raise ValueError("invalid_merge_result")
            print(json.dumps({"status": "merge_check_only", "merge_evidence": result}))
            return 0
        except Exception:
            print("Merge evidence check unavailable.", file=sys.stderr)
            return 4
    if args and args[0] == "--review-dependencies":
        return _private_review(args[1:])
    if len(args) == 1 and args[0] in ("-h", "--help"):
        print("usage: python -I -B -m scripts.gitlab_sca --draft-prerequisites REPORT --checkout ROOT "
              "--checkout-revision SHA --approved-revision SHA --approved-evidence-sha256 DIGEST "
              "[--candidate-directory CANDIDATE]\n"
              "   or: python -I -B -m scripts.gitlab_sca --merged-candidate REPORT --checkout ROOT "
              "--checkout-revision SHA --approved-revision SHA --approved-evidence-sha256 DIGEST "
              "--merged-checkout MERGED --merge-revision SHA --merge-job JOB --approved-brief-sha256 DIGEST\n"
              "Merge checks require an independently authenticated merge revision and brief digest. "
              "Exit 0 prints merge_check_only with merge_evidence matched or unknown.\n"
              "Optional candidate checks compare only proposed dependency files in a separate directory.\n"
              "Use distinct absolute local directories. Supply the verified checkout revision and an "
              "independently approved revision and repair evidence digest. Never infer approval from a report.\n"
              "Exit 0 means a result was printed, including failed or unknown checks. Exit 4 means unavailable. "
              "This command never authorizes a draft or merge. Preserve the original scan exit code.")
        return 0
    try:
        report, root, revision, approval, candidate = _checklist_args(args)
        state = "unknown"
        if candidate is None:
            result = draft_prerequisites(report, root=root, revision=revision, approval=approval)
        else:
            result = _draft_checks(report, root=root, candidate=candidate, revision=revision, approval=approval)
            if "candidate_files" in result:
                state = result.pop("candidate_files")
            else:
                # Recover only the original diagnostics. Never retry a match on newer inputs.
                result = draft_prerequisites(report, root=root, revision=revision, approval=approval)
        allowed = {"binding": ("confirmed", "unknown"), "scope": ("confirmed", "unknown"),
                   "inputs": ("confirmed", "unknown"), "comparison": ("passed", "failed", "unknown"),
                   "rescan": ("passed", "unknown")}
        if result.keys() != allowed.keys() or any(result[k] not in values for k, values in allowed.items()):
            raise ValueError("invalid_checklist")
        document = {"status": "checklist_only", "checks": result}
        if candidate is not None:
            if state not in ("matched", "unknown") or (
                    state == "matched" and any(result[k] != "confirmed" for k in ("binding", "scope", "inputs"))):
                raise ValueError("invalid_candidate_state")
            document.update(status="candidate_check_only", candidate_files=state)
        print(json.dumps(document))
        return 0
    except Exception:
        print("Draft prerequisite checklist unavailable.", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
