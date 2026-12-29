"""Build a read-only GitLab job from validated setup inputs."""
import shlex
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


def _review_step(provider, model):
    if not valid_review(provider, model):
        raise ValueError("Invalid dependency review configuration")
    # Keep the protected key out of env(1) arguments and skip the step under shell tracing.
    return _REVIEW_GUARD + f"""\
if review_allowed; then
  if ! {_ENV}  DEPREACH_AI_TRUSTED_PUSH=1 /usr/bin/timeout -k 2s 25s \\
{_INTERPRETER}scripts.gitlab_sca --review-dependencies "$report" "$status" {provider} {model} \\
    >/dev/null 2>&1 <<DEPREACH_PRIVATE_INPUT
${{DEPREACH_AI_KEY-}}
DEPREACH_PRIVATE_INPUT
  then
    echo "DepReach dependency advice unavailable. The scan result is unchanged." >&2
  fi
fi
"""


def _script(scan, sca, preview, application_calls, review=""):
    if not sca:
        return _SETUP + scan + "\n"

    brief_python = _ENV + _CALLS_ENV + _INTERPRETER if application_calls else _PYTHON
    html = " sca-brief.html" if application_calls else ""
    # A policy block or incomplete scan still has evidence. Keep command
    # output away from the runner log and emit only fixed diagnostics and codes.
    return _SETUP + f"""\
report="$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID"
require_reports() {{
  for file do
    if [ ! -f "$report/$file" ] || [ ! -s "$report/$file" ] || [ -L "$report/$file" ]; then
      case "$file" in
        sca-brief.*) echo "DepReach brief missing a required artifact. Check both brief outputs in this job." >&2 ;;
        *) echo "DepReach scan missing a required artifact. Check free space and report write permissions." >&2 ;;
      esac
      exit 4
    fi
  done
}}
status=0
{scan} >/dev/null 2>&1 || status=$?
case "$status" in
  0|1|3) ;;
  *) echo "DepReach scan failed (exit $status). Check for a fresh checkout and advisory source access." >&2
     exit "$status" ;;
esac
require_reports summary.json findings.json results.sarif index.html summary.md
if ! {brief_python}scripts.sca_brief "$report" >/dev/null 2>&1; then
  echo "DepReach could not generate the local agent brief. Check this job's scan reports for missing data." >&2
  exit 4
fi
require_reports sca-brief.json sca-brief.md{html}
{_advice()}{_PREVIEW if preview else ""}{review}echo "DepReach scan exit $status. See the job artifacts for the report and local agent brief."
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
    review = _review_step(args.ai_provider, args.ai_model) if args.ai_review else ""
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
        "script": [_script(scan + args.fail_on + signals, args.sca, args.ai_preview, args.application_calls, review)],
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
    exactly those immutable checkouts. Local files cannot prove the host supplied
    every change. Neither return value authorizes delivery or running any job.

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


def merged_candidate(report, *, root, revision, approval, merged, merge_revision, job, brief_sha256):
    """Compare one approved root npm repair with a trusted, independently pinned GitLab scan.

    The caller authenticates the repository, immutable checkouts and job provenance.
    Supply the approved (base revision, repair receipt digest) and the independently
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
    checks = _draft_checks(report, root=root, revision=revision, approval=approval, candidate=merged,
                           merge=(job, merge_revision, brief_sha256))
    return checks.get("merge_evidence", "unknown")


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
            return (type(pair) is tuple and len(pair) == 2 and all(type(v) is str for v in pair)
                    and pair == approved and candidate_delta(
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
            or report.get("coverage") != "complete_for_inputs" or len(proposals) != 1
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
    if (type(approval) is not tuple or len(approval) != 2 or any(type(value) is not str for value in approval)
            or approval != (revision, digest)):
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


def _draft_checks(report, *, root, revision, approval, candidate=None, host=None, retained=None, merge=None):
    from collections import Counter
    import hashlib
    import re
    from scripts import build_calls, discovery, evidence_bundle, npm_inventory, repair_rank
    from scripts.reach_explain import _check, _hash

    unknown = dict.fromkeys(("binding", "scope", "inputs", "comparison", "rescan"), "unknown")
    try:
        _check(type(approval) is tuple and len(approval) == 2)
        original, digest = approval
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
        name = {"npm": "package-lock.json", "pinned_requirements": "requirements.txt"}[project["provider"]]
        _check(project["manifest"] == name and project["update"] == "proposed")
        # Reuse the complete receipt, inventory, repair_changes and repair_checks
        # validation on one reader. No priority score or candidate flag is authority.
        repair_rank._candidates(report, 1, reader, Counter())
        proposal, _ = reader(report / "project-0001" / "proposal.json")
        if candidate is not None:
            _check(candidate.is_absolute() and candidate.name and not summary["applied"] and "delivery" not in summary)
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
            else:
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
                _check(result["comparison"] == result["rescan"] == "passed")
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
            if npm:
                _check(npm_inventory.input_digest(package, updated, options) == rescan["input_sha256"])
            elif retained is not None:
                _check(after == rescan["input_sha256"])
            if merge is not None:
                _check(npm and result["comparison"] == result["rescan"] == "passed" and summary["exit_code"] == 0)
                _validate_merge_job(reader, report, root, candidate, merge, summary, proposal, manifest)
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
                _check(_checkout_layout(tree) == layout)
            inputs.confirm()
            for tree in trees:
                if npm:
                    _check(not repair_rank._exists(tree / "requirements.txt"))
                elif project["manifest_sha256"] is None:
                    _check(not repair_rank._exists(tree / "requirements.in"))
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


def _review_coverage(root, fingerprint, data):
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
        require(type(entry["project_index"]) is int and entry["project_index"] == first
                and type(entry["finding_index"]) is int and entry["finding_index"] == 1)
        require(entry["status"] in ("completed", "error"))
        usable = int(entry["status"] == "completed")
        require(bool(usable) == ("opinion" in entry))
        selected = len(rows[0]["component_refs"])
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

    report, status, provider, model = args
    require = explain._require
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
        os.environ[variable] = key
        try:
            require(ci_explain.main(argv) == 0)
        finally:
            os.environ.pop(variable, None)
        text, page = (explain._read(path, explain._MIB).decode("utf-8") for path in files)
        data = explain._document(text, {key})
        require(data["format"] == "depreach.explain" and data["scope"] == scope and data["provider"] == provider
                and data["model"] == model and data["dry_run"] is False and data["advisory_only"] is True
                and data["includes_code"] is False and data["scan_unchanged"] is True
                and type(data["scan_exit_code"]) is int and data["scan_exit_code"] == code
                and data["status"] in ("completed", "partial") and len(data["entries"]) <= 1
                and data["reserved_output_tokens"] == len(data["entries"]) * 500 and data["input_chars"] <= 12000)
        counts = _review_coverage(root, fingerprint, data)
        data["review_coverage"] = counts
        text = json.dumps(data, indent=2)
        require(page.count("<main>") == 1)
        page = page.replace("<main>", "<main>" + _coverage_notice(counts), 1)
        require(max(len(value.encode("utf-8")) for value in (text, page)) <= explain._MIB)
        explain._document(text, {key})
        explain._clean(page, {key})
        explain._clean(html.unescape(page), {key})
        require(explain._summary(root, {key}, scope) == (code, fingerprint, scope))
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
