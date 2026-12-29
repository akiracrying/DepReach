"""Build a read-only GitLab job from validated setup inputs."""
import shlex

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


def _draft_checks(report, *, root, revision, approval, candidate=None):
    from collections import Counter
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
            layouts = {tree: _checkout_layout(tree) for tree in (root, candidate)}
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
        if candidate is not None:
            _check(discovery.discover(candidate) == ([candidate / name], []))
            updated, after = inputs.capture(candidate / name, inventory=True)
            _check(after == proposal["after_sha256"])
            if npm:
                candidate_package, _ = inputs.capture(candidate / "package.json", inventory=True)
                _check(candidate_package == package and npm_inventory.input_digest(
                    package, updated, options) == rescan["input_sha256"])
            elif project["manifest_sha256"] is not None:
                _check(inputs.capture(candidate / "requirements.in", inventory=True)[1] == project["manifest_sha256"])
            else:
                _check(not repair_rank._exists(candidate / "requirements.in"))
            for tree in (root, candidate):
                _check(discovery.discover(tree) == ([tree / name], []))
                if not npm and project["manifest_sha256"] is None:
                    _check(not repair_rank._exists(tree / "requirements.in"))
            # Discovery can take time. Recheck report and checkout bytes after the last walk.
            for path, state in reader.states.items():
                _check(discovery.declaration_digest(path, state[2], expected_file=state[:2]) == reader.files[path][1])
        inputs.confirm()
        reader.confirm()
        if candidate is not None:
            # One side may change while the other is being walked or confirmed.
            for tree, layout in layouts.items():
                _check(_checkout_layout(tree) == layout)
            inputs.confirm()
            for tree in (root, candidate):
                if npm:
                    _check(not repair_rank._exists(tree / "requirements.txt"))
                elif project["manifest_sha256"] is None:
                    _check(not repair_rank._exists(tree / "requirements.in"))
            result["candidate_files"] = "matched"
        return result
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError):
        return unknown


def _review_dependencies(args, stream):
    """Run only in the isolated review process. Keep provider output private until validated."""
    import html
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
        explain._clean(page, {key})
        explain._clean(html.unescape(page), {key})
        require(data["format"] == "depreach.explain" and data["scope"] == scope and data["provider"] == provider
                and data["model"] == model and data["dry_run"] is False and data["advisory_only"] is True
                and data["includes_code"] is False and data["scan_unchanged"] is True
                and type(data["scan_exit_code"]) is int and data["scan_exit_code"] == code
                and data["status"] in ("completed", "partial") and len(data["entries"]) <= 1
                and data["reserved_output_tokens"] == len(data["entries"]) * 500 and data["input_chars"] <= 12000)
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


def _checklist_args(argv):
    import argparse
    from pathlib import Path
    import re
    from scripts import evidence_bundle
    from scripts.reach_explain import _check, _hash

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError("invalid_checklist_arguments")

    parser = Parser(prog="scripts.gitlab_sca", add_help=False, allow_abbrev=False)
    for option in ("--draft-prerequisites", "--checkout", "--checkout-revision",
                   "--approved-revision", "--approved-evidence-sha256"):
        parser.add_argument(option, required=True, action="append")
    parser.add_argument("--candidate-directory", action="append")
    args = parser.parse_args(argv)
    current, = args.checkout_revision
    original, = args.approved_revision
    digest, = args.approved_evidence_sha256
    for revision in (current, original):
        _check(re.fullmatch(r"[a-f0-9]{40}", revision) and revision != "0" * 40)
    _hash(digest)
    paths = []
    for values in (args.draft_prerequisites, args.checkout):
        name, = values
        path = Path(name)
        _check(path.is_absolute() and path.name and not name.startswith(("//", "\\\\")))
        paths.append(evidence_bundle._checked(evidence_bundle._absolute(path), paths, directory=True))
    candidate = None
    if args.candidate_directory is not None:
        name, = args.candidate_directory
        candidate = Path(name)
        _check(candidate.is_absolute() and candidate.name and not name.startswith(("//", "\\\\")))
        candidate = evidence_bundle._absolute(candidate)
        evidence_bundle._external(candidate, paths)
    return (*paths, current, (original, digest), candidate)


def main(argv=None):
    """Exit zero means the checklist was printed, even for failed or unknown prerequisites."""
    import json
    import sys

    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "--review-dependencies":
        return _private_review(args[1:])
    if len(args) == 1 and args[0] in ("-h", "--help"):
        print("usage: python -I -B -m scripts.gitlab_sca --draft-prerequisites REPORT --checkout ROOT "
              "--checkout-revision SHA --approved-revision SHA --approved-evidence-sha256 DIGEST "
              "[--candidate-directory CANDIDATE]\n"
              "Optional candidate checks compare only proposed dependency files in a separate directory.\n"
              "Use distinct absolute local directories. Supply the verified checkout revision and an "
              "independently approved revision and repair evidence digest. Never infer approval from a report.\n"
              "Exit 0 means a checklist was printed, including failed or unknown checks. Exit 4 means unavailable. "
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
