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


def _script(scan, sca, preview, application_calls):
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
{_advice()}{_PREVIEW if preview else ""}echo "DepReach scan exit $status. See the job artifacts for the report and local agent brief."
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
        "script": [_script(scan + args.fail_on + signals, args.sca, args.ai_preview, args.application_calls)],
        "artifacts": {"when": "always", "paths": [".depreach-ci/$CI_JOB_ID/"], "expire_in": "7 days"},
    }}
