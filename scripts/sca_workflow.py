"""Generate a reusable read-only check and a separate trusted schedule."""

MAINTENANCE = ".github/workflows/depreach-maintenance.yml"
CHECK = ".github/workflows/depreach-sca.yml"
_TRUSTED = ("(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') "
            "&& github.server_url == 'https://github.com' && github.event.repository.fork == false "
            "&& github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch")
# A failing policy is still a valid report. Run follow-ups without clearing that failure.
_COMPLETE = ("!cancelled() && (steps.scan.outputs.exit-code == '0' || steps.scan.outputs.exit-code == '1' "
             "|| steps.scan.outputs.exit-code == '3')")


def _ai(review):
    # Choose only one destination for a live request. No keys go to the repair step.
    live = "steps.access.outputs.live == 'true' && steps.access.outputs.review " + (
        "== 'true'" if review else "!= 'true'")
    return {
        "ai-mode": "${{ " + live + " && 'review' || 'preview' }}",
        "ai-scope": "auto",
        "ai-provider": "${{ vars.DEPREACH_AI_PROVIDER || 'openai' }}",
        "ai-model": "${{ vars.DEPREACH_AI_MODEL }}",
        "ai-key": "${{ " + live + " && secrets.DEPREACH_AI_KEY || '' }}",
    }


def _access():
    # Keep secrets out of conditions, scripts and outputs. Match the branch case sensitively.
    return {
        "name": "Select trusted follow-ups", "id": "access", "if": _TRUSTED, "shell": "bash",
        "working-directory": "${{ runner.temp }}",
        "env": {
            "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
            "LIVE": "${{ secrets.DEPREACH_AI_KEY != '' && vars.DEPREACH_AI_MODEL != '' }}",
            "REVIEW": "${{ vars.DEPREACH_EVIDENCE_RUN_ID != '' || vars.DEPREACH_EVIDENCE_ARTIFACT_ID != '' "
                      "|| vars.DEPREACH_EVIDENCE_SHA256 != '' }}",
        },
        "run": '[[ -n "$DEFAULT_BRANCH" && "$GITHUB_REF_NAME" == "$DEFAULT_BRANCH" ]] || exit 0\n'
               'printf "trusted=true\\nlive=%s\\nreview=%s\\n" "$LIVE" "$REVIEW" >> "$GITHUB_OUTPUT"\n',
    }


def generate(args, checkout, action, review_job, *, repairs=None):
    """Reuse the reviewed download contract, with no second checkout or second job."""
    policy = {"fail-on": args.fail_on, "source": args.source, "sca-brief": "true"}
    if args.require_complete:
        policy["require-complete"] = "true"
    review = _COMPLETE + " && steps.access.outputs.review == 'true'"
    validate, _, download, inspect, _ = review_job["steps"]
    validate.update(id="approval", **{"if": review})
    download.update(id="restore", **{"if": review + " && steps.approval.outcome == 'success'"})
    inspect.update(id="calls", **{"if": review + " && steps.restore.outcome == 'success'"})
    inspect["with"].update(policy, **_ai(True))
    steps = [
        {"uses": checkout, "with": {"persist-credentials": False}},
        _access(),
        {"id": "scan", "name": "Check dependencies and apply release policy", "uses": action,
         "with": {**policy, **_ai(False)}},
        validate, download, inspect,
        {"name": "Check report uploads", "id": "reports", "if": "!cancelled()", "shell": "bash",
         "working-directory": "${{ runner.temp }}",
         "env": {"TRUSTED": "${{ steps.access.outputs.trusted }}",
                 "SCAN_CODE": "${{ steps.scan.outputs.exit-code }}", "CALL_CODE": "${{ steps.calls.outputs.exit-code }}",
                 "REPORT": "${{ steps.scan.outputs.artifact-id }}",
                 "CALLS": "${{ steps.calls.outputs.artifact-id }}",
                 "REVIEW": "${{ steps.access.outputs.review }}"},
         "run": '[[ "$REPORT" =~ ^[1-9][0-9]{0,15}$ ]] || { echo "Missing scan report" >&2; exit 1; }\n'
                'if [[ "$REVIEW" == true ]]; then\n'
                '  [[ "$CALLS" =~ ^[1-9][0-9]{0,15}$ ]] || { echo "Missing call report" >&2; exit 1; }\n'
                'fi\n'
                'if [[ "$TRUSTED" == true && "$SCAN_CODE" =~ ^[01]$ && ( "$REVIEW" != true || "$CALL_CODE" =~ ^[01]$ ) ]]; then\n'
                '  echo "checked=true" >> "$GITHUB_OUTPUT"\n'
                'fi\n'},
    ]
    outputs = {"checked": {"description": "Trusted maintenance scan with reports and no incomplete exit",
                           "value": "${{ jobs.depreach-sca.outputs.checked }}"}}
    read = {"contents": "read", "actions": "read"}
    scan = {
        "name": "DepReach SCA",
        "on": {"pull_request": {}, "merge_group": {}, "push": {"tags": ["v*"]},
               "workflow_call": {"secrets": {"DEPREACH_AI_KEY": {"required": False}}, "outputs": outputs}},
        "permissions": read,
        "jobs": {"depreach-sca": {"runs-on": "ubuntu-latest", "steps": steps,
                                  "outputs": {"checked": "${{ steps.reports.outputs.checked }}"}}},
    }
    # Reusable workflows cannot elevate a read-only release caller. Keep the bot
    # token entirely outside the file that runs for pull requests and releases.
    maintenance = {
        "name": "DepReach maintenance",
        "on": {"schedule": [{"cron": "17 5 * * *"}], "workflow_dispatch": {}},
        "permissions": read,
        "jobs": {
            "depreach-sca": {"if": _TRUSTED, "uses": "./" + CHECK,
                             "secrets": {"DEPREACH_AI_KEY": "${{ secrets.DEPREACH_AI_KEY }}"}},
        },
    }
    # An empty mapping deliberately leaves unsupported layouts read-only.
    if repairs is None:
        inputs = {"autofix": "true", "fail-on": "never", "github-token": "${{ github.token }}"}
        if args.allow_go:
            inputs["allow-go"] = "true"
        repairs = {"repair": {"runs-on": "ubuntu-latest", "steps": [
            {"uses": checkout, "with": {"persist-credentials": False}},
            {"uses": action, "with": inputs},
        ]}}
    for key, job in repairs.items():
        group = "depreach-verified-updates"
        if key != "repair":
            group += "-" + key.removeprefix("project_")
        job["needs"] = "depreach-sca"
        job["if"] = ("!cancelled() && " + _TRUSTED + " && needs.depreach-sca.outputs.checked == 'true' "
                     "&& vars.DEPREACH_REPAIRS != 'off'")
        job["permissions"] = {"contents": "write", "pull-requests": "write"}
        job["concurrency"] = {"group": group, "cancel-in-progress": False}
        draft = job["steps"][-1]
        draft.update(name="Verify a repair and open an eligible draft", id="draft")
        draft["with"].update({"source": args.source, "ai-mode": "preview", "ai-scope": "auto"})
        # The Action allocates a fresh artifact name per invocation. Expose it
        # on the owning job, never through a shared matrix output.
        job["outputs"] = {"artifact": "${{ steps.draft.outputs.artifact-name }}"}
        job["steps"].append({
            "name": "Confirm repair report upload", "if": "!cancelled()", "shell": "bash",
            "working-directory": "${{ runner.temp }}",
            "env": {"REPORT": "${{ steps.draft.outputs.artifact-id }}"},
            "run": '[[ "$REPORT" =~ ^[1-9][0-9]{0,15}$ ]] || { echo "Missing repair report" >&2; exit 1; }\n',
        })
        maintenance["jobs"][key] = job
    return {CHECK: scan, MAINTENANCE: maintenance}
