"""Generate a pinned CI configuration offline. Never read or edit an existing workflow."""
import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

import yaml

from scripts.discovery import check_path
from scripts.export_inventory import _save_new


_CHECKOUT = "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803"
_DOWNLOAD = "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"
_ACTION = "akiracrying/DepReach@"
_GITHUB = ".github/workflows/depreach.yml"
_WATCH = ".github/workflows/depreach-watch.yml"
_DRAFT = ".github/workflows/depreach-updates.yml"
_SERVICES = ".github/workflows/depreach-services.yml"
_REACH = ".github/workflows/depreach-reachability.yml"
_GITLAB = ".gitlab-ci.yml"
_INCLUDE = "depreach.gitlab-ci.yml"
_PR = "github.event_name == 'pull_request'"
_MANUAL = "github.event_name == 'workflow_dispatch'"
_NAME = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
_IMAGE = re.compile(rf"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::([1-9][0-9]{{0,4}}))?"
                    rf"(?:/{_NAME})+@sha256:([a-f0-9]{{64}})")


class _WorkflowDumper(yaml.SafeDumper):
    """Keep shell blocks literal and preserve indentation for step lists."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, indentless=False)


def _string(dumper, value):
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="|" if "\n" in value else None)


_WorkflowDumper.add_representer(str, _string)


def _image(value):
    match = _IMAGE.fullmatch(value) if value and len(value) <= 320 else None
    return match and int(match[1] or "0") <= 65535 and match[2] != "0" * 64


def _validate(parser, args):
    if args.ai_prioritize_brief and (args.ai_prioritize_brief != 1 or not args.ai_review):
        parser.error("--ai-prioritize-brief requires --ai-review and may be supplied only once.")
    if args.ai_review or args.ai_provider or args.ai_model:
        from scripts.gitlab_sca import valid_review

        if (args.platform != "gitlab" or not args.sca or args.ai_review != 1 or args.ai_preview
                or len(args.ai_provider or []) != 1 or len(args.ai_model or []) != 1
                or not valid_review(args.ai_provider[0], args.ai_model[0])):
            parser.error("Use --ai-review with one --ai-provider (deepseek, openai or claude) and one "
                         "--ai-model for GitLab --sca only, without --ai-preview.")
        args.ai_provider, args.ai_model = args.ai_provider[0], args.ai_model[0]
    if args.gitlab_layout and (args.platform != "gitlab" or not args.sca or args.write):
        parser.error("--gitlab-layout requires --platform gitlab --sca without --write.")
    if args.application_calls and not (args.platform == "gitlab" and args.sca):
        parser.error("--application-calls requires --platform gitlab --sca.")
    if args.include_tags and not (args.platform == "gitlab" and args.sca):
        parser.error("--include-tags requires --platform gitlab --sca.")
    if args.sca:
        allowed = {"root", "platform", "source", "write", "sca", "fail_on", "require_complete"}
        if args.platform == "gitlab":
            allowed.update(("image", "ai_preview", "ai_scope", "include_tags", "gitlab_layout", "application_calls",
                            "ai_review", "ai_provider", "ai_model", "ai_prioritize_brief"))
            if args.ai_scope and (args.ai_scope != "dependencies" or not (args.ai_preview or args.ai_review)):
                parser.error("GitLab --sca supports only --ai-scope dependencies with --ai-preview or --ai-review.")
        else:
            allowed.update(("action_sha", "allow_go"))
        if any(value != parser.get_default(key) for key, value in vars(args).items() if key not in allowed):
            options = ("--image, --include-tags, --application-calls, --ai-preview, --ai-scope dependencies"
                       if args.platform == "gitlab" else "--action-sha, --allow-go")
            parser.error(f"--sca supports {options}, --source, --fail-on, --require-complete and --write "
                         "on this platform.")
        args.fail_on = args.fail_on or "critical"
    if args.reachability and not args.autopilot:
        allowed = {"root", "action_sha", "source", "write", "reachability", "ai_preview",
                   "fail_on", "daily", "ai_scope"}
        if (args.ai_scope == "dependencies"
                or any(value != parser.get_default(key) for key, value in vars(args).items() if key not in allowed)):
            parser.error("--reachability generates a dedicated read-only GitHub workflow.")
    if args.ai_scope == "reachability" and not (args.reachability and args.ai_preview):
        parser.error("--ai-scope reachability requires --reachability and --ai-preview.")
    if args.autopilot:
        allowed = {"root", "action_sha", "source", "write", "autopilot", "ai_preview", "ai_scope", "allow_go",
                   "fail_on", "fail_on_supply_chain", "reachability"}
        if any(value != parser.get_default(key) for key, value in vars(args).items() if key not in allowed):
            parser.error("--autopilot selects GitHub checks, daily monitoring and eligible drafts. "
                         "Only --action-sha, --source, --write, --reachability, --ai-preview, --ai-scope, --allow-go, --fail-on and "
                         "--fail-on-supply-chain can override this setup.")
        args.autofix = True
        args.new_only = True
        args.daily = True
    if args.allow_go and (not (args.sca or args.autofix) or args.python_version):
        parser.error("--allow-go requires --sca, --autopilot or --autofix without a Python target")
    if args.fail_on is None:
        args.fail_on = "high" if args.autopilot else "never"
    if args.watch:
        from scripts.ci_html import WATCH_LABELS
        allowed = {"root", "action_sha", "source", "write", "watch", "watch_registry", "watch_mitigations",
                   "daily", "fail_on", "require_complete"}
        if (len(set(args.watch)) != len(args.watch)
                or args.watch != ["any"] and not set(args.watch) <= WATCH_LABELS.keys()):
            parser.error("--watch requires distinct event names or any by itself")
        if len(set(args.watch_registry)) != len(args.watch_registry):
            parser.error("Choose each --watch-registry only once")
        if "go_import_match" in args.watch and args.source != "osv":
            parser.error("--watch go_import_match requires --source osv")
        if "release_metadata_available" in args.watch and not args.watch_registry:
            parser.error("Use --watch-registry to check release metadata with an approved registry")
        if "mitigation_expired" in args.watch and not args.watch_mitigations:
            parser.error("Use --watch-mitigations to provide a trusted policy for expiration checks")
        if any(value != parser.get_default(key) for key, value in vars(args).items() if key not in allowed):
            parser.error("--watch generates a separate read-only GitHub workflow")
    elif (args.require_complete and not args.sca) or args.watch_registry or args.watch_mitigations:
        parser.error("Use --require-complete with --watch or --sca. Watch options require --watch.")
    if args.cargo_draft is not None:
        args.draft_image = args.cargo_draft
    if args.fail_on_supply_chain and (args.platform != "github" or args.draft_image is not None
                                      or args.node_draft or args.python_draft):
        parser.error("--fail-on-supply-chain requires a read-only GitHub pull request workflow.")
    if args.python_version is not None:
        if not re.fullmatch(r"[1-9]\.[0-9]{1,2}(?:\.[0-9]{1,3})?", args.python_version):
            parser.error("Expected a numeric Python version.")
        if (args.python_draft or args.autofix) and not re.fullmatch(r"3\.11(?:\.[0-9]{1,3})?", args.python_version):
            parser.error("Automatic Python checks require Python 3.11.")
    if args.pypi_releases is not None:
        if args.platform != "github" or args.draft_image or args.node_draft or args.python_draft or args.autofix:
            parser.error("Use --pypi-releases in a GitHub read-only workflow.")
        parts = args.pypi_releases.split("/")
        if (len(args.pypi_releases) > 1024
                or any(not re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,254}", s) or s in {".", ".."}
                       for s in parts)):
            parser.error("Expected a workspace-relative PyPI snapshot path.")
    if args.fail_on_kev and not args.fetch_kev:
        parser.error("--fail-on-kev in a generated workflow requires --fetch-kev")
    if args.risk_max_age_days is not None and not 0 <= args.risk_max_age_days <= 3650:
        parser.error("--risk-max-age-days must be in 0..3650")
    if args.autofix and (args.draft_image or args.node_draft or args.python_draft):
        parser.error("--autofix selects the checker. Use an explicit draft mode for a separate update workflow.")
    if (args.daily or args.autofix) and args.platform != "github":
        parser.error("--daily and --autofix are for GitHub workflows.")
    if args.ai_preview and args.platform == "gitlab" and not args.sca:
        parser.error("GitLab --ai-preview requires --sca.")
    if args.ai_scope and (not (args.ai_preview or args.ai_review) or args.draft_image or args.node_draft or args.python_draft
                          or args.cargo_draft):
        parser.error("--ai-scope dependencies requires --ai-preview and a read-only scan job.")
    settings = {"node-version": args.node_version, "target-os": args.target_os,
                "target-cpu": args.target_cpu, "libc": args.libc}
    args.node_target = {key: value for key, value in settings.items() if value is not None}
    for key, value in args.node_target.items():
        pattern = r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}" if key == "node-version" else r"[a-z][a-z0-9_]{0,24}"
        if not re.fullmatch(pattern, value):
            parser.error(f"Invalid --{key} for npm selection.")
    if args.node_target and (args.platform != "github" or args.node_draft or args.python_draft or args.autofix):
        parser.error("Use an explicit npm target with a GitHub read-only or custom-image workflow.")
    if args.platform == "github":
        if args.python_draft:
            from scripts.isolated_tests import PYTHON_IMAGE
            args.draft_image = PYTHON_IMAGE
        if args.node_draft:
            from scripts.isolated_tests import NODE_IMAGE
            args.draft_image = NODE_IMAGE
        if args.image is not None:
            parser.error("--image is for GitLab. Use --action-sha for GitHub.")
        if args.action_sha is None:
            from scripts.action_pin import read_pin
            try:
                args.action_sha = read_pin()
            except (OSError, ValueError):
                parser.error("Cannot read the bundled GitHub revision. Supply a reviewed --action-sha.")
        if not re.fullmatch(r"[a-fA-F0-9]{40}", args.action_sha or "") or args.action_sha == "0" * 40:
            parser.error("GitHub requires --action-sha with a reviewed full 40-digit commit SHA.")
        if args.draft_image is not None and not _image(args.draft_image):
            parser.error("--draft-image requires a reviewed registry/name@sha256:<64 lowercase hex digits>.")
    else:
        if args.action_sha is not None or args.new_only or args.draft_image is not None or args.python_draft or args.node_draft:
            parser.error("Action SHAs, base comparison and draft profiles require GitHub.")
        if not args.image or len(args.image) != 1:
            parser.error("GitLab requires --image registry/name@sha256:<64 lowercase hex digits> exactly once.")
        args.image = args.image[0]
        if not _image(args.image) or len(set(args.image.partition("@sha256:")[2])) == 1:
            parser.error("GitLab requires --image registry/name@sha256:<64 lowercase hex digits>. "
                         "Use a published manifest digest. Single-digit placeholders are invalid.")


def _scan_inputs(args, *, gates=True):
    values = {}
    if args.source == "osv":
        values["source"] = "osv"
    if args.fetch_kev:
        values["fetch-kev"] = "true"
    if args.fetch_epss:
        values["fetch-epss"] = "true"
    if gates and args.fail_on_kev:
        values["fail-on-kev"] = "true"
    if args.risk_max_age_days is not None:
        values["risk-max-age-days"] = str(args.risk_max_age_days)
    return values


def _github(args):
    action = _ACTION + args.action_sha.lower()
    policy = {"fail-on": args.fail_on, **args.node_target, **_scan_inputs(args)}
    if args.ai_preview:
        policy["ai-mode"] = "preview"
        if args.ai_scope and not args.draft_image:
            policy["ai-scope"] = args.ai_scope
    if args.python_version:
        policy["python-version"] = args.python_version
    if args.pypi_releases:
        policy["pypi-releases"] = args.pypi_releases
    triggers = {"workflow_dispatch": {}}
    trusted = _MANUAL
    if args.daily:
        triggers["schedule"] = [{"cron": "17 5 * * *"}]
        trusted = f"({_MANUAL} || github.event_name == 'schedule')"
    checkout = {"uses": _CHECKOUT, "with": {"persist-credentials": False}}
    if args.draft_image:
        registry = {"allow-pypi": "true", "allow-npm": "true"}
        if args.cargo_draft:
            registry = {"allow-cargo": "true"}
        if args.python_draft:
            registry = {"allow-pypi": "true", "verify-python": args.python_draft, "download-wheels": "true"}
        if args.node_draft:
            registry = {"allow-npm": "true", "verify-node": "true", "download-npm-archives": "true"}
        return {
            "name": "Verified dependency fixes",
            "on": triggers,
            "permissions": {"contents": "write", "pull-requests": "write"},
            "concurrency": {"group": "depreach-verified-updates", "cancel-in-progress": False},
            "jobs": {"propose": {
                "if": (trusted + " && github.ref_type == 'branch' && "
                       "github.ref_name == github.event.repository.default_branch"),
                "runs-on": "ubuntu-latest",
                "env": {"CHECK_IMAGE": args.draft_image},
                "steps": [
                    checkout,
                    {"name": "Fetch the approved checker by digest", "shell": "bash",
                     "run": '[[ "$CHECK_IMAGE" =~ ^[a-z0-9._:/-]+@sha256:[a-f0-9]{64}$ ]]\n'
                            'docker pull "$CHECK_IMAGE"\n'},
                    {"uses": action, "with": {**policy, **registry,
                                               **({} if args.cargo_draft else {"search-alternatives": "true"}),
                                               "verify-image": "${{ env.CHECK_IMAGE }}", "github-draft": "true",
                                               "github-token": "${{ github.token }}"}},
                ],
            }},
        }
    steps = [checkout]
    if args.new_only or args.fail_on_supply_chain:
        comparison = {**policy, "base-root": "${{ github.workspace }}/.depreach-base"}
        if args.new_only:
            comparison["new-only"] = "true"
        if args.fail_on_supply_chain:
            comparison["fail-on-supply-chain"] = "true"
            if args.ai_preview and not args.ai_scope:
                comparison["ai-scope"] = "supply-chain"
        # checkout can clean an existing destination. Never let a PR choose
        # that destination via a tracked directory or a dangling symlink.
        steps.extend([
            {"name": "Reserve an unused base checkout path", "if": _PR, "shell": "bash",
             "run": 'test ! -e "$GITHUB_WORKSPACE/.depreach-base"\n'
                    'test ! -L "$GITHUB_WORKSPACE/.depreach-base"\n'},
            {"uses": _CHECKOUT, "if": _PR,
             "with": {"ref": "${{ github.event.pull_request.base.sha }}", "path": ".depreach-base",
                      "persist-credentials": False}},
            {"uses": action, "if": _PR, "with": comparison},
            {"uses": action, "if": trusted, "with": policy},
        ])
    else:
        steps.append({"uses": action, "with": policy})
    return {"name": "Dependency review", "on": {"pull_request": {}, **triggers},
            "permissions": {"contents": "read"}, "jobs": {"scan": {"runs-on": "ubuntu-latest", "steps": steps}}}


def _overview(jobs, action_sha):
    """Keep collecting siblings on failure, but never let an empty name select all artifacts."""
    guard = "always() && !cancelled() && "
    reserved = guard + "steps.reserve.outcome == 'success'"
    reports = "${{ steps.reserve.outputs.reports }}"
    steps = [{
        "id": "reserve", "name": "Reserve a directory for this run", "shell": "bash",
        "run": 'reports="$(mktemp -d "$RUNNER_TEMP/depreach-services.XXXXXXXX")"\n'
               'echo "reports=$reports" >> "$GITHUB_OUTPUT"\n',
    }]
    labels = []
    for key, job in jobs.items():
        scan = job["steps"][-1]
        scan["id"] = "scan"
        job["outputs"] = {"artifact": "${{ steps.scan.outputs.artifact-name }}"}
        directory = scan["with"].get("project-directory") or scan["with"]["scan-directory"]
        label = directory.rsplit("/", 1)[-1][:50] + "-" + key.removeprefix("project_")[:12]
        labels.append(label)
        artifact = f"needs.{key}.outputs.artifact"
        steps.append({
            "name": "Collect " + directory, "uses": _DOWNLOAD,
            "if": reserved + f" && {artifact} != ''", "continue-on-error": True,
            "with": {"name": "${{ " + artifact + " }}", "path": reports + "/" + label},
        })
    steps.append({
        "name": "Summarize service reports", "uses": "akiracrying/DepReach/fleet@" + action_sha.lower(),
        "if": reserved, "with": {"reports": reports, "services": json.dumps(labels)},
    })
    return {"name": "Service overview", "needs": list(jobs), "permissions": {"contents": "read"},
            "if": guard + next(iter(jobs.values()))["if"], "runs-on": "ubuntu-latest", "steps": steps}


def _service_key(directory):
    return "project_" + hashlib.sha256(directory.encode("ascii")).hexdigest()


def _scan_job(args, directory, condition):
    # Construct the read-only inputs independently of draft settings. In
    # particular there is no registry, checker, base checkout or write token.
    inputs = {"scan-directory": directory, "fail-on": "never", **_scan_inputs(args, gates=False)}
    if args.python_version:
        inputs["python-version"] = args.python_version
    if args.ai_preview:
        inputs["ai-mode"] = "preview"
        if args.ai_scope:
            inputs["ai-scope"] = args.ai_scope
    return {
        "name": "Scan " + directory, "if": condition, "runs-on": "ubuntu-latest",
        "permissions": {"contents": "read"},
        "steps": [
            {"uses": _CHECKOUT, "with": {"persist-credentials": False}},
            {"uses": _ACTION + args.action_sha.lower(), "with": inputs},
        ],
    }


def _service_overview(args, directories):
    """Keep independent scan jobs off the PR path and give none a draft token."""
    condition = (f"({_MANUAL} || github.event_name == 'schedule') && github.ref_type == 'branch' && "
                 "github.ref_name == github.event.repository.default_branch")
    jobs = {_service_key(path): _scan_job(args, path, condition) for path in directories}
    jobs["overview"] = _overview(jobs, args.action_sha)
    return {
        "name": "Dependency reports by service",
        "on": {"workflow_dispatch": {}, "schedule": [{"cron": "17 5 * * *"}]},
        "permissions": {"contents": "read"},
        "concurrency": {"group": "depreach-service-reports", "cancel-in-progress": False},
        "jobs": jobs,
    }


def _reachability_workflow(args):
    """Consume only a deliberately selected build artifact from the same repository."""
    events = {"workflow_dispatch": {}}
    if args.daily:
        events["schedule"] = [{"cron": "47 5 * * *"}]
    directory = "${{ runner.temp }}/depreach-reviewed"
    run_id = "${{ vars.DEPREACH_EVIDENCE_RUN_ID }}"
    artifact_id = "${{ vars.DEPREACH_EVIDENCE_ARTIFACT_ID }}"
    digest = "${{ vars.DEPREACH_EVIDENCE_SHA256 }}"
    inputs = {"reachability-dir": directory, "evidence-run-id": run_id, "evidence-sha256": digest,
              "fail-on": args.fail_on, **_scan_inputs(args)}
    if args.ai_preview and args.ai_scope != "dependencies":
        inputs.update({"ai-mode": "preview", "ai-scope": "reachability"})
    steps = [
        {"name": "Require an approved evidence run, artifact and digest",
         "shell": "bash", "env": {"BUILD_RUN": run_id, "BUILD_ARTIFACT": artifact_id, "BUILD_SHA256": digest},
         "run": '[[ "$BUILD_RUN" =~ ^[1-9][0-9]{0,15}$ && "$BUILD_ARTIFACT" =~ ^[1-9][0-9]{0,15}$ &&\n'
                '   "$BUILD_SHA256" =~ ^[a-f0-9]{64}$ ]] || {\n'
                '  echo "Set DEPREACH_EVIDENCE_RUN_ID, DEPREACH_EVIDENCE_ARTIFACT_ID and DEPREACH_EVIDENCE_SHA256." >&2\n'
                '  exit 1\n}\n'
                'test ! -e "$RUNNER_TEMP/depreach-reviewed"\ntest ! -L "$RUNNER_TEMP/depreach-reviewed"\n'},
        {"uses": _CHECKOUT, "with": {"persist-credentials": False}},
        {"uses": _DOWNLOAD, "with": {"run-id": run_id, "artifact-ids": artifact_id, "merge-multiple": "true",
                                     "github-token": "${{ github.token }}", "path": directory}},
        {"id": "scan", "uses": _ACTION + args.action_sha.lower(), "with": inputs},
        {"name": "Confirm report upload", "shell": "bash",
         "env": {"REPORT_ID": "${{ steps.scan.outputs.artifact-id }}"},
         "run": '[[ "$REPORT_ID" =~ ^[1-9][0-9]{0,15}$ ]] || { echo "Missing review report artifact" >&2; exit 1; }\n'},
    ]
    job = {"runs-on": "ubuntu-latest",
           "if": "(github.event_name == 'workflow_dispatch' || github.event_name == 'schedule') "
                 "&& github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch "
                 "&& github.event.repository.fork == false",
           "steps": steps}
    return {"name": "Reviewed call paths", "on": events, "permissions": {"contents": "read", "actions": "read"},
            "jobs": {"reachability": job}}


def _sca_repairs(args, root):
    """Keep automatic root selection separate from explicit, reviewed service paths."""
    from scripts.ci_components import detect_components
    from scripts.ci_profile import detect_profile
    from scripts.discovery import RepositoryEntryLimit, RepositoryInputLimit, discover

    if args.allow_go:
        # A Go opt-in never authorizes other ecosystems or service drafts.
        return None if _go_eligible(root) else {}

    try:
        inputs, gaps = discover(root, skip={root / ".github" / "workflows"})
    except (RepositoryEntryLimit, RepositoryInputLimit):
        return {}
    if gaps:
        return {}
    if not inputs:
        return None  # Allow setup before the first dependency file is added.
    if len(inputs) == 1 and inputs[0].parent == root:
        return None if detect_profile(root)[0] else {}

    profiles, _ = detect_components(root)
    return {_service_key(path): _draft(args, root, path, profile)["jobs"]["propose"]
            for path, profile in profiles.items()}


def _workflows(args, root, included):
    if args.platform == "gitlab":
        from scripts.gitlab_sca import generate
        if args.ai_review:
            print("Use protected CI configuration and a trusted runner. Provide protected "
                  "DEPREACH_AI_REVIEW_PROJECT_ID and a masked DEPREACH_AI_KEY only on protected default-branch "
                  "pushes with tracing off. Runtime variables cannot authenticate a pipeline.", file=sys.stderr)
        return {_INCLUDE if included else _GITLAB: generate(args, included, _scan_inputs(args))}
    if args.sca:
        from scripts.sca_workflow import generate
        print("One depreach-sca job checks the full inventory. Live AI requires DEPREACH_AI_KEY and "
              "DEPREACH_AI_MODEL.", file=sys.stderr)
        review_job = _reachability_workflow(args)["jobs"]["reachability"]
        repairs = _sca_repairs(args, root)
        if repairs == {}:
            print("Read-only maintenance. No supported independent repair layout detected.", file=sys.stderr)
        else:
            print("The separate maintenance workflow permits registry downloads, isolated tests and verified "
                  "draft PRs on trusted default-branch runs. Review before enabling.", file=sys.stderr)
        return generate(args, _CHECKOUT, _ACTION + args.action_sha.lower(), review_job, repairs=repairs)
    if args.reachability:
        print("Reachability requires a single supported root project and an approved GitHub artifact. "
              "Configure DEPREACH_EVIDENCE_RUN_ID, DEPREACH_EVIDENCE_ARTIFACT_ID and DEPREACH_EVIDENCE_SHA256 "
              "before running.",
              file=sys.stderr)
        review = _reachability_workflow(args)
        if not args.autopilot:
            return {_REACH: review}
        # Scope the reachability request to this job. Other jobs cannot access the review inputs.
        args = argparse.Namespace(**vars(args))
        if args.ai_scope == "reachability":
            args.ai_scope = None
            args.ai_preview = False
    if args.autopilot:
        from scripts.watch_setup import github
        monitor = argparse.Namespace(**vars(args))
        monitor.watch = ["new_advisory", "severity_changed", "fix_hints_changed"]
        if args.source == "osv":
            monitor.watch.append("go_import_match")
        planned = _automatic(args, root)
        result = {_GITHUB: planned.pop(_GITHUB), _WATCH: github(monitor)}
        if args.reachability:
            result[_REACH] = review
        result.update(planned)
        print("Autopilot compares pull requests with their base and monitors the default branch daily. "
              "Review the generated files before enabling workflows.", file=sys.stderr)
        return result
    if args.watch:
        from scripts.watch_setup import github
        return {_WATCH: github(args)}
    if not args.autofix:
        return {_DRAFT if args.draft_image else _GITHUB: _github(args)}
    return _automatic(args, root)


def _go_eligible(root):
    from scripts.action_autofix import select

    if select(root, go=True)["profile"] != "go":
        return False
    print("Trusted Go updates send dependency names and versions to proxy.golang.org and sum.golang.org. "
          "Only use public modules. The update job can run isolated tests and open a draft.", file=sys.stderr)
    return True


def _go_workflows(args, root):
    """Keep public module downloads separate from PR scans and watch rechecks."""
    scan = argparse.Namespace(**vars(args))
    eligible = _go_eligible(root)
    if eligible or args.autopilot:
        scan.daily = False
    files = {_GITHUB: _github(scan)}
    if not eligible:
        print("Read-only workflow only. No supported standalone Go test project was found.", file=sys.stderr)
        return files
    triggers, event = {"workflow_dispatch": {}}, _MANUAL
    if args.daily:
        triggers["schedule"] = [{"cron": "17 5 * * *"}]
        event = f"({_MANUAL} || github.event_name == 'schedule')"
    inputs = {"autofix": "true", "allow-go": "true", "github-token": "${{ github.token }}",
              "fail-on": "never", **_scan_inputs(args, gates=False)}
    if args.ai_preview:
        inputs["ai-mode"] = "preview"
    files[_DRAFT] = {
        "name": "Verified Go dependency fixes", "on": triggers,
        "permissions": {"contents": "read"},
        "concurrency": {"group": "depreach-verified-updates", "cancel-in-progress": False},
        "jobs": {"propose": {
            "if": (event + " && github.server_url == 'https://github.com' && github.ref_type == 'branch' && "
                   "github.ref_name == github.event.repository.default_branch && github.event.repository.fork == false"),
            "runs-on": "ubuntu-latest", "permissions": {"contents": "write", "pull-requests": "write"},
            "steps": [
                {"uses": _CHECKOUT, "with": {"persist-credentials": False}},
                {"uses": _ACTION + args.action_sha.lower(), "with": inputs},
            ],
        }},
    }
    return files


def _automatic(args, root):
    if args.allow_go:
        return _go_workflows(args, root)
    from scripts.ci_profile import detect_profile
    profile, reason = detect_profile(root)
    profiles = {"": profile} if profile in ("unittest", "pytest", "node:test") else {}
    scans = {}
    if not profiles and reason in ("multiple_projects", "unsupported_project"):
        from scripts.ci_components import select_components
        profiles, scans, reason = select_components(root, include_read_only=args.autopilot)
    scan = argparse.Namespace(**vars(args))
    if args.autopilot and scans and not profiles:
        scan.daily = False
        print(f"Read-only reports for {len(scans)} independent services. "
              "The overview runs daily without update permissions.", file=sys.stderr)
        return {_GITHUB: _github(scan), _SERVICES: _service_overview(args, scans)}
    if not profiles:
        print(f"Read-only workflow only ({reason}). Review inventory and tests before enabling drafts.",
              file=sys.stderr)
        if args.autopilot:
            scan.daily = False  # The separate monitor covers scheduled checks.
        return {_GITHUB: _github(scan)}

    # Only the trusted workflow needs a scheduled trigger. Let that job
    # attempt repairs regardless of the initial PR severity threshold.
    scan.daily = False
    jobs = {}
    for directory, profile in profiles.items():
        workflow = _draft(args, root, directory, profile, scan=scan)
        key = _service_key(directory) if directory else "propose"
        jobs[key] = workflow["jobs"]["propose"]
    if scans or args.autopilot:
        # Only the verified update jobs created above need write access.
        for job in jobs.values():
            job["permissions"] = workflow["permissions"].copy()
        workflow["permissions"] = {"contents": "read"}
    if scans:
        print(f"Trusted workflow includes {len(profiles) + len(scans)} services "
              f"({len(profiles)} eligible for drafts, {len(scans)} scan-only). "
              "Only draft jobs have write access. Pull requests scan the full checkout.", file=sys.stderr)
        condition = next(iter(jobs.values()))["if"]
        for directory in scans:
            jobs[_service_key(directory)] = _scan_job(args, directory, condition)
    if len(jobs) > 1:
        jobs["overview"] = _overview(jobs, args.action_sha)
    workflow["jobs"] = jobs
    return {_GITHUB: _github(scan), _DRAFT: workflow}


def _draft(args, root, directory, profile, *, scan=None):
    from scripts.isolated_tests import NODE_IMAGE, NODE_VERSION, PYTHON_IMAGE
    update = argparse.Namespace(**vars(args))
    update.fail_on = "never"
    update.fail_on_kev = False
    update.new_only = False
    update.fail_on_supply_chain = False
    if profile == "node:test":
        update.node_draft, update.draft_image = True, NODE_IMAGE
        if scan is not None:
            scan.node_target = {"node-version": NODE_VERSION, "target-os": "linux",
                                "target-cpu": "x64", "libc": "glibc"}
        pnpm = (root / directory / "pnpm-lock.yaml").is_file()
        registry = "npm registry (including the pinned pnpm CLI)" if pnpm else "npm"
    else:
        update.python_draft, update.draft_image = profile, PYTHON_IMAGE
        registry = "PyPI"
    print(f"Selected {profile}. The separate draft workflow permits {registry} downloads, "
          "isolated project tests and a GitHub write token.", file=sys.stderr)
    workflow = _github(update)
    if directory:
        job = workflow["jobs"]["propose"]
        job["name"] = "Verify " + directory
        job["steps"][-1]["with"]["project-directory"] = directory
    return workflow


def _existing(path):
    check_path(path, allow_missing=True)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Unsafe workflow destination")
    return True


def _include_instructions(args, exists):
    if args.sca:
        if not args.write:
            print("Preview only. No files written.", file=sys.stderr)
            if exists:
                print(f"{_INCLUDE} already exists. Compare the preview with the existing file.", file=sys.stderr)
            elif not args.gitlab_layout:
                print(f"After review, repeat with --write to create {_INCLUDE}.", file=sys.stderr)
        print(f"{_GITLAB} was not edited and inclusion was not checked.\n"
              "Check for a conflicting depreach-sca job. To gate deployment, keep existing needs "
              "and require depreach-sca.\n"
              "After reviewing the file, add this entry to the parent include list only if missing.",
              file=sys.stderr)
    else:
        print(f"Merge this local entry into the include list in {_GITLAB}.", file=sys.stderr)
    print(f"include:\n  - local: '/{_INCLUDE}'", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach init", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, nargs="?", default=Path("."))
    parser.add_argument("--platform", choices=("github", "gitlab"), default="github")
    parser.add_argument("--application-calls", action="store_true",
                        help="Include local Python and JS/TS call evidence in the GitLab SCA brief.")
    parser.add_argument("--gitlab-plan", action="count",
                        help="Preview a GitLab --sca setup plan without writing files.")
    parser.add_argument("--gitlab-preflight", action="count",
                        help="Check existing GitLab --sca files locally without writing or generating YAML.")
    parser.add_argument("--gitlab-layout", choices=("standalone", "include"),
                        help="Preview a standalone pipeline or local include with --platform gitlab --sca. "
                             "Cannot be combined with --write.")
    parser.add_argument("--allow-go", action="store_true",
                        help="Use only the public Go update profile with --sca, --autopilot or --autofix. "
                             "Trusted jobs may send module names and versions to proxy.golang.org and sum.golang.org.")
    parser.add_argument("--source", choices=("vdb", "osv"), default="vdb",
                        help="Advisory source for generated jobs. Defaults to vdb. "
                             "Selecting osv sends package names and versions to api.osv.dev during CI.")
    parser.add_argument("--action-sha", help="Reviewed full GitHub commit SHA of akiracrying/DepReach. "
                        "Defaults to the exact commit bundled in an official build.")
    parser.add_argument("--python-version", help="Target Python version for dependency markers")
    parser.add_argument("--pypi-releases", help="Workspace-relative PyPI JSON for a GitHub read-only scan")
    parser.add_argument("--image", action="append", metavar="IMAGE",
                        help="Supply one GitLab scanner image pinned by its published registry manifest digest.")
    parser.add_argument("--include-tags", action="store_true",
                        help="Also scan tag pipelines with --platform gitlab --sca. Keeps the existing job rules.")
    parser.add_argument("--fail-on", choices=("never", "any", "high", "critical"),
                        help="Default critical with --sca, high with --autopilot, never otherwise")
    parser.add_argument("--sca", action="store_true",
                        help="Generate a read-only depreach-sca job for GitLab or a GitHub release gate with a daily scan, "
                             "offline AI preview and optional trusted repair drafts")
    parser.add_argument("--autopilot", action="store_true",
                        help="Prepare GitHub pull request checks, a daily monitor and, when supported, "
                             "a daily draft workflow with registry downloads, isolated tests and write access. "
                             "Preview the YAML first, then add --write to create the files.")
    parser.add_argument("--fail-on-supply-chain", action="store_true",
                        help="Block npm or pnpm integrity and source changes or new npm install scripts in pull requests")
    parser.add_argument("--fetch-kev", action="store_true", help="Download the CISA KEV file in the generated job")
    parser.add_argument("--fetch-epss", action="store_true", help="Download the FIRST EPSS file in the generated job")
    parser.add_argument("--fail-on-kev", action="store_true", help="Block KEV matches in the scan job")
    parser.add_argument("--risk-max-age-days", type=int, help="Override the 14-day risk snapshot age limit")
    parser.add_argument("--node-version", help="Exact Node.js version for npm constraints in a GitHub job")
    parser.add_argument("--target-os", help="Deployment operating system for npm selection")
    parser.add_argument("--target-cpu", help="Deployment architecture for npm selection")
    parser.add_argument("--libc", choices=("glibc", "musl"), help="Target C library for npm selection")
    parser.add_argument("--autofix", action="store_true",
                        help="Also generate a trusted workflow for supported projects. Draft jobs enable public "
                             "registry lookups, archive downloads, isolated tests and write permissions. "
                             "Independent Maven and Go services in a mixed workflow get read-only scans.")
    parser.add_argument("--daily", action="store_true",
                        help="Include a daily trigger at 05:17 UTC for scans or drafts, or 05:37 UTC for watch")
    parser.add_argument("--watch", action="append", metavar="EVENT",
                        help="Generate a standalone GitHub monitor. Repeat for multiple watch events or use any.")
    parser.add_argument("--watch-registry", action="append", choices=("pypi", "npm", "cargo"), default=[],
                        help="Allow a public registry to receive candidate package details during rechecks. Repeatable.")
    parser.add_argument("--watch-mitigations", action="store_true",
                        help="Read the approved non-secret policy from the DEPREACH_MITIGATIONS repository variable")
    parser.add_argument("--require-complete", action="store_true",
                        help="With --watch or --sca, stop on gaps in the scan or recheck")
    parser.add_argument("--ai-prioritize-brief", action="count",
                        help="Use the highest-ranked validated GitLab brief finding for --ai-review.")
    parser.add_argument("--ai-review", action="count",
                        help="Opt into dependency advice on protected GitLab --sca pushes with a trusted host.")
    parser.add_argument("--ai-provider", action="append", metavar="PROVIDER",
                        help="For --ai-review, choose deepseek, openai or claude.")
    parser.add_argument("--ai-model", action="append", metavar="MODEL",
                        help="Non-secret model identifier for --ai-review.")
    parser.add_argument("--ai-preview", action="store_true",
                        help="Preview explanation requests offline. GitLab requires --sca and previews dependency paths only.")
    parser.add_argument("--reachability", action="store_true",
                        help="Generate an isolated read-only GitHub job for a trusted evidence artifact.")
    parser.add_argument("--ai-scope", choices=("dependencies", "reachability"),
                        help="Select dependency evidence or the GitHub reachability preview.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--new-only", action="store_true", help="Compare GitHub pull requests to their base commit")
    mode.add_argument("--cargo-draft", metavar="IMAGE", help="GitHub manual Cargo draft job with crates.io lookups, "
                      "write permissions and a reviewed Cargo checker image pinned by registry digest.")
    mode.add_argument("--draft-image", help="Manual GitHub draft delivery only. Enables registry lookups and "
                      "write permissions. Requires a reviewed checker image pinned by registry digest.")
    mode.add_argument("--python-draft", choices=("unittest", "pytest"),
                      help="Manual GitHub draft workflow with built-in Python 3.11 checks, PyPI downloads and write permissions")
    mode.add_argument("--node-draft", action="store_true",
                      help="Manual GitHub draft workflow with built-in node:test, npm registry downloads "
                           "(including the pinned pnpm CLI for pnpm v9) and write permissions")
    parser.add_argument("--write", action="store_true", help="Create a new workflow file instead of printing YAML")
    args = parser.parse_args(argv)
    planning = vars(args).pop("gitlab_plan")
    preflight = vars(args).pop("gitlab_preflight")
    if planning:
        flags = [v.split("=", 1)[0] for v in (sys.argv[1:] if argv is None else argv) if v.startswith("--")]
        allowed = {"--platform", "--sca", "--image", "--include-tags", "--gitlab-plan"}
        if (planning != 1 or args.platform != "gitlab" or not args.sca or args.write or preflight
                or len(flags) != len(set(flags)) or set(flags) - allowed):
            parser.error("Use --gitlab-plan once with --platform gitlab --sca --image and optional --include-tags.")
    if preflight and (preflight != 1 or args.platform != "gitlab" or not args.sca or args.write or args.gitlab_layout):
        parser.error("--gitlab-preflight requires GitLab --sca without --write or --gitlab-layout.")
    _validate(parser, args)
    if args.source == "osv":
        print("Generated jobs send package names and versions to the OSV API at api.osv.dev.",
              file=sys.stderr)
    included = False
    try:
        if planning:
            from scripts.gitlab_setup_cli import emit
            from scripts.gitlab_setup_plan import plan
            from scripts.gitlab_preflight import profile

            result = plan(args.root, profile(args.image, include_tags=args.include_tags))
            print("Use python -m scripts.gitlab_setup_cli with the same root and image, --profile scan"
                  + (" --include-tags" if args.include_tags else ""))
            return emit(result.summary())
        if preflight:
            from scripts.gitlab_preflight_cli import emit, run
            return emit(run(args.root, args))
        root = args.root.absolute()
        check_path(root)
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise ValueError("Expected project directory")
        included = args.platform == "gitlab" and _existing(root / _GITLAB)
        if args.gitlab_layout:
            # Preview a different layout without bypassing the existing destination checks.
            if included and args.gitlab_layout == "standalone":
                _existing(root / _INCLUDE)
            included = args.gitlab_layout == "include"
        workflows = _workflows(args, root, included)
        # A stale draft workflow may still have write permissions even
        # after a repository loses its eligible checker profile.
        targets = set(workflows)
        if args.platform == "github":
            from scripts.sca_workflow import CHECK, MAINTENANCE
            targets.update((CHECK, MAINTENANCE))
        if args.platform == "github" and args.sca:
            targets.update((_GITHUB, _WATCH, _DRAFT, _SERVICES, _REACH))
        if args.autopilot:
            targets.update((_GITHUB, _WATCH, _DRAFT, _SERVICES))
        include_exists = False
        for filename in targets:
            if not _existing(root / filename):
                continue
            if args.write:
                raise FileExistsError
            if filename == _INCLUDE:
                include_exists = True
        for number, (filename, workflow) in enumerate(workflows.items()):
            text = yaml.dump(workflow, Dumper=_WorkflowDumper, sort_keys=False, width=160)
            if args.write:
                # Create read-only workflows first. Exclusive writes also
                # protect files that appear after preflight.
                _save_new(root / filename, text.encode("utf-8"))
                print(f"Created {filename}")
            elif args.gitlab_layout and hasattr(sys.stdout, "buffer"):
                # Match the generated file even when stdout translates LF to CRLF.
                sys.stdout.buffer.write(text.encode("utf-8"))
            else:
                if number:
                    print("---")
                if len(workflows) > 1:
                    print(f"# {filename}")
                sys.stdout.write(text)
        if included:
            _include_instructions(args, include_exists)
        return 0
    except yaml.YAMLError:
        print("DepReach init could not render workflow YAML.", file=sys.stderr)
    except FileExistsError:
        if included and args.sca:
            print(f"DepReach init will not overwrite {_INCLUDE}. "
                  "Run again without --write to compare the preview with the existing file.", file=sys.stderr)
        else:
            print("DepReach init will not overwrite an existing workflow.", file=sys.stderr)
    except (OSError, ValueError, RuntimeError):
        print("DepReach init requires a safe project directory and an unlinked workflow path.", file=sys.stderr)
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
