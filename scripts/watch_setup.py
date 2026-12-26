"""Generate the standalone GitHub monitor for an approved watch configuration."""

_MODE = "${{ steps.history.outputs.mode }}"
_RUN_ID = "${{ steps.history.outputs.run-id }}"
_ARTIFACT_ID = "${{ steps.history.outputs.artifact-id }}"
_TOKEN = "${{ github.token }}"
_PREVIOUS = "${{ runner.temp }}/previous"
_WATCH = "steps.history.outputs.mode == 'watch'"
_SCAN = "steps.history.outputs.mode == 'scan'"

# The download action consumes JavaScript numbers. Never round a selected ID
# or let a missing one broaden the download to every artifact in the run.
_IDS = """import os
import re

def valid_id(value):
    return re.fullmatch(r"[1-9][0-9]{0,15}", value) and int(value) < 2**53

mode = os.environ["MODE"]
"""
_HISTORY = _IDS + """run = os.environ["RUN_ID"]
artifact = os.environ["ARTIFACT_ID"]
if mode == "watch":
    if not (valid_id(run) and valid_id(artifact)):
        raise SystemExit("Expected one previous run and artifact.")
elif mode != "scan" or run or artifact:
    raise SystemExit("Unexpected history selection.")
"""
_UPLOAD = _IDS + """scan = os.environ["SCAN_ID"]
watch = os.environ["WATCH_ID"]
if not ((mode == "scan" and valid_id(scan) and not watch)
        or (mode == "watch" and valid_id(watch) and not scan)):
    raise SystemExit("DepReach could not confirm the report upload.")
"""
_MITIGATIONS = """import json
import os
from pathlib import Path

def unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError
    return value

def reject_constant(_):
    raise ValueError

try:
    text = os.environ.pop("POLICY")
    raw = text.encode("utf-8")
    if len(raw) > 32 * 1024:
        raise ValueError
    policy = json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)
    if not isinstance(policy, dict) or not policy:
        raise ValueError
    folder = Path(os.environ["RUNNER_TEMP"])
    if not folder.is_absolute() or folder.resolve(strict=True) != folder:
        raise ValueError
    path = folder / "depreach-mitigations.json"
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(raw)
except Exception:
    raise SystemExit("Cannot prepare the mitigation policy.") from None
"""


def _python(name, script, **env):
    return {"name": name, "shell": "python3 -I -S {0}", "working-directory": "${{ runner.temp }}",
            "env": env, "run": script}


def github(args):
    from scripts.ci_setup import _ACTION, _CHECKOUT, _DOWNLOAD, _MANUAL

    ref = "@" + args.action_sha.lower()
    repo = _ACTION.removesuffix("@")
    triggers = {"workflow_dispatch": {"inputs": {"fresh": {
        "description": "Start a new inventory with a full scan", "type": "boolean", "default": False,
    }}}}
    event = _MANUAL
    if args.daily:
        triggers["schedule"] = [{"cron": "37 5 * * *"}]
        event = f"({_MANUAL} || github.event_name == 'schedule')"
    policy = {"require-complete": "true"} if args.require_complete else {}
    if getattr(args, "source", "vdb") == "osv":
        policy["source"] = "osv"
    registries = {"allow-" + name: "true" for name in args.watch_registry}
    steps = [
        {"id": "history", "uses": repo + "/history" + ref,
         "with": {"github-token": _TOKEN, "fresh": "${{ inputs.fresh && 'true' || 'false' }}"}},
        _python("Validate history selection", _HISTORY, MODE=_MODE, RUN_ID=_RUN_ID, ARTIFACT_ID=_ARTIFACT_ID),
    ]
    if args.watch_mitigations:
        policy["mitigations"] = "${{ runner.temp }}/depreach-mitigations.json"
        steps.append({"id": "mitigations", **_python("Prepare mitigation policy", _MITIGATIONS,
                                                   POLICY="${{ vars.DEPREACH_MITIGATIONS }}")})
    steps.extend([
        {"if": _WATCH, "uses": _DOWNLOAD,
         "with": {"github-token": _TOKEN, "run-id": _RUN_ID, "artifact-ids": _ARTIFACT_ID,
                  "merge-multiple": "true", "path": _PREVIOUS}},
        {"id": "watch", "if": _WATCH, "uses": repo + "/watch" + ref,
         "with": {"previous": _PREVIOUS, "fail-on-event": ",".join(args.watch), **policy, **registries}},
        {"if": _SCAN, "uses": _CHECKOUT, "with": {"persist-credentials": False, "ref": "${{ github.sha }}"}},
        {"id": "scan", "if": _SCAN, "uses": repo + ref, "with": {"fail-on": args.fail_on, **policy}},
        _python("Confirm report upload", _UPLOAD, MODE=_MODE, SCAN_ID="${{ steps.scan.outputs.artifact-id }}",
                WATCH_ID="${{ steps.watch.outputs.artifact-id }}"),
    ])
    return {
        "name": "DepReach watch",
        "on": triggers,
        "permissions": {"contents": "read", "actions": "read"},
        "concurrency": {"group": "depreach-watch-${{ github.repository }}", "cancel-in-progress": False},
        "jobs": {"monitor": {
            "if": (event + " && github.server_url == 'https://github.com' && github.ref_type == 'branch' && "
                   "github.ref_name == github.event.repository.default_branch"),
            "runs-on": "ubuntu-latest",
            "steps": steps,
        }},
    }
