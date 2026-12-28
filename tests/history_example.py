"""Read back only the synthetic watch artifact produced by this test run."""
import importlib.util
import os
from pathlib import Path
import re
import sys


def _selector():
    name = "depreach_test_history"
    path = Path(__file__).resolve().parents[1] / "history/select_report.py"
    spec = importlib.util.spec_from_file_location(name, path)
    selector = importlib.util.module_from_spec(spec)
    sys.modules[name] = selector
    spec.loader.exec_module(selector)
    return selector


def check(selector, env):
    raw = env["SAVED_ID"]
    if (env["GITHUB_EVENT_NAME"] != "push" or env["GITHUB_REF_TYPE"] != "branch"
            or env["GITHUB_SERVER_URL"] != "https://github.com"
            or env["GITHUB_API_URL"] != "https://api.github.com"
            or not re.fullmatch(r"[1-9][0-9]{0,15}", raw) or int(raw) >= 2**53):
        raise ValueError
    # The product permits only its scheduled/manual monitor. This test instead
    # checks metadata for this push, without changing its authorization rules.
    # GitHub records the caller workflow when Release invokes Tests on main.
    workflow = "release.yml" if env["GITHUB_REF_NAME"] == "main" else "tests.yml"
    ctx = selector.Context(repository=env["GITHUB_REPOSITORY"], repository_id=int(env["GITHUB_REPOSITORY_ID"]),
                           branch=env["GITHUB_REF_NAME"], sha=env["GITHUB_SHA"], run_id=int(env["GITHUB_RUN_ID"]),
                           run_number=int(env["GITHUB_RUN_NUMBER"]), run_attempt=int(env["GITHUB_RUN_ATTEMPT"]),
                           event="push", workflow=".github/workflows/" + workflow)
    get = selector.github(ctx, env["DEPREACH_HISTORY_TOKEN"])
    print("Checking workflow run identity")
    if not selector.current(ctx, get):
        raise ValueError
    print("Checking artifact identity")
    response = get(f"/actions/runs/{ctx.run_id}/artifacts?per_page=100")
    record, = [item for item in response["artifacts"] if item.get("id") == int(raw)]
    if not record["name"].startswith("depreach-watch-") or selector.validate_artifact(ctx, ctx.run_id, record) != int(raw):
        raise ValueError
    print("Verified the synthetic report uploaded by this run")


if __name__ == "__main__":
    try:
        check(_selector(), os.environ)
    except Exception:
        raise SystemExit("Cannot verify the test workflow or the selected report.") from None
