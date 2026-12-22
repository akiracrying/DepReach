"""Opt-in draft delivery for a trusted default-branch GitHub Actions job.

Use the Git Data API so no Git hooks, worktree filters or local credentials
participate. Never follow links returned by the API or force update a branch.
"""
import base64
import hashlib
import os
import re
from pathlib import Path
from urllib.parse import quote

import requests

from scripts.isolated_tests import excluded_name, file_set_digest, git_blob as _blob

_BRANCH = "depreach/verified-updates"
_TITLE = "Update dependencies checked by DepReach"
_MARKER = "<!-- depreach:verified-updates:v1 -->"
_SHA = re.compile(r"[0-9a-f]{40}")
_INPUT = re.compile(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*(?:requirements(?:-[a-zA-Z0-9_-]+)?\.txt|"
                    r"package-lock\.json|npm-shrinkwrap\.json|Cargo\.lock)")


class DeliveryBlocked(Exception):
    """Fixed reason codes only."""


def _check(condition, reason):
    if not condition:
        raise DeliveryBlocked(reason)


class GitHub:
    def __init__(self, repository, token):
        self.base = f"https://api.github.com/repos/{repository}"
        self.token = token

    def request(self, method, path, *, body=None, params=None, missing_ok=False):
        with requests.Session() as session:
            session.trust_env = False
            headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json"}
            with session.request(method, self.base + path, headers=headers, json=body, params=params,
                                 allow_redirects=False, timeout=(5, 25)) as response:
                if missing_ok and response.status_code == 404:
                    return None
                _check(response.status_code in {200, 201}, f"api_http_{response.status_code}")
                return response.json()


def _sha(value):
    _check(isinstance(value, str) and _SHA.fullmatch(value), "invalid_git_object")
    return value


def _confirm_tree(tree, entries, verified):
    """Compare the complete test scope against the base and proposed Git trees."""
    expected = {item["path"]: item["sha"] for item in entries}
    before, after = [], []
    seen = set()
    for item in tree:
        name = item["path"]
        parts = name.split("/")
        _check(name not in seen and all(p not in ("", ".", "..") and "\0" not in p for p in parts),
               "invalid_tree_path")
        seen.add(name)
        if any(excluded_name(p) for p in parts) or item["type"] == "tree":
            continue
        _check(item["type"] == "blob" and item["mode"] in ("100644", "100755"), "unsupported_tree_entry")
        oid = _sha(item["sha"])
        before.append((name, item["mode"], oid))
        after.append((name, item["mode"], expected.get(name, oid)))
    _check(verified == {"before": file_set_digest(before), "after": file_set_digest(after)},
           "verified_tree_mismatch")


def _known_source(info, expected):
    if info.get("source") != expected:
        return False
    if expected == "vdb":
        return info.get("mode") == "local" and info.get("update") in {"current", "updated"}
    return info.get("mode") == "network" or (
        info.get("mode") == "snapshot" and re.fullmatch(r"[a-f0-9]{64}", info.get("sha256", "")))


def _changes(root, proposals, report):
    _check(report.get("verification") == "passed" and report.get("exit_code") == 0
           and not report.get("errors") and not report.get("skipped"), "verification_incomplete")
    projects = {p["manifest"]: p for p in report["projects"]}
    _check(any(_known_source(report.get("advisories", {}), source) for source in ("vdb", "osv")),
           "unverified_advisories")
    for item in projects.values():
        _check(item["status"] == "scanned" and not item["lookup_issues"]
               and (item["completeness"] == "complete" or
                    (item["provider"] == "cargo" and item["update"] == "proposed" and
                     item["inventory_reasons"] == ["cargo_features_and_target_unknown"]) or
                    (item["provider"] == "pinned_requirements" and
                     item["inventory_reasons"] == ["transitive_closure_not_established"])),
               "coverage_incomplete")
    _check(0 < len(proposals) <= 25, "update_count")
    changes = {}
    for path, before, after in proposals:
        name = path.relative_to(root).as_posix()
        _check(_INPUT.fullmatch(name) and name not in changes and name in projects, "unsupported_update_path")
        kind = "cargo" if path.name == "Cargo.lock" else "pypi" if name.endswith(".txt") else "npm"
        if kind == "cargo":
            from scripts.discovery import declaration_bytes
            project = projects[name]
            _check(project["provider"] == "cargo" and not report.get("python_checks") and not report.get("node_checks")
                   and project.get("input_sha256") == hashlib.sha256(before).hexdigest()
                   and project.get("manifest_sha256") == hashlib.sha256(
                       declaration_bytes(path.with_name("Cargo.toml"), 1024 * 1024)).hexdigest(),
                   "cargo_inputs_changed")
        _check(_known_source(report.get("releases", {}).get(kind, {}), kind), "unverified_releases")
        _check(projects[name]["update"] == "proposed" and before != after and len(after) <= 8 * 1024 * 1024,
               "unverified_change")
        _check(path.read_bytes() == before, "checkout_changed")
        changes[name] = (before, after)
    return changes


def _deliver(api, repository, base, expected, run_id, changes, verified):
    _check(api.request("GET", "")["default_branch"] == base and base != _BRANCH, "wrong_base_branch")

    def check_base():
        current = api.request("GET", "/git/ref/heads/" + quote(base, safe="/"))
        _check(current["object"]["sha"] == expected, "base_changed_rescan_required")

    def check_head(sha):
        current = api.request("GET", "/git/ref/heads/" + _BRANCH)
        _check(current["object"]["sha"] == sha, "branch_changed")

    check_base()
    owner = repository.split("/")[0]
    params = {"state": "all", "head": f"{owner}:{_BRANCH}", "per_page": 2, "sort": "created", "direction": "desc"}
    pulls = api.request("GET", "/pulls", params=params)
    prior = pulls[0] if pulls else None
    branch = api.request("GET", "/git/ref/heads/" + _BRANCH, missing_ok=True)
    tip = _sha(branch["object"]["sha"]) if branch else None
    if prior and prior["state"] == "closed":
        _check(prior.get("merged_at") and not branch, "prior_pull_request_closed_or_branch_retained")
        prior = None
    old_tip = tip

    def check_pull(pull, sha, marker=old_tip):
        _check(sha and pull["state"] == "open" and pull["draft"] is True and pull["base"]["ref"] == base
               and pull["head"]["ref"] == _BRANCH and pull["head"]["repo"]["full_name"] == repository
               and pull["head"]["sha"] == sha and pull["user"]["login"] == "github-actions[bot]"
               and _MARKER in (pull.get("body") or ""),
               "pull_request_ownership")
        _check(f"<!-- depreach:head:{marker} -->" in pull["body"], "unrecognized_branch_tip")

    if prior:
        check_pull(prior, tip)
        endpoint = "/pulls/" + str(int(prior["number"]))
    if tip:
        _check(prior and f"<!-- depreach:head:{tip} -->" in prior["body"], "unrecognized_branch_tip")
        commit = api.request("GET", "/commits/" + tip)
        _check((commit.get("committer") or {}).get("login") == "github-actions[bot]"
               and commit["commit"]["message"].startswith(_TITLE + "\n\n" + _MARKER + "\n"),
               "branch_ownership")
    original = api.request("GET", "/git/commits/" + expected)
    base_tree = _sha(original["tree"]["sha"])
    tree = api.request("GET", "/git/trees/" + base_tree, params={"recursive": "1"})
    _check(tree.get("truncated") is False, "incomplete_remote_tree")
    files = {f["path"]: f for f in tree["tree"]}
    entries = []
    for path, (before, after) in sorted(changes.items()):
        file = files.get(path, {})
        _check(file.get("mode") == "100644" and file.get("type") == "blob" and file.get("sha") == _blob(before),
               "base_file_mismatch")
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": _blob(after)})
    _confirm_tree(tree["tree"], entries, verified)
    fingerprint = hashlib.sha256((expected + "".join(e["path"] + "\0" + e["sha"] for e in entries)).encode()).hexdigest()
    message = f"{_TITLE}\n\n{_MARKER}\n{fingerprint}"
    same = tip and commit["commit"]["message"].strip() == message
    if same and prior:
        check_base()
        check_head(tip)
        check_pull(api.request("GET", endpoint), tip)
        return {"status": "unchanged", "pull_request": prior["number"], "head_sha": tip, "base_sha": expected}
    if not same:
        check_base()
        for entry in entries:
            content = changes[entry["path"]][1]
            response = api.request("POST", "/git/blobs", body={
                "content": base64.b64encode(content).decode("ascii"), "encoding": "base64"})
            _check(response["sha"] == entry["sha"], "uploaded_blob_mismatch")
        tree = api.request("POST", "/git/trees", body={"base_tree": base_tree, "tree": entries})
        parents = [tip, expected] if tip and tip != expected else [expected]
        created = api.request("POST", "/git/commits", body={"message": message, "tree": _sha(tree["sha"]),
                                                             "parents": parents})
        new = _sha(created["sha"])
        check_base()
        if tip:
            check_head(tip)
            check_pull(api.request("GET", endpoint), tip)
            api.request("PATCH", "/git/refs/heads/" + _BRANCH, body={"sha": new, "force": False})
        else:
            api.request("POST", "/git/refs", body={"ref": "refs/heads/" + _BRANCH, "sha": new})
        tip = new
    check_base()
    check_head(tip)
    link = f"https://github.com/{repository}/actions/runs/{run_id}"
    body = (f"{_MARKER}\n<!-- depreach:head:{tip} -->\n\nUpdated {len(entries)} dependency file(s) against \x60{expected}\x60. "
            f"The original and proposed snapshots passed the configured checks. "
            f"[Review scan results and remaining findings]({link}) before merging.")
    if prior:
        check_pull(api.request("GET", endpoint), tip)
        number = int(prior["number"])
        opened = api.request("PATCH", f"/pulls/{number}", body={"body": body})
    else:
        opened = api.request("POST", "/pulls", body={"head": _BRANCH, "base": base,
                                                     "draft": True, "title": _TITLE, "body": body})
        number = int(opened["number"])
    check_base()
    check_head(tip)
    check_pull(opened, tip, marker=tip)
    _check(int(opened["number"]) == number, "pull_request_ownership")
    return {"status": "updated" if prior else "created", "pull_request": number,
            "head_sha": tip, "base_sha": expected}


def submit(root, proposals, report):
    """Read the explicit Actions token only in an authorized draft job."""
    try:
        _check(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("GITHUB_EVENT_NAME") in
               {"schedule", "workflow_dispatch"} and os.getenv("GITHUB_REF_TYPE") == "branch"
               and os.getenv("GITHUB_SERVER_URL") == "https://github.com", "unsupported_event")
        repository = os.environ["GITHUB_REPOSITORY"]
        token = os.environ["DEPREACH_GITHUB_TOKEN"]
        base, run_id = os.environ["GITHUB_REF_NAME"], os.environ["GITHUB_RUN_ID"]
        _check(Path(os.environ["GITHUB_WORKSPACE"]).resolve() == root.resolve()
               and re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", repository)
               and re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_./-]*", base) and ".." not in base
               and run_id.isdigit() and token, "invalid_actions_context")
        changes = _changes(root, proposals, report)
        return _deliver(GitHub(repository, token), repository, base, _sha(os.environ["GITHUB_SHA"]), run_id,
                        changes, report["verified_inputs"])
    except DeliveryBlocked as exc:
        return {"status": "blocked", "reason": str(exc)}
    except (OSError, requests.RequestException, ValueError, KeyError, TypeError, AttributeError, IndexError):
        return {"status": "blocked", "reason": "delivery_unavailable"}
