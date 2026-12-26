"""Opt-in draft delivery for a trusted default-branch GitHub Actions job.

Use the Git Data API so no Git hooks, worktree filters or local credentials
participate. Never follow links returned by the API or force update a branch.
"""
import base64
import hashlib
import os
import re
import unicodedata
from pathlib import Path
from urllib.parse import quote

import requests

from scripts.discovery import check_path, declaration_bytes
from scripts.isolated_tests import _valid_suite, excluded_name, file_set_digest, git_blob as _blob

_BRANCH = "depreach/verified-updates"
_TITLE = "Update dependencies checked by DepReach"
_MARKER = "<!-- depreach:verified-updates:v1 -->"
_SHA = re.compile(r"[0-9a-f]{40}")
_INPUT = re.compile(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*(?:requirements(?:-[a-zA-Z0-9_-]+)?\.txt|"
                    r"package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|Cargo\.lock)")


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


def _component(root, workspace, proposals, report):
    """Bind the service-relative report to one supported file in this checkout."""
    from scripts.ci_components import valid_path

    directory = report["project_directory"]
    _check(valid_path(directory) and workspace.is_absolute() and not str(workspace).startswith(("\\\\", "//"))
           and ".." not in workspace.parts and root.parts == (workspace / directory).parts,
           "invalid_component_directory")
    check_path(root)
    _check(root.resolve(strict=True).relative_to(workspace.resolve(strict=True)).parts == tuple(directory.split("/")),
           "invalid_component_directory")
    _check(report.get("status", "scanned") in ("scanned", "observed")
           and report.get("coverage", "partial") in ("complete_for_inputs", "partial")
           and report["errors"] == report["skipped"] == [], "verification_incomplete")
    _check(len(proposals) == len(report["projects"]) == 1, "update_count")
    path, before, _ = proposals[0]
    project = report["projects"][0]
    if project["provider"] == "pinned_requirements":
        name, key, profiles = "requirements.txt", "python_checks", ("unittest", "pytest")
    elif project["provider"] == "pnpm":
        name, key, profiles = "pnpm-lock.yaml", "node_checks", ("node:test",)
    else:
        _check(project["provider"] == "npm", "unsupported_component")
        name, key, profiles = "package-lock.json", "node_checks", ("node:test",)
    _check(path.parts == (*root.parts, name) and project["manifest"] == name, "unsupported_update_path")
    _check(report.keys() & {"python_checks", "node_checks"} == {key}
           and report[key]["profile"] in profiles and _valid_suite(report[key]), "verification_incomplete")
    _check((project["completeness"] == "complete" and not project["inventory_reasons"])
           or (key == "python_checks" and project["completeness"] == "partial"
               and project["inventory_reasons"] == ["transitive_closure_not_established"]), "coverage_incomplete")
    check_path(path)
    _check(path.lstat().st_nlink == 1 and project["input_sha256"] == hashlib.sha256(before).hexdigest(),
           "checkout_changed")
    return directory


def _tree_key(path):
    key = unicodedata.normalize("NFC", path).casefold().replace("\\", "/")
    return "/".join(p.rstrip(". ") for p in key.split("/"))


def _check_pnpm_layout(tree, directory):
    """Include hidden manager inputs and inherited workspace configuration in the remote check."""
    from scripts.pnpm_ci import conflicts

    scope = _tree_key(directory or "")
    for item in tree:
        parent, _, name = _tree_key(item["path"]).rpartition("/")
        if parent == scope or not parent or scope.startswith(parent + "/"):
            _check(not conflicts(name) and (parent == scope or name not in {"package.json", "pnpm-lock.yaml"}),
                   "unsupported_pnpm_layout")


def _check_go_layout(tree):
    """Include remote workspace and vendoring inputs even if excluded by the checker."""
    from scripts import ci_profile, go_profile

    blocked = ci_profile._MARKERS | go_profile._CONFIG
    seen = set()
    for item in tree:
        path = item["path"]
        key = _tree_key(path)
        parts = key.split("/")
        _check(key not in seen and "\\" not in path and all(not p.endswith((".", " ")) for p in path.split("/"))
               and (path.startswith(".github/workflows/") or path in ("go.mod", "go.sum")
                    or not any(p in blocked for p in parts)),
               "unsupported_go_layout")
        _check((item["type"] == "tree" and item["mode"] == "040000")
               or (item["type"] == "blob" and item["mode"] in ("100644", "100755")), "unsupported_tree_entry")
        seen.add(key)


def _component_tree(tree, directory):
    """Project the exact Git subtree into the service-relative paths tested by the checker."""
    prefix = directory + "/"
    parts = directory.split("/")
    ancestors = {"/".join(parts[:n]) for n in range(1, len(parts) + 1)}
    folded, folded_prefix = {name.casefold() for name in ancestors}, prefix.casefold()
    seen, directories, selected = set(), set(), []
    for item in tree:
        path = item["path"]
        _check(all(p not in ("", ".", "..") and "\0" not in p for p in path.split("/")), "invalid_tree_path")
        # Reject aliases of the selected path without inspecting sibling file contents.
        key = _tree_key(path)
        if key not in folded and not key.startswith(folded_prefix):
            continue
        _check((path in ancestors or path.startswith(prefix)) and key not in seen
               and "\\" not in path and all(not p.endswith((".", " ")) for p in path.split("/")), "invalid_tree_path")
        seen.add(key)
        _sha(item["sha"])
        if item["type"] == "tree":
            _check(item["mode"] == "040000", "unsupported_tree_entry")
            directories.add(path)
        else:
            _check(item["type"] == "blob" and item["mode"] in ("100644", "100755"), "unsupported_tree_entry")
        if path not in ancestors:
            selected.append({**item, "path": path[len(prefix):]})
    _check(ancestors <= directories and all((prefix + item["path"]).rsplit("/", 1)[0] in directories
                                           for item in selected), "incomplete_remote_tree")
    return selected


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


def _check_hashed_change(project, report, proposals, before, after):
    """Bind the built-in Python checks to exactly the tested version and digest edits."""
    from scripts.hashed_pins import parse_hashed, render_hashed
    from scripts.remediation import version_hint

    checks = report.get("python_checks")
    verified = report.get("verified_inputs")
    _check(len(proposals) == len(report["projects"]) == 1 and project["manifest"] == "requirements.txt"
           and project["provider"] == "pinned_requirements" and project.get("hash_mode") == "declared"
           and project.get("input_sha256") == hashlib.sha256(before).hexdigest()
           and project.get("declared_hashes_verified") is True
           and ("pin_graph" not in project or project["pin_graph"].get("status") == "resolved")
           and isinstance(verified, dict) and verified.keys() == {"before", "after"}
           and all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in verified.values())
           and verified["before"] != verified["after"]
           and isinstance(checks, dict) and checks.get("profile") in ("unittest", "pytest")
           and _valid_suite(checks) and "node_checks" not in report, "unverified_hashed_update")
    old, new = parse_hashed(before), parse_hashed(after)
    _check(old and new and old.keys() == new.keys(), "invalid_hashed_update")
    updates = {}
    for package, pin in old.items():
        target = new[package]
        if target.version != pin.version:
            prefix = "pkg:pypi/" + package
            _check(target.sha256 != pin.sha256 and version_hint(prefix + "@" + pin.version, prefix, target.version),
                   "invalid_hashed_update")
            updates[package] = target.version, target.sha256
    # Reconstruct from the approved original, preserving every other byte,
    # including comments, continuation lines and hashes of unchanged packages.
    _check(updates and len(old) + len(updates) <= 64 and render_hashed(before, updates) == after,
           "invalid_hashed_update")


def _check_pnpm_change(root, project, report, proposals, pnpm_proof):
    """Recreate both frozen registries and project snapshots before contacting GitHub."""
    from scripts import isolated_tests
    from scripts.checked_pnpm import CLI

    reason = "unverified_pnpm_update"
    _check(len(proposals) == len(report["projects"]) == 1 and project["manifest"] == "pnpm-lock.yaml"
           and project["provider"] == "pnpm" and not project["inventory_reasons"]
           and project.get("checker") == "pnpm_node_test"
           and report.get("coverage") == "complete_for_inputs" and not report.get("python_checks")
           and isinstance(pnpm_proof, tuple) and len(pnpm_proof) == 2, reason)
    path, before, after = proposals[0]
    tests, options = pnpm_proof
    _check(path == root / "pnpm-lock.yaml" and options.get("node_profile") is True
           and options.get("image") == isolated_tests.NODE_IMAGE and not options.get("python_profile")
           and not options.get("regression") and callable(options.get("lookup_release")), reason)
    verified = isolated_tests.confirm(root, proposals, tests, **options)
    _check(verified and report.get("verified_inputs") == verified, reason)
    stage, result = tests["module_preparation"], tests["after"]
    _check(project["input_sha256"] == hashlib.sha256(before).hexdigest()
           and project.get("manifest_sha256") == hashlib.sha256(
               declaration_bytes(root / "package.json", 1024 * 1024)).hexdigest()
           and report.get("node_checks") == {
               "profile": "node:test", "tests": result["tests"], "suite_sha256": result["suite_sha256"],
               "manager": f"pnpm@{CLI.version}", "pnpm_checker_sha256": tests["pnpm_checker_sha256"],
               "registry_sha256": {s: stage[s]["manifest_sha256"] for s in ("before", "after")},
               "lock_sha256": {"before": hashlib.sha256(before).hexdigest(),
                               "after": hashlib.sha256(after).hexdigest()},
           } and _valid_suite(report["node_checks"]), reason)


def _changes(root, proposals, report, *, pnpm_proof=None, go_proof=None):
    from scripts.hashed_fix import requested

    _check(report.get("verification") == "passed" and report.get("exit_code") == 0
           and not report.get("errors") and not report.get("skipped"), "verification_incomplete")
    projects = {p["manifest"]: p for p in report["projects"]}
    _check(any(_known_source(report.get("advisories", {}), source) for source in ("vdb", "osv")),
           "unverified_advisories")
    if (go_proof is not None or "go_checks" in report or report.get("autofix_profile") == "go"
            or any(p.get("provider") == "gomod" for p in projects.values())):
        from scripts import github_go
        _check(pnpm_proof is None, "unverified_go_update")
        changes = github_go.changes(root, proposals, report, go_proof)
        _check(changes, "unverified_go_update")
        return changes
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
        project = projects[name]
        pnpm = path.name == "pnpm-lock.yaml" or project.get("provider") == "pnpm"
        if pnpm:
            _check_pnpm_change(root, project, report, proposals, pnpm_proof)
        else:
            _check(pnpm_proof is None, "unverified_pnpm_update")
        if kind == "pypi":
            _check(isinstance(before, bytes) and isinstance(after, bytes), "unverified_change")
        hashed = project.get("hash_mode") == "declared" or (kind == "pypi" and (requested(before) or requested(after)))
        if hashed:
            _check_hashed_change(project, report, proposals, before, after)
            check_path(path)
            _check(path.lstat().st_nlink == 1, "checkout_changed")
        if kind == "cargo":
            _check(project["provider"] == "cargo" and not report.get("python_checks") and not report.get("node_checks")
                   and project.get("input_sha256") == hashlib.sha256(before).hexdigest()
                   and project.get("manifest_sha256") == hashlib.sha256(
                       declaration_bytes(path.with_name("Cargo.toml"), 1024 * 1024)).hexdigest(),
                   "cargo_inputs_changed")
        _check(_known_source(report.get("releases", {}).get(kind, {}), kind), "unverified_releases")
        _check(projects[name]["update"] == "proposed" and before != after and len(after) <= 8 * 1024 * 1024,
               "unverified_change")
        current = declaration_bytes(path) if hashed or pnpm or "project_directory" in report else path.read_bytes()
        _check(current == before, "checkout_changed")
        changes[name] = (before, after)
    return changes


def _deliver(api, repository, base, expected, run_id, changes, verified, *, directory="", reconfirm=None):
    go = "go.mod" in changes
    branch_name, title, marker = _BRANCH, _TITLE, _MARKER
    prefix = scope = ""
    if directory:
        identity = hashlib.sha256(directory.encode("ascii")).hexdigest()
        branch_name += "-" + identity
        title += " in " + directory
        marker = f"<!-- depreach:verified-updates:v1:{identity} -->"
        prefix = directory + "/"
        scope = f"Tests covered only `{directory}`. "
    repo = api.request("GET", "")
    _check(repo["default_branch"] == base and base != branch_name, "wrong_base_branch")
    if directory:
        _check(repo["full_name"] == repository and not repo.get("fork"), "invalid_actions_context")
    if go:
        _check(repo.get("full_name") == repository and repo.get("fork") is False, "invalid_actions_context")

    def ref(name, *, missing_ok=False):
        current = api.request("GET", "/git/ref/heads/" + quote(name, safe="/"), missing_ok=missing_ok)
        if current is None and missing_ok:
            return None
        if directory or go:
            _check(current["ref"] == "refs/heads/" + name and current["object"]["type"] == "commit",
                   "invalid_git_object")
        return _sha(current["object"]["sha"])

    def check_base():
        _check(ref(base) == expected, "base_changed_rescan_required")

    def check_head(sha):
        _check(ref(branch_name) == sha, "branch_changed")

    check_base()
    owner = repository.split("/")[0]
    params = {"state": "all", "head": f"{owner}:{branch_name}", "per_page": 2, "sort": "created", "direction": "desc"}
    pulls = api.request("GET", "/pulls", params=params)
    if directory or go:
        _check(isinstance(pulls, list) and all(p["state"] == "closed" for p in pulls[1:]), "pull_request_ownership")
    prior = pulls[0] if pulls else None
    tip = ref(branch_name, missing_ok=True)
    if prior and prior["state"] == "closed":
        _check(prior.get("merged_at") and not tip, "prior_pull_request_closed_or_branch_retained")
        prior = None
    old_tip = tip

    def check_pull(pull, sha, recorded_tip=old_tip):
        _check(sha and pull["state"] == "open" and pull["draft"] is True and pull["base"]["ref"] == base
               and pull["head"]["ref"] == branch_name and pull["head"]["repo"]["full_name"] == repository
               and pull["head"]["sha"] == sha and pull["user"]["login"] == "github-actions[bot]"
               and marker in (pull.get("body") or ""),
               "pull_request_ownership")
        if directory or go:
            _check(pull["base"]["repo"]["full_name"] == repository and pull["title"] == title
                   and pull["body"].startswith(marker + "\n") and scope in pull["body"], "pull_request_ownership")
        _check(f"<!-- depreach:head:{recorded_tip} -->" in pull["body"], "unrecognized_branch_tip")

    if prior:
        check_pull(prior, tip)
        endpoint = "/pulls/" + str(int(prior["number"]))
    if tip:
        _check(prior and f"<!-- depreach:head:{tip} -->" in prior["body"], "unrecognized_branch_tip")
        commit = api.request("GET", "/commits/" + tip)
        _check((not (directory or go) or commit["sha"] == tip)
               and (commit.get("committer") or {}).get("login") == "github-actions[bot]"
               and commit["commit"]["message"].startswith(title + "\n\n" + marker + "\n"),
               "branch_ownership")
    original = api.request("GET", "/git/commits/" + expected)
    base_tree = _sha(original["tree"]["sha"])
    tree = api.request("GET", "/git/trees/" + base_tree, params={"recursive": "1"})
    _check(tree.get("truncated") is False, "incomplete_remote_tree")
    source = tree["tree"]
    if directory or go or "pnpm-lock.yaml" in changes:
        _check(original["sha"] == expected and tree["sha"] == base_tree, "incomplete_remote_tree")
    if go:
        _check_go_layout(source)
    if "pnpm-lock.yaml" in changes:
        _check_pnpm_layout(source, directory)
    if directory:
        source = _component_tree(source, directory)
    files = {f["path"]: f for f in source}
    entries = []
    for path, (before, after) in sorted(changes.items()):
        file = files.get(path, {})
        _check(file.get("mode") == "100644" and file.get("type") == "blob" and file.get("sha") == _blob(before),
               "base_file_mismatch")
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": _blob(after)})
    _confirm_tree(source, entries, verified)
    for entry in entries:
        entry["path"] = prefix + entry["path"]
    payload = expected + "".join(e["path"] + "\0" + e["sha"] for e in entries)
    fingerprint = hashlib.sha256(((directory + "\0" if directory else "") + payload).encode()).hexdigest()
    message = f"{title}\n\n{marker}\n{fingerprint}"
    same = tip and commit["commit"]["message"].strip() == message
    if same and prior:
        check_base()
        check_head(tip)
        check_pull(api.request("GET", endpoint), tip)
        return {"status": "unchanged", "pull_request": prior["number"], "head_sha": tip, "base_sha": expected}
    if not same:
        check_base()
        if go:
            _check(reconfirm and reconfirm(), "unverified_go_update")
        for entry in entries:
            content = changes[entry["path"].removeprefix(prefix)][1]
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
            api.request("PATCH", "/git/refs/heads/" + branch_name, body={"sha": new, "force": False})
        else:
            api.request("POST", "/git/refs", body={"ref": "refs/heads/" + branch_name, "sha": new})
        tip = new
    check_base()
    check_head(tip)
    link = f"https://github.com/{repository}/actions/runs/{run_id}"
    body = (f"{marker}\n<!-- depreach:head:{tip} -->\n\nUpdated {len(entries)} dependency file(s) against \x60{expected}\x60. "
            f"The original and proposed snapshots passed the configured checks. {scope}"
            f"[Review scan results and remaining findings]({link}) before merging.")
    if prior:
        check_pull(api.request("GET", endpoint), tip)
        number = int(prior["number"])
        opened = api.request("PATCH", f"/pulls/{number}", body={"body": body})
    else:
        opened = api.request("POST", "/pulls", body={"head": branch_name, "base": base,
                                                     "draft": True, "title": title, "body": body})
        number = int(opened["number"])
    check_base()
    check_head(tip)
    check_pull(opened, tip, recorded_tip=tip)
    _check(int(opened["number"]) == number, "pull_request_ownership")
    return {"status": "updated" if prior else "created", "pull_request": number,
            "head_sha": tip, "base_sha": expected}


def submit(root, proposals, report, *, pnpm_proof=None, go_proof=None):
    """Read the explicit Actions token only in an authorized draft job."""
    try:
        _check(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("GITHUB_EVENT_NAME") in
               {"schedule", "workflow_dispatch"} and os.getenv("GITHUB_REF_TYPE") == "branch"
               and os.getenv("GITHUB_SERVER_URL") == "https://github.com", "unsupported_event")
        repository = os.environ["GITHUB_REPOSITORY"]
        token = os.environ["DEPREACH_GITHUB_TOKEN"]
        base, run_id = os.environ["GITHUB_REF_NAME"], os.environ["GITHUB_RUN_ID"]
        workspace = Path(os.environ["GITHUB_WORKSPACE"])
        _check(re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", repository)
               and re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_./-]*", base) and ".." not in base
               and run_id.isdigit() and token, "invalid_actions_context")
        if "project_directory" in report:
            directory = _component(root, workspace, proposals, report)
        else:
            _check(workspace.resolve() == root.resolve(), "invalid_actions_context")
            directory = ""
        changes = _changes(root, proposals, report, pnpm_proof=pnpm_proof, go_proof=go_proof)
        verified = report["verified_inputs"].copy()

        def reconfirm():
            return (_changes(root, proposals, report, go_proof=go_proof) == changes
                    and report["verified_inputs"] == verified)

        return _deliver(GitHub(repository, token), repository, base, _sha(os.environ["GITHUB_SHA"]), run_id,
                        changes, verified, directory=directory, reconfirm=reconfirm)
    except DeliveryBlocked as exc:
        return {"status": "blocked", "reason": str(exc)}
    except (OSError, requests.RequestException, ValueError, KeyError, TypeError, AttributeError, IndexError):
        return {"status": "blocked", "reason": "delivery_unavailable"}
