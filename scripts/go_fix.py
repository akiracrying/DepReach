"""Stage an authenticated Go module change in a single, fully enumerated project."""
import hashlib
import re
from types import SimpleNamespace

from packageurl import PackageURL

from scripts import go_artifacts, go_contract
from scripts.discovery import check_path, declaration_bytes
from scripts.go_releases import GoReleases
from scripts.paired_update import PairedUpdate
from scripts.scan_summary import write_json


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _read(path, limit):
    check_path(path)
    if path.lstat().st_nlink != 1:
        raise go_contract.Blocked("go_linked_input")
    return declaration_bytes(path, limit)


def _check_mode(root):
    # Workspaces and vendoring can select a different graph from the module.
    for file in [root / "vendor", *(parent / "go.work" for parent in (root, *root.parents))]:
        try:
            file.lstat()
        except FileNotFoundError:
            continue
        raise go_contract.Blocked("go_workspace_or_vendor")


def validate(parser, args):
    public = getattr(args, "allow_go", False)
    if not public and args.go_proxy is None and args.go_releases is None:
        return
    if not public and not (args.go_proxy and args.go_releases):
        parser.error("Provide both --go-releases and --go-proxy to prepare a Go module update")
    if ((args.github_draft and not (public and args.autofix_profile == "go"))
            or args.base_root or args.omit_dev or args.verify_node or args.verify_python
            or args.uv_binary or args.uv_cache or args.python_migration or args.mitigation_rule
            or args.releases or args.allow_pypi or args.npm_releases or args.allow_npm
            or args.cargo_releases or args.allow_cargo):
        parser.error("Use a dedicated full project scan for a Go update")
    if args.apply and not args.verify_image:
        parser.error("Applying a Go update requires --verify-image or --verify-go")
    if public:
        if (not args.verify_go or args.offline or args.go_proxy or args.go_releases
                or args.mitigation_rule or args.mitigations):
            parser.error("--allow-go requires --verify-go without --offline or local Go inputs")
        return
    try:
        for path in (args.go_proxy, args.go_releases):
            if (not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\", "//"))
                    or not str(path).isprintable() or any(":" in part for part in path.parts[1:])):
                raise ValueError
            check_path(path, allow_missing=True)
            if path.resolve().is_relative_to(args.root.resolve()):
                raise ValueError
        if any(place and place.resolve().is_relative_to(args.go_proxy.resolve())
               for place in (args.root, args.output, args.go_releases)):
            raise ValueError
    except (OSError, ValueError, RuntimeError):
        parser.error("Use absolute paths to a separate Go proxy and download receipts outside the project")


class Update(PairedUpdate):
    """Hold the exact two-file edit through verification, independent of report files."""

    ecosystem = "golang"
    prefix = "go"

    def __init__(self, args, root, output):
        self.args = args
        self.root, self.output = root, output
        self.mod, self.sums = root / "go.mod", root / "go.sum"
        self.outside = (root, output)
        self.public = getattr(args, "allow_go", False)
        if self.public:
            self.releases = SimpleNamespace(info={"mode": "public_proxy", "source": "go"})
        else:
            self.releases = GoReleases(args.go_releases, outside=self.outside)
            self.receipts = self.releases
        self.proposals = ()
        self.evidence = {"schema_version": 1, "provider": "gomod", "actions": [], "status": "blocked",
                         "verification": "not_run", "project_tests": "not_run", "apply_eligible": False}
        if self.public:
            self.evidence["download"] = "public_proxy"

    def _download(self, inventory):
        """Only exact dependency coordinates leave this process. No checkout mount."""
        from scripts import go_download, go_downloads
        _check_mode(self.root)
        try:
            mod = _read(self.mod, 256 * 1024)
            sums = _read(self.sums, 4 * 1024 * 1024)
            if _digest(mod) != inventory["input_sha256"]:
                raise go_contract.Blocked("go_inputs_changed")
            requests = go_downloads.requests_for(mod, sums, self.name, self.version)
            payload = go_download.fetch(self.root, requests, timeout=self.args.verify_timeout)
            if mod != _read(self.mod, 256 * 1024) or sums != _read(self.sums, 4 * 1024 * 1024):
                raise go_contract.Blocked("go_inputs_changed")
            proxy, receipts = go_downloads.materialize(self.args.download_directory, requests, payload)
            self.receipts = GoReleases(receipts, outside=self.outside)
            self.args.go_proxy, self.args.go_releases = proxy, receipts
            self.download_inputs = (mod, sums)
        except go_contract.Blocked:
            raise
        except FileNotFoundError:
            raise go_contract.Blocked("go_sum_missing") from None
        except (ValueError, OSError, RuntimeError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else ""
            if not re.fullmatch("go_download_[a-z_]{1,60}", reason):
                reason = "go_download_failed"
            raise go_contract.Blocked(reason) from None

    def _compute(self, releases):
        _check_mode(self.root)
        mod = _read(self.mod, 256 * 1024)
        try:
            sums = _read(self.sums, 4 * 1024 * 1024)
        except FileNotFoundError:
            raise go_contract.Blocked("go_sum_missing") from None
        if self.public and self.download_inputs != (mod, sums):
            raise go_contract.Blocked("go_inputs_changed")
        artifacts = go_artifacts.Artifacts(self.args.go_proxy, releases, outside=self.outside)
        updated, after, proof = go_contract.prepare(mod, sums, self.name, self.version, lookup=artifacts.lookup)
        if updated == mod:
            raise go_contract.Blocked("go_version_unchanged")
        changes = [(self.mod, mod, updated)]
        if sums != after:
            changes.append((self.sums, sums, after))
        return tuple(changes), {
            "before_sha256": _digest(mod), "after_sha256": _digest(updated),
            "before_sum_sha256": _digest(sums), "after_sum_sha256": _digest(after),
            "module_checks": proof, "archives_checked": artifacts.checked,
        }

    def prepare(self, directory, bom, inventory, plan, findings, gaps, options, provider):
        from scripts.ci_proposals import _rescan
        self.file = directory / "proposal.json"
        if gaps or set(inventory["reasons"]) - {"go_requirements_are_minimum_versions", "go_indirect_paths_unknown"}:
            self.block("go_incomplete_inputs")
        elif not findings:
            self.evidence["status"] = "no_findings"
        else:
            try:
                if len(plan["actions"]) != 1:
                    raise go_contract.Blocked("go_requires_one_candidate")
                action, = plan["actions"]
                if action["status"] != "review_candidate":
                    raise go_contract.Blocked(action["status"])
                package = PackageURL.from_string(action["purl"])
                self.name = f"{package.namespace}/{package.name}"
                self.version = action["candidate_version"]
                target = package._replace(version=self.version).to_string()
                self.evidence["actions"].append({"purl": action["purl"], "target_purl": target,
                                                 "candidate_version": self.version, "status": "proposed", "reasons": []})
                if provider.checked(target):
                    raise go_contract.Blocked("candidate_has_findings")
                if self.public:
                    self._download(inventory)
                changes, proof = self._compute(self.receipts)
                if proof["before_sha256"] != inventory["input_sha256"]:
                    raise ValueError("Go module changed before staging")
                if self.public:
                    self.releases.info.update(sha256=self.receipts.info["sha256"], modules=proof["archives_checked"])
                self.proof = proof
                self.evidence.update(proof, verification="verified_go_artifacts", archive_verified=True,
                                     transitive_resolution="closed_go_requirements")
                self.evidence["rescan"] = _rescan(self.mod, changes[0][2], bom, self.evidence, options,
                                                   provider, directory, findings)
                self.evidence["status"] = "proposed"
                self.proposals = changes
            except (go_contract.Blocked, go_artifacts.Blocked) as exc:
                self.block(exc.reason)
        write_json(self.file, self.evidence)
        return self.evidence["status"], None

    def confirm(self, report, proposals):
        try:
            if tuple(proposals) != self.proposals:
                return False
            if self.args.advisories:
                raw = declaration_bytes(self.args.advisories.absolute(), 128 * 1024 * 1024)
                if _digest(raw) != report["advisories"]["sha256"]:
                    return False
            fresh = GoReleases(self.args.go_releases, outside=self.outside)
            return (fresh.info == self.receipts.info
                    and self._compute(fresh) == (self.proposals, self.proof))
        except (ValueError, OSError, RuntimeError, KeyError):
            return False
