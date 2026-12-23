"""Model one local Maven tree and verify a single, narrowly scoped POM edit."""
import hashlib
import os
import re
import stat

from packageurl import PackageURL

from scripts import maven_contract, maven_tree, polyglot
from scripts.discovery import DependencyPaths, check_path, declaration_bytes, load_inventory
from scripts.maven_packages import Feed
from scripts.paired_update import PairedUpdate
from scripts.scan_summary import write_json


_PROVIDER = "maven-repository"


def validate(parser, args):
    allowed = {
        "root", "output", "source", "offline", "advisories", "maven_repo", "maven_releases",
        "apply", "verify_image", "verify_timeout", "fail_on", "require_complete",
        "kev", "epss", "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev",
    }
    if (not args.maven_repo or not args.maven_releases
            or any(key not in allowed and value != parser.get_default(key) for key, value in vars(args).items())):
        parser.error("Use --maven-repo and --maven-releases together in a dedicated full project scan")
    if args.apply and not args.verify_image:
        parser.error("A Maven edit requires a trusted --verify-image with offline dependencies and tests")
    try:
        repo, manifest = args.maven_repo, args.maven_releases
        for path in (repo, manifest):
            if (not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\", "//"))
                    or path.resolve().is_relative_to(args.root.resolve())):
                raise ValueError
            check_path(path)
        if not repo.is_dir() or not manifest.is_file() or manifest.resolve().is_relative_to(repo.resolve()):
            raise ValueError
        for path in (args.output, args.advisories, args.root):
            if path and path.resolve().is_relative_to(repo.resolve()):
                raise ValueError
    except (ValueError, OSError, RuntimeError):
        parser.error("Use separate absolute paths for an external Maven repository and trusted release manifest")


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _reason(exc):
    code = str(exc) if isinstance(exc, ValueError) else ""
    return code if re.fullmatch("maven_[a-z_]{1,60}", code) else "maven_invalid_inputs"


def _read(path):
    check_path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("maven_linked_input")
    # Implicit options, extensions and alternate user settings are outside this model.
    with os.scandir(path.parent) as entries:
        for index, entry in enumerate(entries):
            if index >= 4096 or entry.name.casefold() in {".mvn", "settings.xml", "extensions.xml"}:
                raise ValueError("maven_project_layout")
    for folder in path.parents[1:]:
        try:
            (folder / ".mvn").lstat()
        except FileNotFoundError:
            continue
        raise ValueError("maven_project_layout")
    return declaration_bytes(path, 256 * 1024)


def _inventory(raw, feed):
    tree = maven_contract.resolve(raw, lookup=feed.lookup)
    inv = polyglot._Inventory(_PROVIDER, True)
    metrics = maven_tree.project(inv, tree, polyglot._ROOT)
    # This tree was reconstructed from every supported declaration and archive
    # in the snapshot. It was never filtered by an export command.
    if inv.reasons != {"maven_tree_coverage_not_verified"} or not inv.components:
        raise ValueError("maven_graph_incomplete")
    inv.reasons.clear()
    bom = inv.export(raw)
    coverage = bom.pop("depreach")
    coverage.update(evidence="local_repository", manifest_sha256=feed.info["sha256"],
                    source_artifacts_verified=True, resolution_graph=metrics)
    return bom, coverage, DependencyPaths(bom, provider=_PROVIDER), None


def _graph(bom, change):
    """Compare every endpoint even when a parent version changes all its path digests."""
    names = {polyglot._ROOT: ""}
    for row in bom["components"]:
        names[row["bom-ref"]] = change.get(row["purl"], row["purl"])
    if len(set(names.values())) != len(bom["components"]) + 1:
        raise ValueError("maven_duplicate_dependency")
    return sorted((names[edge["ref"]], names[child])
                  for edge in bom["dependencies"] for child in edge["dependsOn"])


class Update(PairedUpdate):
    prefix = ecosystem = "maven"

    def __init__(self, args, root, output):
        self.args = args
        self.path = root / "pom.xml"
        self.outside = (root, output)
        self.releases = self._feed()
        self.proposals = ()
        self.obstacle = None
        self.evidence = {"schema_version": 1, "provider": _PROVIDER, "status": "blocked", "actions": [],
                         "verification": "not_run", "project_tests": "not_run", "apply_eligible": False}

    def _feed(self):
        return Feed(self.args.maven_repo, self.args.maven_releases, outside=self.outside)

    def inventory(self, path, *, fresh=False):
        if path != self.path:
            raise ValueError("maven_project_layout")
        if fresh:
            return _inventory(_read(path), self._feed())
        try:
            return _inventory(_read(path), self.releases)
        except (ValueError, OSError, RuntimeError) as exc:
            # Even a failed local resolution can leave useful direct findings.
            self.obstacle = _reason(exc)
            bom, coverage, paths, data = load_inventory(path, include_dev=True, python_version=None)
            coverage["reasons"] = sorted(set(coverage["reasons"]) | {self.obstacle})
            coverage["completeness"] = "partial" if bom["components"] else "unknown"
            return bom, coverage, paths, data

    def _compute(self, feed):
        raw = _read(self.path)
        before, _, _, _ = _inventory(raw, feed)
        if self.before != before or _digest(raw) != self.original:
            raise ValueError("maven_inputs_changed")
        edited, proof = maven_contract.prepare(raw, self.package.namespace, self.package.name,
                                               self.version, lookup=feed.lookup)
        after, coverage, _, _ = _inventory(edited, feed)
        change = {self.package.to_string(): self.target}
        if (proof["previous_version"] != self.package.version or _read(self.path) != raw
                or _graph(before, change) != _graph(after, {})):
            raise ValueError("maven_graph_changed")
        proof.update(before_sha256=self.original, after_sha256=_digest(edited),
                     manifest_sha256=feed.info["sha256"])
        return ((self.path, raw, edited),), proof, after, coverage

    def prepare(self, directory, bom, inventory, plan, findings, gaps, options, provider):
        from scripts.ci_proposals import verify_inventory
        self.file = directory / "proposal.json"
        if self.obstacle:
            self.block(self.obstacle)
        elif gaps or inventory["provider"] != _PROVIDER or inventory["completeness"] != "complete":
            self.block("maven_incomplete_inputs")
        elif not findings:
            self.evidence["status"] = "no_findings"
        elif len(plan["actions"]) != 1:
            self.block("maven_requires_one_candidate")
        elif plan["actions"][0]["status"] != "review_candidate":
            self.block(plan["actions"][0]["status"])
        else:
            action, = plan["actions"]
            self.package = PackageURL.from_string(action["purl"])
            self.version = action["candidate_version"]
            self.target = self.package._replace(version=self.version).to_string()
            self.before, self.original = bom, inventory["input_sha256"]
            self.evidence["actions"].append({"purl": action["purl"], "target_purl": self.target,
                                             "candidate_version": self.version, "status": "proposed", "reasons": []})
            if provider.checked(self.target):
                self.block("candidate_has_findings")
            else:
                try:
                    proposals, proof, after, coverage = self._compute(self.releases)
                except (ValueError, OSError, RuntimeError) as exc:
                    self.block(_reason(exc))
                else:
                    rescan = verify_inventory(bom, after, coverage, self.evidence, provider, directory, findings)
                    self.evidence.update(proof, verification="verified_maven_archives", archive_verified=True,
                                         rescan=rescan, status="proposed")
                    self.proposals, self.proof = proposals, proof
        write_json(self.file, self.evidence)
        return self.evidence["status"], None

    def confirm(self, report, proposals):
        try:
            if tuple(proposals) != self.proposals:
                return False
            if self.args.advisories:
                snapshot = declaration_bytes(self.args.advisories.absolute(), 128 * 1024 * 1024)
                if _digest(snapshot) != report["advisories"]["sha256"]:
                    return False
            fresh = self._feed()
            return fresh.info == self.releases.info and self._compute(fresh)[:2] == (self.proposals, self.proof)
        except (ValueError, OSError, RuntimeError, KeyError):
            return False
