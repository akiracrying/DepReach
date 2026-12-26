"""Stage an exact C# PackageReference and NuGet lock change from reviewed archives."""
import hashlib
import os
import re
import stat

from packageurl import PackageURL

from scripts import nuget_contract
from scripts.discovery import check_path, declaration_bytes
from scripts.nuget_packages import Feed
from scripts.paired_update import PairedUpdate
from scripts.scan_summary import write_json


_PROJECT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,119}\.csproj")
_OVERRIDES = {"nuget.config", "global.json", ".nuget", "directory.build.rsp", "msbuild.rsp",
              "directory.packages.props", "directory.build.props", "directory.build.targets"}


def validate(parser, args):
    allowed = {
        "root", "output", "source", "offline", "advisories", "nuget_feed", "nuget_releases",
        "apply", "verify_image", "verify_timeout", "fail_on", "require_complete",
        "kev", "epss", "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev",
    }
    if (not args.nuget_feed or not args.nuget_releases
            or any(key not in allowed and value != parser.get_default(key) for key, value in vars(args).items())):
        parser.error("Use --nuget-feed and --nuget-releases together in a dedicated full project scan")
    if args.apply and not args.verify_image:
        parser.error("A NuGet edit requires a trusted --verify-image with both locked restores and tests")
    try:
        feed, manifest = args.nuget_feed, args.nuget_releases
        for path in (feed, manifest):
            if (not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\\\", "//"))
                    or path.resolve().is_relative_to(args.root.resolve())):
                raise ValueError
            check_path(path)
        if not feed.is_dir() or not manifest.is_file() or manifest.resolve().is_relative_to(feed.resolve()):
            raise ValueError
        for path in (args.output, args.advisories, args.root):
            if path and path.resolve().is_relative_to(feed.resolve()):
                raise ValueError
    except (ValueError, OSError, RuntimeError):
        parser.error("Use separate absolute paths for an external NuGet directory and trusted release manifest")


def _project(root):
    """Exclude implicit configuration outside the supported two-file model."""
    check_path(root)
    projects = []
    with os.scandir(root) as files:
        for index, file in enumerate(files):
            name = file.name.casefold()
            if index >= 4096 or name in _OVERRIDES or name.endswith((".props", ".targets", ".sln", ".slnx")):
                raise ValueError("nuget_project_layout")
            if name.endswith((".csproj", ".fsproj", ".vbproj")):
                if not _PROJECT.fullmatch(file.name):
                    raise ValueError("nuget_project_layout")
                projects.append(root / file.name)
    if len(projects) != 1:
        raise ValueError("nuget_project_layout")
    # MSBuild and NuGet can discover shared settings above the project.
    for folder in root.parents:
        for name in ("Directory.Packages.props", "Directory.Build.props", "Directory.Build.targets",
                     "Directory.Build.rsp", "global.json", "NuGet.Config", "NuGet.config", "nuget.config"):
            try:
                (folder / name).lstat()
            except FileNotFoundError:
                continue
            raise ValueError("nuget_project_layout")
    return projects[0]


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(path):
    check_path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("nuget_linked_input")
    return declaration_bytes(path, 1024 * 1024)


def _edges(bom):
    refs = {c["bom-ref"]: PackageURL.from_string(c["purl"]).name.lower() for c in bom["components"]}
    if len(refs) != len(bom["components"]) or len(set(refs.values())) != len(refs):
        raise ValueError("nuget_graph_inconsistent")
    refs["depreach:root"] = ""
    return {(refs[edge["ref"]], refs[child]) for edge in bom["dependencies"] for child in edge["dependsOn"]}


def confirm_graph(before, after, coverage, declarations, evidence):
    """Independently verify the new explicit pin and the exact edge delta."""
    action, = evidence["actions"]
    target = PackageURL.from_string(action["target_purl"])
    pins = [PackageURL.from_string(row["purl"]) for row in declarations["components"]]
    if (coverage["provider"] != "nuget" or coverage["input_sha256"] != evidence["after_sha256"]
            or declarations["depreach"]["input_sha256"] != evidence["after_project_sha256"]
            or sum(p.name.lower() == target.name.lower() and p.version == target.version for p in pins) != 1):
        raise ValueError("nuget_target_invalid")
    root_edge = ("", target.name.lower())
    original = _edges(before)
    if ((root_edge in original) != (evidence["strategy"] == "nuget_direct_pin")
            or _edges(after) != original | {root_edge}):
        raise ValueError("nuget_graph_inconsistent")


class Update(PairedUpdate):
    ecosystem = prefix = "nuget"

    def __init__(self, args, root, output):
        self.args = args
        self.root = root
        self.lock = root / "packages.lock.json"
        self.outside = (root, output)
        self.releases = self._feed()
        self.proposals = ()
        self.evidence = {"schema_version": 1, "provider": "nuget", "status": "blocked", "actions": [],
                         "verification": "not_run", "project_tests": "not_run", "apply_eligible": False}

    def _feed(self):
        return Feed(self.args.nuget_feed, self.args.nuget_releases, outside=self.outside)

    def _compute(self, feed):
        project = _project(self.root)
        raw, lock = _read(project), _read(self.lock)
        edited, updated, proof = nuget_contract.prepare(
            raw, lock, self.package.name, self.version, lookup=feed.lookup)
        if (raw == edited or lock == updated or proof["previous_version"] != self.package.version
                or proof["affected_id"] != self.package.name):
            raise ValueError("nuget_inputs_changed")
        changes = ((project, raw, edited), (self.lock, lock, updated))
        return changes, {
            "strategy": proof["strategy"], "incoming_requirements": proof["incoming_requirements"],
            "packages_checked": proof["packages_checked"], "project": project.name,
            "before_project_sha256": _digest(raw), "after_project_sha256": _digest(edited),
            "before_sha256": _digest(lock), "after_sha256": _digest(updated),
            "manifest_sha256": feed.info["sha256"],
        }

    def prepare(self, directory, bom, inventory, plan, findings, gaps, options, provider):
        from scripts.ci_proposals import _rescan
        self.file = directory / "proposal.json"
        if gaps or inventory["provider"] != "nuget" or set(inventory["reasons"]) - {"version_ranges_not_validated"}:
            self.block("nuget_incomplete_inputs")
        elif not findings:
            self.evidence["status"] = "no_findings"
        elif len(plan["actions"]) != 1:
            self.block("nuget_requires_one_candidate")
        elif plan["actions"][0]["status"] != "review_candidate":
            self.block(plan["actions"][0]["status"])
        else:
            action, = plan["actions"]
            self.package = PackageURL.from_string(action["purl"])
            self.version = action["candidate_version"]
            target = self.package._replace(version=self.version).to_string()
            self.evidence["actions"].append({"purl": action["purl"], "target_purl": target,
                                             "candidate_version": self.version, "status": "proposed", "reasons": []})
            if provider.checked(target):
                self.block("candidate_has_findings")
            else:
                try:
                    changes, proof = self._compute(self.releases)
                except (OSError, ValueError, RuntimeError) as exc:
                    code = str(exc) if isinstance(exc, ValueError) else ""
                    self.block(code if re.fullmatch("nuget_[a-z_]{1,60}", code) else "nuget_invalid_inputs")
                else:
                    if proof["before_sha256"] != inventory["input_sha256"]:
                        raise ValueError("NuGet lock changed before staging")
                    self.evidence.update(proof, verification="verified_nuget_archives", archive_verified=True)
                    self.evidence["rescan"] = _rescan(
                        self.lock, changes[1][2], bom, self.evidence, options, provider, directory, findings,
                        nuget_project=changes[0][2])
                    self.proposals, self.proof = changes, proof
                    self.evidence["status"] = "proposed"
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
            return fresh.info == self.releases.info and self._compute(fresh) == (self.proposals, self.proof)
        except (ValueError, OSError, RuntimeError, KeyError):
            return False
