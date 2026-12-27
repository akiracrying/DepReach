"""Common verification and revalidation for a single archive-backed lockfile patch."""
import hashlib
import re
from types import SimpleNamespace

from packageurl import PackageURL

from scripts.discovery import check_path, declaration_bytes
from scripts.paired_update import PairedUpdate
from scripts.scan_summary import write_json


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_inputs(parser, args, label, options):
    """Require a dedicated scan with one trusted interpreter and protected release inputs."""
    release, archives, runtime, *tools = options
    allowed = {"root", "output", "source", "offline", "advisories", "apply", "verify_image", "verify_timeout",
               "fail_on", "require_complete", *options}
    if (not args.offline or not args.advisories or any(len(getattr(args, name) or []) != 1 for name in options)
            or any(name not in allowed and value != parser.get_default(name) for name, value in vars(args).items())):
        names = ", ".join("--" + option.replace("_", "-") for option in options)
        parser.error(f"Use {names} once each with --offline and --advisories in a dedicated project scan")
    if args.apply and not args.verify_image:
        parser.error(f"Applying a {label} patch requires --verify-image to check both locked projects")
    for option in options:
        setattr(args, option, getattr(args, option)[0])
    try:
        protected = [args.root.resolve(), *(p.resolve() for p in (args.output,) if p)]
        files = [getattr(args, key) for key in (release, runtime, *tools)] + [args.advisories.absolute()]
        archives = getattr(args, archives)
        for path in [*files, archives]:
            if (not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\", "//"))
                    or any(path.resolve().is_relative_to(root) for root in protected)):
                raise ValueError
            if path != getattr(args, runtime):
                check_path(path)
        if (not archives.is_dir() or any(not p.is_file() for p in files)
                or len({p.resolve() for p in files}) != len(files)
                or any(p.resolve().is_relative_to(archives.resolve()) for p in [*protected, *files])):
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        parser.error(f"Use separate absolute {label} inputs outside the project, archive cache and report")


class LockedPatch(PairedUpdate):
    """Keep package resolution separate from scan policy and isolated project checks."""

    def __init__(self, args, root, output):
        self.args = args
        self.lock = root / self.lock_name
        self.project = root / self.project_name
        self.outside = (root, output)
        self.feed_error = None
        try:
            self.releases = self._feed()
        except ValueError as exc:
            # Keep advisory matching and the original findings available when
            # the independent set of releases cannot authorize a change.
            self.feed_error = self._reason(exc)
            self.releases = SimpleNamespace(info={"source": self.registry, "mode": "disabled"})
        self.proposals = ()
        self.evidence = {"schema_version": 1, "provider": self.ecosystem, "status": "blocked", "actions": [],
                         "verification": "not_run", "project_tests": "not_run", "apply_eligible": False}

    def _reason(self, exc):
        if isinstance(exc, ValueError) and re.fullmatch(self.prefix + r"_[a-z_]{1,60}", str(exc)):
            return str(exc)
        return self.prefix + "_invalid_inputs"

    def _read(self, path, limit=1 << 20):
        check_path(path)
        if path.lstat().st_nlink != 1:
            raise ValueError(self.prefix + "_linked_file")
        return declaration_bytes(path, limit)

    def _check_sources(self, proof, advisories):
        if (_digest(self._read(self.project)) != proof["project_sha256"]
                or _digest(self._read(self.lock)) != proof["before_sha256"]
                or _digest(self._read(self.args.advisories.absolute(), 128 << 20)) != advisories["sha256"]
                or any(_digest(self._read(path, limit)) != proof[key] for key, path, limit in self._tools())):
            raise ValueError(self.prefix + "_inputs_changed")

    def _compute(self, feed):
        manifest, raw = self._read(self.project), self._read(self.lock)
        tools = {key: _digest(self._read(path, limit)) for key, path, limit in self._tools()}
        updated, proof = self._resolve(manifest, raw, feed)
        if any(proof.get(key, value) != value for key, value in tools.items()):
            raise ValueError(self.prefix + "_inputs_changed")
        proof.update(tools)
        return ((self.lock, raw, updated),), proof, manifest

    def _input_digest(self, proof):
        return proof["before_sha256"]

    def _propose(self, directory, bom, inventory, findings, options, provider, action):
        self.package = PackageURL.from_string(action["purl"])
        self.name = "/".join(filter(None, (self.package.namespace, self.package.name)))
        self.version = action["candidate_version"]
        target = self.package._replace(version=self.version).to_string()
        self.evidence["actions"].append({"purl": action["purl"], "target_purl": target,
                                         "candidate_version": self.version, "status": "proposed", "reasons": []})
        if provider.checked(target):
            self.block("candidate_has_findings")
            return
        proposals, proof, manifest = self._compute(self.releases)
        if (self._input_digest(proof) != inventory["input_sha256"]
                or proof["project_sha256"] != inventory["manifest_sha256"]):
            raise ValueError(self.prefix + "_inputs_changed")
        self.evidence.update(proof, verification=f"verified_{self.prefix}_archives", archive_verified=True)
        from scripts.ci_proposals import _rescan
        self.evidence["rescan"] = _rescan(
            self.lock, proposals[0][2], bom, self.evidence, options, provider, directory, findings,
            **{self.prefix + "_manifest": manifest})
        self._check_sources(proof, provider.info)
        self.releases.confirm()
        self.proposals, self.proof = proposals, proof
        self.evidence["status"] = "proposed"

    def prepare(self, directory, bom, inventory, plan, findings, gaps, options, provider):
        self.file = directory / "proposal.json"
        candidates = [a for a in plan["actions"] if a["status"] == "review_candidate"]
        if self.feed_error:
            self.block(self.feed_error)
        elif gaps or not self._complete(inventory):
            self.block(self.prefix + "_incomplete_inputs")
        elif not findings:
            self.evidence["status"] = "no_findings"
        elif len(candidates) != 1:
            self.block(plan["actions"][0]["status"] if len(plan["actions"]) == 1 else
                       self.prefix + "_requires_one_candidate")
        else:
            try:
                self._propose(directory, bom, inventory, findings, options, provider, candidates[0])
            except (OSError, ValueError, RuntimeError, KeyError) as exc:
                self.block(self._reason(exc))
        write_json(self.file, self.evidence)
        return self.evidence["status"], None

    def confirm(self, report, proposals):
        try:
            if tuple(proposals) != self.proposals:
                return False
            self._check_sources(self.proof, report["advisories"])
            fresh = self._feed()
            changes, proof, _ = self._compute(fresh)
            self._check_sources(proof, report["advisories"])
            fresh.confirm()
            return fresh.info == self.releases.info and (changes, proof) == (self.proposals, self.proof)
        except (OSError, ValueError, RuntimeError, KeyError):
            return False

    def save(self, report):
        super().save(report)
        report["projects"][0]["proposal_sha256"] = _digest(self.file.read_bytes())
