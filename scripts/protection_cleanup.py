"""Propose exact inverse bytes for isolated testing after a host-reviewed upgrade."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import re
import sys

from packageurl import PackageURL
from packaging.version import Version

from scripts import protection_evidence as evidence
from scripts import temporary_protection as protection
from scripts import watch
from scripts.osv import OsvIndex
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


@dataclass(frozen=True)
class Installation:
    """One trusted service mapping. The host independently reviews the exact fixed PURL."""
    project: str
    manifest: str
    affected_purl: str
    affected_ref: str
    fixed_purl: str
    fixed_ref: str


def _current(report, digest, snapshot):
    remaining = 32 << 20
    files = {}

    def read(path):
        nonlocal remaining
        if path not in files:
            raw = _read(path, min(remaining, 8 << 20))
            remaining -= len(raw)
            files[path] = evidence._json(raw), sha256(raw).hexdigest()
        return files[path]

    summary, actual = read(report / "summary.json")
    _require(actual == digest and summary["status"] == "scanned"
             and type(summary["exit_code"]) is int and summary["exit_code"] == 0
             and summary["coverage"] == "complete_for_inputs" and not summary["skipped"]
             and summary["applied"] == [] and not summary.get("inventory_precedes_update")
             and not summary.get("unconfirmed") and "project_directory" not in summary
             and "findings_sha256" in summary and summary["include_dev"] is True)
    records = evidence._json(snapshot)
    _require(type(records) is list and 0 < len(records) <= 4096)
    index = OsvIndex(records)
    _require(summary["advisories"] == dict(source="osv", mode="snapshot", records=len(records),
                                           withdrawn=index.withdrawn, sha256=sha256(snapshot).hexdigest()))
    _require(all(p["provider"] == "uv.lock" and p["completeness"] == "complete"
                 and p["update"] == "not_requested" and p["inventory_reasons"] == p["lookup_issues"] == []
                 and p["versions_checked"] == len(p["packages"]) and "open_risks_sha256" in p
                 for p in summary["projects"]))
    watch._load(report, read=read)
    _require(read(report / "findings.json")[0] == [])
    for project in summary["projects"]:
        folder = report / project["artifacts"]
        _require(read(folder / "findings.json")[0] == read(folder / "open-risks.json")[0] == [])
    return summary, read, files, index


def _component(bom, purl, ref):
    package = PackageURL.from_string(purl)
    _require(package.type == "pypi" and package.version and not package.namespace
             and not package.qualifiers and not package.subpath and package.to_string() == purl)
    component, = [c for c in bom["components"] if PackageURL.from_string(c["purl"]).name == package.name]
    _require(component["purl"] == purl and component["bom-ref"] == ref
             and component["version"] == package.version and component["name"] == package.name)
    kinds = [p["value"] for p in component["properties"] if p["name"] == "depreach:source-kind"]
    _require(kinds == ["registry"])
    return package


def _service(bom):
    root = bom["metadata"]["component"]
    _require(root["type"] == "application" and root["bom-ref"] == "python:root"
             and type(root["name"]) is str and root["name"].strip())
    # uv can omit the application version. Preserve its presence and exact value.
    if "version" in root:
        _require(type(root["version"]) is str and root["version"].strip())
    return root


def _transition(item, before, after, index, advisory):
    # The same lock path and dependency upgrade can belong to a replacement service.
    _require(_service(before) == _service(after))
    old = _component(before, item.affected_purl, item.affected_ref)
    new = _component(after, item.fixed_purl, item.fixed_ref)
    _require(old.name == new.name and Version(old.version) < Version(new.version))
    # A missing advisory could also produce an empty rescan. Require a positive
    # control on the original version in the exact current snapshot.
    findings, gaps = index.lookup(item.affected_purl)
    _require(not gaps and sum(advisory in (row["cve"], *row["aliases"]) for row in findings) == 1)
    findings, gaps = index.lookup(item.fixed_purl)
    _require(not findings and not gaps)
    return old.name


def propose(root, *, source, rule_path, rule_sha256, prior_report, prior_sha256,
            current_report, current_sha256, scanned_on, snapshot, installations):
    """Return candidate bytes only. All arguments must come from the trusted host."""
    try:
        _require(type(installations) is tuple and 1 <= len(installations) <= 16)
        _require(all(type(item) is Installation and all(type(v) is str and 0 < len(v) <= 512
                     and v.isprintable() for v in vars(item).values()) for item in installations))
        _require(scanned_on == datetime.now(timezone.utc).date().isoformat())
        root, prior, current = (_root(_local(p)) for p in (root, prior_report, current_report))
        locations = [p.resolve() for p in (root, prior, current)]
        _require(all(not a.is_relative_to(b) for i, a in enumerate(locations)
                     for j, b in enumerate(locations) if i != j))
        external, snapshot = _local(rule_path), _local(snapshot)
        trusted, raw = _read(external, 8192), _read(snapshot, 8 << 20)
        _require(all(not f.resolve().is_relative_to(d) for f in (external, snapshot) for d in locations))
        _require(sha256(trusted).hexdigest() == rule_sha256)
        rule = protection._rule(trusted, source)
        review = protection.preview(root, source, external, "limit_bytes", inverse=True)
        old, read_old, old_files = evidence._load(prior, {"summary_sha256": prior_sha256})
        new, read_new, new_files, index = _current(current, current_sha256, raw)
        _require(all(old[k] == new[k] for k in ("python_version", "target_os", "target_cpu", "libc")))
        expected = {(i.project, i.manifest) for i in installations}
        _require(len(expected) == len(installations))
        for summary in (old, new):
            _require(expected == {(p["artifacts"], p["manifest"]) for p in summary["projects"]})
        owner, = [i for i in installations if Path(source).is_relative_to(Path(i.manifest).parent)]
        manifests = evidence._inventory(root, current, new, read_new, {"manifest": owner.manifest}, source)
        names = set()
        for item in installations:
            scope = dict(project=item.project, manifest=item.manifest, advisory=rule["advisory"],
                         purl=item.affected_purl, component_ref=item.affected_ref)
            evidence._match(prior, old, read_old, scope, rule)
            before = read_old(prior / item.project / "sbom.json")[0]
            after = read_new(current / item.project / "sbom.json")[0]
            names.add(_transition(item, before, after, index, rule["advisory"]))
        _require(len(names) == 1)
        for path, digest in manifests.items():
            _require(sha256(_read(path, 16 << 20)).hexdigest() == digest)
        for files in (old_files, new_files):
            for path, (_, digest) in files.items():
                _require(sha256(_read(path, 8 << 20)).hexdigest() == digest)
        _require(_read(snapshot, 8 << 20) == raw and _read(external, 8192) == trusted)
        protected = _read(root / source, 16384 + len(protection._guard(rule, "\r\n")))
        _require(sha256(protected).hexdigest() == review["original_sha256"])
        guard = protection._guard(rule, "\r\n" if b"\r\n" in protected else "\n").encode()
        candidate = protected.replace(guard, b"", 1)
        _require(sha256(candidate).hexdigest() == review["candidate_sha256"] == rule["original_sha256"])
        return candidate
    except Exception as exc:
        raise ValueError("Cleanup proposal withheld") from exc


def _export(args):
    root, prior, current = (_root(_local(p)) for p in (args.root, args.prior_report, args.current_report))
    scope = _local(args.scope)
    destination = _local(args.candidate_dir)
    parent = _root(destination.parent)
    raw = _read(scope, 65536)
    for folder in (root, prior, current):
        _require(not scope.resolve().is_relative_to(folder.resolve()))
        _require(not parent.resolve().is_relative_to(folder.resolve()))

    pins = evidence._json(raw)
    _require(type(pins) is dict and pins.keys() == {
        "rule_sha256", "prior_sha256", "current_sha256", "scanned_on", "installations"})
    for key in ("rule_sha256", "prior_sha256", "current_sha256"):
        _require(type(pins[key]) is str and re.fullmatch("[0-9a-f]{64}", pins[key]))
    records = pins.pop("installations")
    _require(type(records) is list and 1 <= len(records) <= 16)
    installations = tuple(Installation(**item) for item in records)
    inputs = dict(source=args.source, rule_path=args.rule, prior_report=prior, current_report=current,
                  snapshot=args.snapshot, installations=installations, **pins)
    candidate = propose(root, **inputs)
    review = protection.preview(root, args.source, args.rule, "limit_bytes", inverse=True)
    _require(sha256(candidate).hexdigest() == review["candidate_sha256"])

    def check_inputs():
        _require(propose(root, **inputs) == candidate)
        _require(protection.preview(root, args.source, args.rule, "limit_bytes", inverse=True) == review)
        _require(_read(scope, 65536) == raw)

    protection._export(root, destination, candidate, review, check_inputs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root")
    for option in ("source", "rule", "prior-report", "current-report", "snapshot", "scope", "candidate-dir"):
        parser.add_argument("--" + option, action="append", required=True)
    args = parser.parse_args(argv)
    for name, values in vars(args).items():
        if name != "root":
            if len(values) != 1:
                parser.error("Supply each cleanup option exactly once")
            setattr(args, name, values[0])
    try:
        _export(args)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, RuntimeError, SyntaxError):
        print("Cleanup proposal withheld.", file=sys.stderr)
        return 1
    print("Inverse candidate exported for isolated testing only. Removal is not authorized.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
