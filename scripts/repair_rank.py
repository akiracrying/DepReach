"""Bind recorded dependency proposals to one trusted scan before comparing review orders."""
from collections import Counter
import hashlib
import json
import os
from types import SimpleNamespace

from packageurl import PackageURL

from scripts import build_calls
from scripts.ci_data import _unique
from scripts.discovery import check_path, declaration_bytes
from scripts.reach_explain import _check, _hash, _int, _same


POLICY = "repair-review-v1"
_FILES = ("proposal.json", "proposed-sbom.json", "plan.json", "findings.json")
_MAX_FILE = 16 << 20
_MAX_RUN = 64 << 20
_MAX_BATCH = 128 << 20


def _digest(value):
    canonical = json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _receipt(root, report, read_hash):
    """Fingerprint the final run and the artifacts needed to understand each proposed edit."""
    records = []
    if "verification" in report:
        records.append(read_hash(root / "verification.json"))
    for number, project in enumerate(report["projects"], 1):
        if project.get("update") != "proposed":
            continue
        directory = root / f"project-{number:04d}"
        _check(directory.name == project["artifacts"])
        records.append([number, *[read_hash(directory / name) for name in _FILES]])
    original = {k: v for k, v in report.items() if k != "repair_evidence"}
    return {"schema": 1, "sha256": _digest([POLICY, original, records])}


def record(root, report):
    """An optional ranking receipt never changes scan policy or authorizes an edit."""
    if (report["errors"] or report.get("applied") != [] or "delivery" in report
            or not any(p.get("update") == "proposed" for p in report["projects"])):
        return
    remaining = _MAX_RUN

    def read_hash(path):
        nonlocal remaining
        raw = declaration_bytes(path, min(_MAX_FILE, remaining))
        remaining -= len(raw)
        return hashlib.sha256(raw).hexdigest()

    try:
        report["repair_evidence"] = _receipt(root, report, read_hash)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, OSError):
        # A partial or oversized export remains usable for its original scan.
        return


class _Reader:
    """Share one bounded snapshot across the inventory and repair validators."""

    def __init__(self, budget):
        self.budget = budget
        self.remaining = min(_MAX_RUN, budget)
        self.files = {}
        self.states = {}

    def __call__(self, path):
        if path not in self.files:
            identity = build_calls.Inputs._identity(path)
            raw = declaration_bytes(path, min(_MAX_FILE, self.remaining))
            self.remaining -= len(raw)
            self.budget -= len(raw)
            self.states[path] = identity
            self.files[path] = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique), hashlib.sha256(raw).hexdigest()
        return self.files[path]

    def confirm(self):
        for path, state in self.states.items():
            _check(build_calls.Inputs._identity(path) == state)


def _exists(path):
    check_path(path, allow_missing=True)
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _release(summary, project, proposal, proposal_digest):
    provider = project["provider"]
    key = "pypi" if provider == "pinned_requirements" else provider
    _check(type(summary.get("releases")) is dict and key in summary["releases"])
    source = summary["releases"][key]
    if provider in ("composer", "bundler", "pub", "yarn"):
        _check(proposal_digest == project["proposal_sha256"])
        if provider in ("bundler", "pub", "yarn"):
            _check(len(summary["projects"]) == 1 and not summary["skipped"] and summary["include_dev"] is True
                   and not project["lookup_issues"]
                   and summary["coverage"] == ("complete_for_inputs" if provider == "yarn" else "partial")
                   and all(summary[name] is None for name in ("target_os", "target_cpu", "node_version", "libc"))
                   and summary["advisories"]["source"] == "osv" and summary["advisories"]["mode"] == "snapshot")
            _hash(project["open_risks_sha256"])
            _hash(summary["advisories"]["sha256"])
            _int(summary["advisories"]["withdrawn"], 0, _int(summary["advisories"]["records"], 1) - 1)
        registry = {"composer": "packagist", "bundler": "rubygems", "pub": "pub.dev", "yarn": "npm"}[provider]
        _same(source, {"source": registry, "mode": "snapshot", "sha256": _hash(proposal["manifest_sha256"])})
        return
    if provider == "pinned_requirements":
        _check(proposal["python_version"] == summary["python_version"])
    if source["mode"] == "snapshot":
        _same(source, {"source": key, "mode": "snapshot", "sha256": _hash(source["sha256"]),
                       "records": _int(source["records"], 1)})
    else:
        _same(source, {"source": key, "mode": "network"})


def _projects(root, summary, reader):
    """A shared test run cannot shed one participant by editing the project table."""
    expected = {p["artifacts"] for p in summary["projects"]}
    with os.scandir(root) as entries:
        for index, entry in enumerate(entries):
            _check(index < 10_000)
            if entry.name.lower().startswith("project-") and entry.name[8:].isdecimal():
                _check(entry.name in expected)
                expected.remove(entry.name)
    _check(not expected)
    for number, project in enumerate(summary["projects"], 1):
        if project["update"] == "proposed":
            yield number, project
            continue
        directory = root / project["artifacts"]
        path = directory / "proposal.json"
        if _exists(path):
            proposal, _ = reader(path)
            _check(proposal["status"] == project["update"] and proposal.get("apply_eligible") is not True
                   and not any(a["status"] == "proposed" for a in proposal.get("actions", [])))
        _check(not _exists(directory / "proposed-sbom.json"))


def _policy(summary, rows):
    from scripts import ci

    _check(type(summary["schema_version"]) is int and summary.get("applied") == []
           and summary["exit_code"] in (0, 1, 3) and type(summary["exit_code"]) is int
           and not {"comparison", "supply_chain", "inventory_reused", "inventory_precedes_update", "unconfirmed",
                    "migration", "mitigation_control", "delivery", "risk"}.intersection(summary))
    _hash(summary["findings_sha256"])
    policy = summary["policy"]
    _check(policy["fail_on"] in ("never", "any", "high", "critical")
           and type(policy["require_complete"]) is bool and policy["new_only"] is False)
    args = SimpleNamespace(fail_on=policy["fail_on"], require_complete=policy["require_complete"],
                           new_only=False, signals=None, fail_on_kev=False)
    expected = {key: summary[key] for key in ("projects", "skipped", "errors", "verification") if key in summary}
    ci._summarize(expected, rows, args)
    for key in expected.keys() - {"projects", "skipped", "errors"}:
        _same(summary[key], expected[key])
    advisory = summary["advisories"]
    if advisory["source"] == "osv":
        if advisory["mode"] == "snapshot":
            _hash(advisory["sha256"])
            _int(advisory["withdrawn"], 0, _int(advisory["records"]) - bool(rows))
        else:
            _same(advisory, {"source": "osv", "mode": "network"})


def _candidates(root, index, reader, omitted):
    from scripts import dependency_explain, repair_changes, repair_checks, shadow_provider, watch

    saved, _, _, summary_digest, _, _ = watch._load(root, read=reader)
    summary = saved["summary"]
    rows, _ = reader(root / "findings.json")
    _policy(summary, rows)
    proposed = list(_projects(root, summary, reader))
    omitted["no_proposal"] += len(summary["projects"]) - len(proposed)
    verification = None
    if "verification" in summary:
        verification, _ = reader(root / "verification.json")
        _check(type(verification) is dict)
    else:
        _check(not _exists(root / "verification.json"))
    if not proposed:
        _check("repair_evidence" not in summary and verification is None and "verified_inputs" not in summary)
        return summary["exit_code"], summary_digest, _digest(summary), []
    _same(summary["repair_evidence"], _receipt(root, summary, lambda path: reader(path)[1]))
    grouped = watch._by_project(rows)
    hints = dependency_explain._Hints(summary["advisories"])
    candidates, proposals = [], []
    for number, project in proposed:
        provider = project["provider"]
        _check(provider in repair_changes.PROVIDERS and not project["lookup_issues"]
               and _int(project["versions_checked"]) == len(project["packages"]))
        directory = root / project["artifacts"]
        proposal, proposal_digest = reader(directory / "proposal.json")
        _check(proposal["status"] == "proposed" and project.get("proposal_sha256", proposal_digest) == proposal_digest)
        _release(summary, project, proposal, proposal_digest)
        findings, _ = reader(directory / "findings.json")
        _same(findings, grouped[project["manifest"]])
        for row in findings:
            hints.count(row, PackageURL.from_string(row["purl"]))
        before, _ = reader(directory / "sbom.json")
        after, _ = reader(directory / "proposed-sbom.json")
        plan, _ = reader(directory / "plan.json")
        facts = repair_changes.validate(project, findings, proposal, plan, before, after)
        if provider == "yarn":
            from scripts.mitigations import open_risks
            risks, digest = reader(directory / "open-risks.json")
            _check(digest == project["open_risks_sha256"])
            _same(risks, open_risks(findings, plan))
        _check(facts.keys() == {"changes", "instances", "removed", "high", "remaining", "transitive"})
        flags = {k: min(_int(value), 100) for k, value in facts.items() if k != "transitive"}
        flags.update(transitive=facts["transitive"], joint=len(proposed) > 1,
                     ecosystem="python" if provider == "pinned_requirements" else provider)
        candidates.append({"run_index": index, "project_index": number, "features": flags,
                           "binding_sha256": _digest([summary_digest, number, proposal_digest])})
        proposals.append((project, proposal))
    previous, current = repair_checks.validate(summary, verification, proposals)
    for item in candidates:
        item["features"].update(before=previous, after=current)
        _check(shadow_provider.valid_repair_features(item["features"]))
    return summary["exit_code"], summary_digest, _digest(summary), candidates


def _priority(candidate):
    """Favor tested proposals, then larger risk reductions with fewer changes."""
    flags = candidate["features"]
    both = flags["before"] == flags["after"] == "passed"
    untested = flags["before"] == flags["after"] == "not_run"
    return (0 if both else 1 if untested else 2, -flags["high"], -flags["removed"], flags["remaining"],
            flags["changes"], flags["instances"], candidate["run_index"], candidate["project_index"])


def collect(roots, limit):
    _check(1 <= len(roots) <= 16 and type(limit) is int and 1 <= limit <= 32)
    codes, candidates, digests, omitted = [], [], [], Counter()
    remaining, seen = _MAX_BATCH, set()
    for index, root in enumerate(roots, 1):
        _check(".." not in root.parts and not str(root).startswith(("//", "\\\\")))
        reader = _Reader(remaining)
        code, digest, identity, entries = _candidates(root.absolute(), index, reader, omitted)
        reader.confirm()
        remaining = reader.budget
        _check(identity not in seen)
        seen.add(identity)
        digests.append(digest)
        codes.append(code)
        candidates.extend(entries)
    candidates.sort(key=_priority)
    omitted["limit"] = max(0, len(candidates) - limit)
    return codes, candidates[:limit], {k: v for k, v in omitted.items() if v}, _digest(digests)
