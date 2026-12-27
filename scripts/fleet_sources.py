"""Read a saved CI or watch inventory and retain only fleet evidence.

The operator supplies the report folders. Checksums bind related files together,
but cannot authenticate a report supplied by a third party.
"""
import hashlib
import json
import math
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from packageurl import PackageURL

from scripts import watch
from scripts.ci_data import _unique
from scripts.discovery import check_path, redirected
from scripts.mitigations import _identifier
from scripts.remediation import version_hint


_MAX_FILE = 32 * 1024 * 1024
_MAX_BYTES = 256 * 1024 * 1024
_MAX_PROJECTS = 5_000
_MAX_OCCURRENCES = 20_000
_ARTIFACT = re.compile(r"(?:base/)?(?:summary|findings)\.json|"
                       r"project-[0-9]{4}/(?:open-risks|sbom|proposal|findings)\.json")
_EXIT = {"scanned": 0, "observed": 0, "policy_failed": 1, "incomplete": 3}


@dataclass
class Budget:
    """Charge reads even for rejected inputs. Only accepted rows can enter the view."""
    bytes_read: int = 0
    projects: int = 0
    occurrences: int = 0


def _require(ok):
    if not ok:
        raise ValueError("Invalid service report")


def _regular(info):
    _require(stat.S_ISREG(info.st_mode) and not redirected(info) and info.st_nlink == 1)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _number(text):
    _require(len(text) <= 64)
    value = float(text)
    _require(math.isfinite(value))
    return value


def _integer(text):
    _require(len(text) <= 20)
    return int(text)


def _bounds(data, depth=0):
    _require(depth <= 64)
    if isinstance(data, (dict, list)):
        for value in data.values() if isinstance(data, dict) else data:
            _bounds(value, depth + 1)


class _Reader:
    """Provide watch with the same checked JSON objects used for the projection."""
    def __init__(self, folder, budget, *, capture=False):
        self.folder = folder
        self.budget = budget
        self.captured = {} if capture else None
        self.states = {}
        self.cache = {}
        self.containers = self.commas = 0

    def __call__(self, path):
        key = path.relative_to(self.folder).as_posix()
        _require(_ARTIFACT.fullmatch(key))
        if key in self.cache:
            return self.cache[key]
        check_path(path)
        info = path.lstat()
        state = _regular(info)
        size = info.st_size
        _require(0 < size <= _MAX_FILE and self.budget.bytes_read + size <= _MAX_BYTES)
        self.budget.bytes_read += size
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            _require(_regular(os.fstat(stream.fileno())) == state)
            raw = stream.read(size + 1)
            _require(len(raw) == size and _regular(os.fstat(stream.fileno())) == state)
        self.states[path] = state
        # Also bound object amplification across a report with many small projects.
        self.containers += raw.count(b"[") + raw.count(b"{")
        self.commas += raw.count(b",")
        _require(self.containers <= 500_000 and self.commas <= 2_000_000)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_float=_number, parse_int=_integer, parse_constant=_number)
        _bounds(data)
        if key == "base/summary.json":
            # Charge both inventories before loading or comparing baseline findings.
            head, _ = self.cache["summary.json"]
            _preflight(data, Budget(projects=self.budget.projects + len(head["projects"]),
                                    occurrences=self.budget.occurrences + head["findings"]))
        if path.name in ("findings.json", "open-risks.json"):
            _require(isinstance(data, list) and len(data) <= _MAX_OCCURRENCES)
        result = data, hashlib.sha256(raw).hexdigest()
        if self.captured is not None:
            self.captured[key] = raw
        # watch consumes SBOM and proposal once. Avoid retaining their opaque properties.
        if path.name not in ("sbom.json", "proposal.json"):
            self.cache[key] = result
        return result

    def confirm(self):
        for path, state in self.states.items():
            check_path(path)
            _require(_regular(path.lstat()) == state)


def _preflight(summary, budget):
    _require(type(summary["schema_version"]) is int and "findings_sha256" in summary)
    _require(type(summary["exit_code"]) is int and summary["exit_code"] == _EXIT[summary["status"]])
    _require(type(summary.get("inventory_reused", False)) is bool)
    _require(summary.get("inventory_reused", False) == ("unconfirmed" in summary))
    _require(summary.get("verification", "not_run") in ("not_run", "passed", "failed", "blocked"))
    if "delivery" in summary:
        _require(summary["delivery"]["status"] in ("created", "updated", "unchanged")
                 and summary.get("verification") == "passed" and not summary["applied"])
    if summary.get("inventory_reused"):
        _require(not summary["applied"] and "delivery" not in summary and "verification" not in summary)
    pending = summary.get("unconfirmed", [])
    _require(isinstance(pending, list) and isinstance(summary["applied"], list))
    _require(all(isinstance(path, str) and path and path.isprintable() for path in summary["applied"]))
    _require(isinstance(summary["projects"], list))
    _require(budget.projects + len(summary["projects"]) <= _MAX_PROJECTS)
    for key in ("projects_scanned", "findings", "versions_checked"):
        _require(type(summary[key]) is int and summary[key] >= 0)
    _require(budget.occurrences + summary["findings"] + len(pending) <= _MAX_OCCURRENCES)
    for project in summary["projects"]:
        _require("open_risks_sha256" in project)
        _require(len(project["manifest"]) <= 1024 and ":" not in project["manifest"])
        for key in ("instances", "findings", "versions_checked"):
            _require(type(project[key]) is int and project[key] >= 0)


def _reasons(summary):
    reasons = set()
    if summary["coverage"] != "complete_for_inputs":
        reasons.add("partial_coverage")
    if summary["exit_code"] == 3:
        reasons.add("incomplete_run")
    if summary["skipped"]:
        reasons.add("skipped_inputs")
    if summary.get("unconfirmed"):
        reasons.add("unconfirmed_findings")
    if summary["applied"] or summary.get("inventory_precedes_update"):
        reasons.add("applied_requires_rescan")
    if "risk" in summary:
        _require(summary["risk"]["coverage"] in ("partial", "complete_for_findings"))
        if summary["risk"]["coverage"] == "partial":
            reasons.add("risk_coverage_partial")
    for project in summary["projects"]:
        if (project["completeness"] != "complete" or project["inventory_reasons"]
                or project.get("static_evidence", {}).get("status") == "incomplete"):
            reasons.add("inventory_incomplete")
        if project["lookup_issues"] or project["versions_checked"] != len(project["packages"]):
            reasons.add("lookup_incomplete")
    return sorted(reasons)


def _risk_index(risks):
    # watch has checked identifiers, component refs and mitigation states against
    # the current and unconfirmed findings of this exact project.
    result = {}
    for risk in risks:
        purl = risk["purl"]
        _require(risk["fix_status"] in ("unknown", "conflicting", "candidate", "fix_available", "no_fix_available"))
        version = risk["candidate_version"]
        if version is not None:
            _require(risk["fix_status"] in ("candidate", "conflicting", "fix_available"))
            prefix = PackageURL.from_string(purl)._replace(version=None).to_string()
            _require(isinstance(version, str) and len(version) <= 256 and version_hint(purl, prefix, version) == version)
        else:
            _require(risk["fix_status"] != "candidate")
        for key in (risk["advisory"], *risk["aliases"]):
            _require(key and (purl, key) not in result)
            result[purl, key] = risk
    return result


def _signals(raw):
    if "risk" not in raw:
        return False, None
    kev, epss = raw["risk"]["kev"]["status"], raw["risk"]["epss"]
    _require(kev in ("listed", "not_listed", "unknown", "not_checked"))
    _require(epss["status"] in ("scored", "unknown", "not_checked"))
    probability = epss["max_probability"]
    if epss["status"] == "scored":
        _require(type(probability) in (float, int) and 0 <= probability <= 1)
        return kev == "listed", float(probability)
    _require(probability is None)
    return kev == "listed", None


def _occurrences(name, report, pending, read):
    raw, _ = read(read.folder / "findings.json")
    # Use exact cve strings to group observations. An alias can locate the
    # shared mitigation record but must never rename or merge a finding.
    indexes = {}
    for number, project in enumerate(report["summary"]["projects"], 1):
        risks, _ = read(read.folder / f"project-{number:04d}" / "open-risks.json")
        indexes[project["manifest"]] = _risk_index(risks)
    rows = []
    seen = set()

    def append(row, state, kev, epss):
        path, purl, advisory = row["manifest"], row["purl"], row["cve"]
        key = _identifier(advisory)
        _require(key and "//" not in advisory and len(purl) <= 2048)
        identity = path, purl, advisory
        _require(identity not in seen)
        seen.add(identity)
        risk = indexes[path][purl, key]
        rows.append({"purl": purl, "advisory": advisory, "service": name, "manifest": path,
                     "instances": len(row["component_refs"]), "state": state,
                     "severity": row.get("severity", "UNKNOWN"), "kev": kev, "epss": epss,
                     "fix_status": risk["fix_status"], "mitigation_status": risk["mitigation_status"],
                     "candidate_version": risk["candidate_version"]})

    for row, original in zip(report["findings"], raw, strict=True):
        # A VDB base severity of NONE is valid but has no comparable level.
        # Keep the risk in the fleet with the same fallback as pending rows.
        _require("severity" in row or (original["source"] == "vdb" and original["severity"].upper() == "NONE"))
        _require(("risk" in original) == ("risk" in report["summary"]))
        append(row, "current", *_signals(original))
    for group in pending.values():
        for row in group:
            append(row, "unconfirmed", False, None)
    return sorted(rows, key=lambda row: (row["manifest"], row["purl"], row["advisory"]))


def load_service(folder: Path, name: str, budget: Budget, *, capture=None, snapshots=None,
                 cohorts=None) -> tuple[dict, list[dict]]:
    """Validate a whole service or return no evidence for it."""
    try:
        folder = Path(folder).absolute()
        _require(".." not in folder.parts and not str(folder).startswith(("\\\\", "//"))
                 and not any(":" in part for part in folder.parts[1:]))
        read = _Reader(folder, budget, capture=capture is not None)
        summary, digest = read(folder / "summary.json")
        _preflight(summary, budget)
        report, _, pending, _, _, _ = watch._load(folder, read=read, snapshots=snapshots)
        # A replayed comparison uses the same service budget as the current inventory.
        base_projects = base_rows = 0
        if "base/summary.json" in read.cache:
            base, _ = read.cache["base/summary.json"]
            base_projects, base_rows = len(base["projects"]), base["findings"]
        rows = _occurrences(name, report, pending, read)
        reasons = _reasons(summary)
        service = {"name": name, "status": "partial" if reasons else "complete",
                   "source": "watch" if summary.get("inventory_reused") else "ci",
                   "exit_code": summary["exit_code"], "projects": len(summary["projects"]),
                   "findings": summary["findings"], "unconfirmed": len(summary.get("unconfirmed", [])),
                   "verification": summary.get("verification", "not_run"),
                   "draft": summary.get("delivery", {}).get("status", "not_run"),
                   "applied": bool(summary["applied"]), "summary_sha256": digest, "reasons": reasons}
        if snapshots is not None:
            service["verified_risk_sha256"] = snapshots.digests
        read.confirm()
        if cohorts is not None and "risk" in summary:
            evidence = [row["risk"] for key in ("findings.json", "base/findings.json")
                        if key in read.cache for row in read.cache[key][0]]
            for source in summary["risk"]["sources"].values():
                cohorts[source["sha256"]].append((name, source, summary["risk"]["max_age_days"], evidence))
        if capture is not None:
            capture.update(read.captured)
        budget.projects += service["projects"] + base_projects
        budget.occurrences += len(rows) + base_rows
        return service, rows
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RuntimeError, OverflowError):
        raise ValueError("Invalid service report") from None
