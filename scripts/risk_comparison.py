"""Reproduce the original CI risk gate, including new installations in a comparison."""
import json
import re
from types import SimpleNamespace

from scripts import ci_diff, risk
from scripts.discovery import MAX_INPUTS
from scripts.npm_inventory import NAME, _location
from scripts.npm_paths import MAX_ALTERNATE_PARENTS, MAX_PATH_DEPTH, instance_ref


_ERROR = "Invalid saved risk comparison"
_BASE_FORBIDDEN = {"comparison", "risk_base_sha256", "supply_base_sha256", "supply_chain",
                   "inventory_reused", "inventory_precedes_update", "unconfirmed", "event_policy"}


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


def _same(actual, expected):
    # Boolean policy fields and integer counts can otherwise compare equal.
    _require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
             json.dumps(expected, sort_keys=True, allow_nan=False))


def _baseline(previous, head, read):
    from scripts import watch

    directory = previous / "base"
    base, digest = read(directory / "summary.json")
    # Historical comparisons can lack the outer digest. Still check their
    # findings digest, source agreement and independently reproduced gates.
    _require(type(base) is dict and _BASE_FORBIDDEN.isdisjoint(base) and base["applied"] == []
             and re.fullmatch("[0-9a-f]{64}", digest)
             and head.get("risk_base_sha256", digest) == head.get("supply_base_sha256", digest) == digest)
    for key in (*ci_diff._CONTEXT, "excluded_directories", "advisories"):
        _same(base[key], head[key])
    for key in ("project_directory", "mitigations_sha256"):
        _require(base.get(key) == head.get(key))
    for key in ("fail_on", "new_only", "require_complete"):
        _same(base["policy"][key], head["policy"][key])
    for key in ("sources", "max_age_days", "fail_on_kev"):
        _same(base["risk"][key], head["risk"][key])

    rows, checksum = read(directory / "findings.json")
    _require(type(rows) is list and base["findings_sha256"] == checksum and re.fullmatch("[0-9a-f]{64}", checksum))
    watch._validate_observations(base, rows)
    return base, rows


def _npm_paths(row, project, installed, edges):
    """Check contradictions visible without opening any additional baseline files."""
    paths = row["installation_paths"]
    filename = project["manifest"].rsplit("/", 1)[-1]
    _require(filename in ("package-lock.json", "npm-shrinkwrap.json") and "dependency_paths" not in row
             and type(paths) is list and row["component_refs"] == [path["component_ref"] for path in paths])
    for path in paths:
        steps = path["steps"]
        _require(path["scope"] == "npm_lockfile" and path["lockfile"] == filename
                 and path["input_sha256"] == project["input_sha256"]
                 and path["tree_complete"] is (project["completeness"] == "complete")
                 and path["component_ref"].startswith("npm-instance:")
                 and type(steps) is list and type(path["truncated"]) is bool)
        if path["status"] == "unknown":
            # A bounded lookup may return no route, including on a complete tree.
            _require(steps == [] and path["reasons"] and path["alternate_parents"] == [])
            continue
        _require(path["status"] == "resolved" and 0 < len(steps) <= MAX_PATH_DEPTH)
        parent = ""
        for step in steps:
            target = _location(step["to"])
            name, others = step["declared_name"], step["alternate_parents"]
            _require(step["from"] == parent and NAME.fullmatch(name) and step["purl"] in installed
                     and (target == "node_modules/" + name or target.endswith("/node_modules/" + name))
                     and type(others) is list and len(others) <= MAX_ALTERNATE_PARENTS)
            # Every incoming edge to this location used the same declaration
            # name, even for an npm alias. A parent can resolve it only once.
            for source in (parent, *others):
                _require(edges.setdefault((source, name), target) == target)
            parent = target
        _require(instance_ref(parent) == path["component_ref"] and steps[-1]["purl"] == row["purl"]
                 and path["alternate_parents"] == steps[-1]["alternate_parents"])


def _inventory(summary, rows):
    from scripts import watch

    _require(summary["format"] == "depreach.ci" and type(summary["schema_version"]) is int
             and summary["schema_version"] == 1 and summary["scope"] == "declarative_inventory"
             and type(summary["include_dev"]) is bool and type(summary["projects"]) is list
             and len(summary["projects"]) <= MAX_INPUTS and summary["errors"] == []
             and type(summary["skipped"]) is list and "inventory_reused" not in summary
             and "unconfirmed" not in summary and "event_policy" not in summary)
    for item in summary["skipped"]:
        _require(item["path"] == ci_diff._relative(item["path"]) and type(item["reason"]) is str)
    grouped = watch._by_project(rows)
    for number, project in enumerate(summary["projects"], 1):
        manifest = project["manifest"]
        values = grouped.pop(manifest, [])
        packages = project["packages"]
        checked = project["versions_checked"]
        _require(project["status"] == "scanned" and manifest == ci_diff._relative(manifest)
                 and project["artifacts"] == f"project-{number:04d}"
                 and project["completeness"] in ("complete", "partial", "unknown")
                 and re.fullmatch("[0-9a-f]{64}", project["input_sha256"])
                 and type(packages) is list and packages == sorted(set(packages))
                 and type(project["instances"]) is int and project["instances"] >= len(packages)
                 and type(checked) is int and len({row["purl"] for row in values}) <= checked <= len(packages)
                 and type(project["findings"]) is int and project["findings"] == len(values))
        if summary["advisories"]["source"] in ("osv", "purl"):
            _require(len({(row["purl"], row["cve"]) for row in values}) == len(values))
        installed = set(packages)
        copies = {}
        seen = set()
        edges = {}
        for row in values:
            refs = row["component_refs"]
            _require(row["purl"] in installed and row["fingerprint"] == ci_diff.fingerprint(row)
                     and type(refs) is list and refs and refs == sorted(set(refs))
                     and all(type(ref) is str and ref for ref in refs))
            if row["purl"] not in copies:
                _require(seen.isdisjoint(refs))
                seen.update(refs)
                copies[row["purl"]] = refs
            else:
                _require(copies[row["purl"]] == refs)
            if project["provider"] == "npm":
                _npm_paths(row, project, installed, edges)
        # Unaffected packages also need at least one installation each.
        _require(len(seen) + len(installed) - len(copies) <= project["instances"])
    _require(not grouped)


def _gate(summary, rows, snapshots, diff=None):
    from scripts import ci, risk_replay

    policy = summary["policy"]
    _require(policy["fail_on"] in ("never", "any", "high", "critical")
             and type(policy["require_complete"]) is bool and type(policy["new_only"]) is bool)
    args = SimpleNamespace(fail_on=policy["fail_on"], require_complete=policy["require_complete"],
                           new_only=policy["new_only"], fail_on_kev=summary["risk"]["fail_on_kev"])
    # CI evaluates the standalone baseline against all rows, even when
    # --new-only narrows the comparison on the current checkout.
    selected = diff["new"] + diff["added_instances"] if args.new_only and diff is not None else rows
    args.signals = risk_replay.validate(summary, rows, selected, snapshots)
    expected = summary.copy()
    ci._summarize(expected, rows, args, diff=diff)
    for key in ("policy", "projects_scanned", "versions_checked", "findings", "coverage", "status", "exit_code"):
        _same(summary[key], expected[key])
    if diff is not None:
        _same(summary["comparison"], expected["comparison"])


def validate(previous, summary, rows, read, *, snapshots=None):
    """Validate full observations before watch reduces them to notification fields."""
    from scripts import risk_replay

    try:
        if "comparison" not in summary or "risk" not in summary:
            _require("risk_base_sha256" not in summary)
            if "risk" not in summary:
                risk_replay.validate(summary, rows, rows, snapshots)
            elif "inventory_reused" in summary:
                # Only a watch recheck emits this shape. It has a separate
                # event policy and never emits native npm installation paths.
                _require(summary["inventory_reused"] is True and type(summary["unconfirmed"]) is list
                         and summary["applied"] == [] and "supply_chain" not in summary
                         and all(p["update"] == "not_requested" for p in summary["projects"])
                         and all("installation_paths" not in row and "dependency_paths" in row for row in rows))
                _same(summary["policy"], {"fail_on": "never", "require_complete": False,
                                          "new_only": False, "triggered": False})
                if summary["status"] == "policy_failed":
                    _require(summary["event_policy"]["matched"] and summary["event_policy"]["coverage_blocked"] is False)
                risk_replay.validate(summary, rows, rows, snapshots)
            else:
                _require("unconfirmed" not in summary and "event_policy" not in summary)
                _gate(summary, rows, snapshots)
            return
        base, before = _baseline(previous, summary, read)
        _inventory(base, before)
        _inventory(summary, rows)
        _gate(base, before, snapshots)
        # A single run used one set of risk feeds. Two internally coherent
        # observations of the same CVE must also agree across the boundary.
        risk.restore(summary, before + rows)
        diff = ci_diff.compare_runs({"summary": base, "findings": before},
                                    {"summary": summary, "findings": rows}, same_run=True)
        _gate(summary, rows, snapshots, diff)
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError(_ERROR) from None
