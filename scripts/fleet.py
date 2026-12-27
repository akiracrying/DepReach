"""Summarize trusted CI or watch artifacts without opening any source repository."""
import argparse
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from scripts import fleet_html
from scripts.discovery import check_path
from scripts.fleet_sources import Budget, load_service
from scripts.osv import LEVELS
from scripts.scan_summary import atomic_output, write_json

_MAX_SERVICES = 100
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
_DEVICE = re.compile(r"CON|PRN|AUX|NUL|(?:COM|LPT)[0-9]", re.I)


def _valid_name(name):
    return bool(_LABEL.fullmatch(name) and not name.endswith(".") and not _DEVICE.fullmatch(name.split(".")[0]))


def _paths(source, output, expected):
    for path in (source, output):
        if (".." in path.parts or str(path).startswith(("\\\\", "//"))
                or any(":" in part for part in path.parts[1:])):
            raise ValueError("Invalid local path")
    check_path(source)
    check_path(output, allow_missing=True)
    root, destination = source.resolve(strict=True), output.resolve()
    if destination.is_relative_to(root) or root.is_relative_to(destination):
        raise ValueError("Fleet output must be separate from input")
    names = []
    with os.scandir(root) as entries:
        for entry in entries:
            if len(names) >= _MAX_SERVICES:
                raise ValueError("Service limit exceeded")
            names.append(entry.name)
    if not names and not expected or len(set(names) | set(expected)) > _MAX_SERVICES:
        raise ValueError("Invalid service count")
    return sorted(names, key=lambda n: (n.casefold(), n))


def _unavailable(name, reason):
    return {"name": name, "status": "unavailable", "source": None, "exit_code": None,
            "projects": 0, "findings": 0, "unconfirmed": 0, "applied": False,
            "verification": None, "draft": None, "summary_sha256": None, "reasons": [reason]}


def _conflicts(cohorts):
    """Without originals there is no preferred service when the same bytes disagree."""
    from scripts import risk

    conflicts = set()
    unchecked = risk.Signals({}, None, None, 0).evidence({})
    for members in cohorts.values():
        if len(members) < 2:
            continue
        _, source, days, _ = members[0]
        channel = source["source"]
        # Age, threshold and transport can differ between otherwise consistent scans.
        fields = ("source", "date", "version", "records")
        try:
            if any(info[k] != source[k] for _, info, _, _ in members for k in fields):
                raise ValueError("Conflicting snapshot metadata")
            rows = [{"aliases": row["cves"], "risk": {**unchecked, "cves": row["cves"], channel: row[channel]}}
                    for _, _, _, evidence in members for row in evidence]
            risk.restore({"risk": {"sources": {channel: source}, "max_age_days": days, "fail_on_kev": False}}, rows)
        except ValueError:
            conflicts.update(name for name, *_ in members)
    return conflicts


def _load(source, names, expected, *, snapshots=None):
    budget, services, occurrences = Budget(), [], []
    cohorts = defaultdict(list) if snapshots is None else None
    labels = Counter(name.casefold() for name in names)
    invalid = 0
    for name in names:
        if not _valid_name(name) or labels[name.casefold()] != 1:
            invalid += 1
            services.append(_unavailable(f"invalid#{invalid}", "invalid_service_name"))
            continue
        try:
            service, rows = load_service(source / name, name, budget, snapshots=snapshots, cohorts=cohorts)
        except ValueError:
            services.append(_unavailable(name, "invalid_service_report"))
        else:
            services.append(service)
            occurrences.extend(rows)
    if cohorts and (conflicts := _conflicts(cohorts)):
        services = [_unavailable(s["name"], "conflicting_risk_evidence") if s["name"] in conflicts else s
                    for s in services]
        occurrences = [row for row in occurrences if row["service"] not in conflicts]
    for missing in sorted(set(expected) - set(names)):
        services.append(_unavailable(missing, "missing_service_report"))
    return services, occurrences


def _groups(occurrences):
    pairs = defaultdict(list)
    for row in occurrences:
        purl, advisory = row["purl"], row["advisory"]
        pairs[purl, advisory].append({k: v for k, v in row.items() if k not in ("purl", "advisory")})
    groups = []
    for (purl, advisory), rows in pairs.items():
        current = [row for row in rows if row["state"] == "current"]
        groups.append({
            "purl": purl, "advisory": advisory,
            "severity": max((row["severity"] for row in current), key=LEVELS.index, default="UNKNOWN"),
            "kev": any(row["kev"] for row in current),
            "epss": max((row["epss"] for row in current if row["epss"] is not None), default=None),
            "services": sorted({row["service"] for row in rows}), "findings": len(current),
            "unconfirmed": len(rows) - len(current), "occurrences": rows,
        })
    return sorted(groups, key=lambda g: (
        not g["findings"], not g["kev"], -LEVELS.index(g["severity"]), -len(g["services"]),
        g["purl"], g["advisory"]))


def _report(services, occurrences, args):
    groups = _groups(occurrences)
    states = Counter(s["status"] for s in services)
    available = len(services) - states["unavailable"]
    counts = {"services": len(services), "available": available, "unavailable": states["unavailable"],
              "partial": states["partial"], "projects": sum(s["projects"] for s in services),
              "findings": sum(g["findings"] for g in groups),
              "unconfirmed": sum(g["unconfirmed"] for g in groups), "groups": len(groups),
              "kev": sum(g["kev"] for g in groups),
              "critical": sum(g["severity"] == "CRITICAL" for g in groups)}
    coverage = "complete_for_inputs"
    if states["partial"] or states["unavailable"]:
        coverage = "partial" if available else "unknown"
    fail = args.fail_on
    matched = fail != "never" and any(
        g["findings"] and (fail == "any" or LEVELS.index(g["severity"]) >= LEVELS.index(fail.upper()))
        for g in groups)
    if states["unavailable"]:
        status, code = "error", 4
    elif args.require_complete and coverage != "complete_for_inputs":
        status, code = "incomplete", 3
    elif matched:
        status, code = "policy_failed", 1
    else:
        status, code = ("observed" if groups or states["partial"] else "scanned"), 0
    return {"format": "depreach.fleet", "schema_version": 1, "status": status, "coverage": coverage,
            "exit_code": code, "policy": {"fail_on": fail, "require_complete": args.require_complete,
                                        "triggered": matched},
            "counts": counts, "services": services, "groups": groups}


def _markdown(report):
    """Keep arbitrary strings from the input artifacts out of workflow summaries."""
    c = report["counts"]
    verified = sum("verified_risk_sha256" in service for service in report["services"])
    replay = f"Services with original risk evidence reproduced · {verified}\n\n" if verified else ""
    return (
        "## DepReach fleet\n\n"
        f"**{report['status'].replace('_', ' ')}** · exit {report['exit_code']} · "
        f"{report['coverage'].replace('_', ' ')}\n\n"
        f"{c['available']} of {c['services']} services available · {c['partial']} partial · "
        f"{c['unavailable']} unavailable · {c['projects']} projects\n\n"
        f"{c['findings']} current findings · {c['unconfirmed']} unconfirmed · {c['groups']} groups\n\n"
        f"Current groups include {c['kev']} listed in KEV and {c['critical']} critical.\n\n"
        f"{replay}"
        "Open index.html for service details. Re-scan after applying updates. "
        "These saved inventories describe scan inputs and may predate deployment.\n")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach fleet", description=__doc__, allow_abbrev=False)
    parser.add_argument("reports", type=Path, help="Directory with one extracted report per service folder")
    parser.add_argument("-o", "--output", required=True, type=Path, help="New directory outside the input tree")
    parser.add_argument("--fail-on", choices=("never", "any", "high", "critical"), default="never",
                        help="Apply a fresh policy to current findings only")
    parser.add_argument("--require-complete", action="store_true", help="Block on partial coverage")
    parser.add_argument("--verify-kev", type=Path, action="append",
                        help="Verify every service against a shared original KEV catalog")
    parser.add_argument("--verify-epss", type=Path, action="append",
                        help="Verify every service against a shared original EPSS CSV or CSV.gz")
    parser.add_argument("--expect-service", action="append", default=[], metavar="NAME",
                        help="Require a folder with this exact name, repeat for each expected service")
    args = parser.parse_args(argv)
    expected = args.expect_service
    for key in ("verify_kev", "verify_epss"):
        if values := getattr(args, key):
            if len(values) != 1:
                parser.error("Supply --" + key.replace("_", "-") + " only once")
            setattr(args, key, values[0])
    if (len(expected) > _MAX_SERVICES or any(not _valid_name(n) for n in expected)
            or len({n.casefold() for n in expected}) != len(expected)):
        parser.error("Use up to 100 distinct portable service labels")
    try:
        source, output = args.reports.absolute(), args.output.absolute()
        names = _paths(source, output, expected)
        snapshots = None
        if args.verify_kev or args.verify_epss:
            from scripts.risk_replay import Snapshots
            try:
                snapshots = Snapshots(args.verify_kev, args.verify_epss, outside=(source, output))
            except ValueError:
                print("DepReach could not read the original risk snapshots", file=sys.stderr)
                return 4
        report = _report(*_load(source, names, expected, snapshots=snapshots), args)
        page = fleet_html.render(report)
        if snapshots is not None:
            try:
                snapshots.confirm()
            except ValueError:
                print("The original risk snapshots changed during fleet review", file=sys.stderr)
                return 4
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        for name, body in (("summary.md", _markdown(report)), ("index.html", page)):
            with atomic_output(output / name) as temporary:
                temporary.write_text(body, encoding="utf-8", newline="\n")
        write_json(output / "fleet.json", report)
    except (OSError, ValueError, RuntimeError):
        print("DepReach needs 1 to 100 service folders and a separate, new output directory", file=sys.stderr)
        return 4
    counts = report["counts"]
    print(f"DepReach fleet | {report['status']} | {counts['available']}/{counts['services']} services | "
          f"{counts['findings']} current | {counts['unconfirmed']} unconfirmed")
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
