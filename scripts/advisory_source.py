"""Reconcile saved advisory metadata with the active findings from a single CI run."""
from collections import Counter
from datetime import datetime
import re


_SHA = re.compile(r"[0-9a-f]{64}")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)")
_ERROR = "Invalid saved advisory source"


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


def _active_records(rows, available):
    """Each affected package can reuse the same source records from the snapshot."""
    maxima = {}
    for row in rows:
        _require(type(row) is dict and row["source"] == "osv"
                 and not {"vdb_fix_versions", "affected_version", "CWE"}.intersection(row))
        records, aliases = row["source_records"], row.get("aliases", [])
        _require(type(records) is list and records and type(aliases) is list
                 and type(row["cve"]) is str and row["cve"]
                 and all(type(value) is str and value for value in aliases))
        identities = {row["cve"], *aliases}
        counts = Counter()
        matched = False
        for record in records:
            _require(type(record) is dict and record.keys() == {"id", "modified", "matched", "ranges", "versions"}
                     and type(record["ranges"]) is list and type(record["versions"]) is list
                     and type(record["id"]) is str and record["id"]
                     and record["id"] in identities and type(record["matched"]) is bool)
            matched |= record["matched"]
            counts[record["id"]] += 1
        _require(matched)
        if available is None:
            continue
        # OsvIndex combines all affected sections for one package before
        # grouping aliases. A repeated ID in this group needs a distinct
        # input record, including nonmatching members of a matched group.
        for identifier, count in counts.items():
            previous = maxima.get(identifier, 0)
            if count > previous:
                available -= count - previous
                _require(available >= 0)
                maxima[identifier] = count


def _reference_only(summary, rows):
    """The actions scanner alone can intentionally omit its database."""
    from scripts.actions_scan import validate_run

    projects = summary["projects"]
    _require(type(projects) is list and projects and not rows and not summary.get("inventory_reused"))
    validate_run(summary)
    for item in (summary, *projects):
        for key in ("versions_checked", "findings"):
            _require(type(item[key]) is int and item[key] == 0)
    for project in projects:
        evidence = project["actions_inventory"]
        _require(project["packages"] == [] and type(evidence["counts"]["approved"]) is int
                 and evidence["counts"]["approved"] == 0
                 and all(item["version"] is None for item in evidence["references"]))


def _local(source, rows):
    _require(source.keys() == {"source", "mode", "update", "snapshot_time"} and source["mode"] == "local"
             and source["update"] in ("current", "updated", "skipped", "failed"))
    stamp = source["snapshot_time"]
    if stamp is not None:
        _require(_UTC.fullmatch(stamp))
        # Python 3.10 accepts fewer fractional lengths than newer versions.
        # The suffix is already restricted to UTC and microsecond precision.
        datetime.fromisoformat(stamp[:19])
    for row in rows:
        _require(type(row) is dict and row["source"] == "vdb"
                 and not {"source_records", "osv_fix_versions", "go_package_evidence"}.intersection(row))


def validate(summary, rows):
    """Check consistency only. The caller must protect the original report and snapshot."""
    try:
        _require(type(summary) is dict and type(rows) is list)
        source = summary["advisories"]
        _require(type(source) is dict)
        if "findings" in summary:
            _require(type(summary["findings"]) is int and summary["findings"] == len(rows))
        for project in summary.get("projects", []):
            if project.get("status") == "scanned":
                issues = project.get("lookup_issues", [])
                _require(("database_refresh_failed" in issues) == (source.get("update") == "failed"))
                for issue in issues:
                    _require(not issue.startswith("osv_") or source["source"] == "osv")
                    _require(not issue.startswith("vdb_") or source["source"] == "vdb")
                    if issue.startswith(("osv_batch_", "osv_detail_", "osv_modified_", "osv_server_",
                                         "osv_package_mismatch")):
                        _require(source["mode"] == "network")
        if source["source"] == "vdb":
            _local(source, rows)
        elif source == {"source": "osv", "mode": "disabled"}:
            _reference_only(summary, rows)
        elif source == {"source": "osv", "mode": "network"}:
            _active_records(rows, None)
        else:
            _require(source.keys() == {"source", "mode", "sha256", "records", "withdrawn"}
                     and source["source"] == "osv" and source["mode"] == "snapshot"
                     and _SHA.fullmatch(source["sha256"])
                     and type(source["records"]) is type(source["withdrawn"]) is int
                     and 0 <= source["withdrawn"] <= source["records"])
            _active_records(rows, source["records"] - source["withdrawn"])
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
