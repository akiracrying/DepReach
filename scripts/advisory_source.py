"""Reconcile saved advisory metadata with the active findings from a single CI run."""
from collections import Counter
from datetime import datetime
import re

from scripts.polyglot import LOCAL_CATALOGS, SNAPSHOTS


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
                 and not {"vdb_fix_versions", "affected_version", "CWE", "purl_evidence"}.intersection(row))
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
    forbidden = {"source_records", "osv_fix_versions", "go_package_evidence", "purl_evidence"}
    for row in rows:
        _require(type(row) is dict and row["source"] == "vdb" and forbidden.isdisjoint(row))


def _catalog(summary, source, rows):
    """A local record covers exactly one approved PURL, including all its installations."""
    from scripts import purl_catalog
    from scripts.mitigations import _identifier

    _require(source.keys() == {"source", "mode", "sha256", "records"} and source["mode"] == "snapshot"
             and _SHA.fullmatch(source["sha256"]) and type(source["records"]) is int
             and len(rows) <= source["records"] <= 10_000)
    projects = summary["projects"]
    exits = {"scanned": 0, "observed": 0, "policy_failed": 1, "incomplete": 3}
    _require(type(summary["exit_code"]) is int and exits.get(summary["status"]) == summary["exit_code"])
    _require(type(projects) is list and len(projects) == 1
             and type(summary["projects_scanned"]) is int and summary["projects_scanned"] == 1)
    project = projects[0]
    provider = project["provider"]
    _require(provider in LOCAL_CATALOGS and project["status"] == "scanned"
             and project["manifest"] == SNAPSHOTS[provider]
             and {key for key in project if key.endswith("_build")} == {provider + "_build"}
             and type(project[provider + "_build"]) is dict and project[provider + "_build"])
    packages = project["packages"]
    _require(type(packages) is list and 0 < len(packages) <= 10_000)
    approved = set(packages)
    _require(packages == sorted(approved))
    for purl in approved:
        purl_catalog.coordinate(purl)

    seen, checked = set(), set()
    lua = project.get("lua_calls")
    if "lua_calls" in project:
        _require(provider == "luarocks" and type(lua) is dict and lua["scope"] == "lua_static_v1"
                 and lua["runtime_proven"] is False and lua["lock_sha256"] == project["input_sha256"]
                 and lua["luarocks_build_sha256"] == project["luarocks_build"]["build_sha256"])
    for row in rows:
        purl_catalog.validate_finding(row)
        _require(("lua_call_evidence" in row) == (lua is not None))
        if lua is not None:
            proof = row["lua_call_evidence"]
            status = proof["status"]
            reach = {"reachable": True, "no_path_found": False, "unknown": None, "unsupported": None}
            _require(status in reach and proof["runtime_proven"] is False and proof["is_reachable"] is reach[status]
                     and proof["calls_evaluated"] is (status != "unsupported")
                     and type(proof["witnesses"]) is list and bool(proof["witnesses"]) == (status == "reachable"))
        _require(("risk" in row) == ("risk" in summary))
        key = row["purl"], _identifier(row["cve"])
        _require(row["manifest"] == project["manifest"] and row["purl"] in approved and key[1] and key not in seen)
        seen.add(key)
        checked.add(row["purl"])
    for item in (project, summary):
        _require(type(item["findings"]) is int and item["findings"] == len(rows)
                 and type(item["versions_checked"]) is int and item["versions_checked"] == len(checked))
    _require(project["lookup_issues"] == ([] if checked == approved else ["purl_no_record"]))


def _unsupported(project, source):
    """Public providers cannot assess any of the approved local coordinates."""
    gap = source["source"] + "_unsupported_package" if project["packages"] else "no_versioned_components"
    expected = [gap]
    if source.get("update") == "failed":
        expected.append("database_refresh_failed")
    _require(project["lookup_issues"] == sorted(expected))
    for key in ("versions_checked", "findings"):
        _require(type(project[key]) is int and project[key] == 0)


def _catalog_history(summary, projects, rows):
    """Pending local advisories retain identity, never aliases, fix hints or fresh evidence."""
    from scripts.mitigations import _identifier
    from scripts.review_catalog import _ID, _text

    pending = summary.get("unconfirmed", [])
    _require(type(pending) is list)
    if not pending:
        return
    fields = {"manifest", "purl", "component_refs", "cve", "aliases", "fingerprint"}
    seen = {(row["manifest"], row["purl"], _identifier(row["cve"])) for row in rows
            if row["manifest"] in projects}
    for row in pending:
        manifest = row["manifest"]
        if manifest not in projects:
            continue
        _require(summary["inventory_reused"] is True and row.keys() in (fields, fields | {"severity"})
                 and row["aliases"] == [] and _text(row["cve"], 192, _ID)
                 and row["purl"] in projects[manifest])
        key = manifest, row["purl"], _identifier(row["cve"])
        _require(key not in seen)
        seen.add(key)


def validate(summary, rows):
    """Check consistency only. The caller must protect the original report and snapshot."""
    try:
        _require(type(summary) is dict and type(rows) is list)
        source = summary["advisories"]
        _require(type(source) is dict)
        if "findings" in summary:
            _require(type(summary["findings"]) is int and summary["findings"] == len(rows))
        catalogs = {}
        for project in summary.get("projects", []):
            if project.get("status") == "scanned":
                issues = project.get("lookup_issues", [])
                _require(("database_refresh_failed" in issues) == (source.get("update") == "failed"))
                if project.get("provider") in LOCAL_CATALOGS:
                    catalogs[project["manifest"]] = set(project["packages"])
                    if source["source"] != "purl":
                        _unsupported(project, source)
                for issue in issues:
                    _require(not issue.startswith("osv_") or source["source"] == "osv")
                    _require(not issue.startswith("vdb_") or source["source"] == "vdb")
                    _require(not issue.startswith("purl_") or source["source"] == "purl")
                    if issue.startswith(("osv_batch_", "osv_detail_", "osv_modified_", "osv_server_",
                                         "osv_package_mismatch")):
                        _require(source["mode"] == "network")
        if catalogs:
            if source["source"] != "purl":
                _require(all(row["manifest"] not in catalogs for row in rows))
            _catalog_history(summary, catalogs, rows)
        if source["source"] == "purl":
            _catalog(summary, source, rows)
        elif source["source"] == "vdb":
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
