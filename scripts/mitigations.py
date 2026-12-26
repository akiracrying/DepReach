"""Track open advisory risks independently of scanner policy and exit codes.

An optional operator-supplied JSON document has the following shape.

    {
      "schema_version": 1,
      "mitigations": [{
        "purl": "pkg:pypi/demo@1.0",
        "advisory": "TEST-1",
        "upstream": "no_fix_available",
        "owner": "payments-team",
        "review_by": "2027-01-31",
        "reference": "https://vendor.example/advisories/TEST-1",
        "measures": ["Check that the affected optional feature is disabled."]
      }]
    }

All fields are required. The exact versioned PURL and advisory ID (or alias)
scope a measure. Upstream is one of unknown, no_fix_available, fix_available.
The owner's attestation expires after review_by (inclusive UTC date). This
module never fetches a reference, runs a measure, or accepts a risk.
"""
import re
from collections import defaultdict
from datetime import date, datetime, timezone
from urllib.parse import urlsplit

from packageurl import PackageURL

from scripts.remediation import version_hint


_FIELDS = {"purl", "advisory", "upstream", "owner", "review_by", "reference", "measures"}


def _date(value):
    if type(value) is date:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return date.fromisoformat(value)
    raise ValueError("Expected YYYY-MM-DD")


def _text(value, limit):
    return (isinstance(value, str) and 0 < len(value) <= limit and value.strip() == value
            and value.isprintable())


def _identifier(value):
    if not _text(value, 256) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.:_/-]*", value):
        return None
    return value.upper() if value.upper().startswith(("CVE-", "GHSA-")) else value


def _reference(value):
    if not _text(value, 2048) or "\\" in value or any(char.isspace() for char in value):
        return False
    try:
        parts = urlsplit(value)
        return (parts.scheme == "https" and bool(parts.hostname) and parts.username is None
                and parts.port != 0 and "%" not in parts.hostname)
    except ValueError:
        return False


def _index(policy):
    if policy is None:
        return {}
    if (not isinstance(policy, dict) or set(policy) != {"schema_version", "mitigations"}
            or type(policy["schema_version"]) is not int or policy["schema_version"] != 1
            or not isinstance(policy["mitigations"], list)):
        raise ValueError("Invalid mitigation policy. Expected schema_version 1 and mitigations array")
    result = {}
    for number, item in enumerate(policy["mitigations"], 1):
        if (not isinstance(item, dict) or set(item) != _FIELDS
                or not _identifier(item["advisory"]) or not _text(item["purl"], 2048)
                or not _text(item["owner"], 256) or not _reference(item["reference"])
                or not isinstance(item["review_by"], str)
                or item["upstream"] not in ("unknown", "no_fix_available", "fix_available")
                or not isinstance(item["measures"], list) or not item["measures"]
                or not all(_text(measure, 2048) for measure in item["measures"])):
            raise ValueError(f"Invalid mitigation entry {number}")
        if not PackageURL.from_string(item["purl"]).version:
            raise ValueError(f"Expected versioned PURL in mitigation entry {number}")
        key = item["purl"], _identifier(item["advisory"])
        if key in result:
            raise ValueError(f"Duplicate mitigation entry {number}")
        result[key] = (_date(item["review_by"]), item)
    return result


def validate_policy(policy):
    """Validate an explicit policy before scanning. None is reserved for omission."""
    if policy is None:
        raise ValueError("Expected a mitigation policy document")
    _index(policy)


def _groups(findings):
    """Join aliases transitively only within one exact, versioned PURL."""
    by_id, groups = {}, {}
    for number, row in enumerate(findings):
        if not isinstance(row, dict) or not isinstance(row.get("purl"), str):
            raise ValueError("Expected a finding with PURL")
        purl = row["purl"]
        aliases = row.get("aliases")
        ids = {_identifier(row.get("cve"))}
        if isinstance(aliases, list):
            ids.update(_identifier(alias) for alias in aliases)
        ids.discard(None)
        matches = {by_id[purl, key] for key in ids if (purl, key) in by_id}
        first = min(matches, default=number)
        groups.setdefault(first, (purl, set(), []))
        _, known, rows = groups[first]
        for other in matches - {first}:
            _, old, merged = groups.pop(other)
            ids.update(old)
            rows.extend(merged)
        known.update(ids)
        rows.append(row)
        for key in ids:
            by_id[purl, key] = first
    return groups.values()


def _decision(purl, ids, actions):
    """Use a candidate only if the plan includes this advisory and version."""
    if not ids:
        return None, None
    for action in actions:
        if not any(_identifier(advisory.get("id")) in ids for advisory in action.get("advisories", [])):
            continue
        status = action.get("status")
        if status == "review_candidate":
            package = PackageURL.from_string(purl)
            prefix = package._replace(version=None).to_string()
            return status, version_hint(purl, prefix, action.get("candidate_version"))
        if status in ("no_version_evidence", "conflicting_versions", "candidate_has_findings"):
            return status, None
    return None, None


def _mitigation(entries, today):
    if not entries:
        return "none", None
    if len(entries) != 1:
        return "ambiguous", None
    expires, entry = entries[0]
    detail = {key: entry[key] for key in ("owner", "review_by", "advisory", "reference")}
    if expires < today:
        return "expired", detail
    return "active", {**detail, "upstream": entry["upstream"], "measures": list(entry["measures"])}


def _next_action(plan_status, candidate, status, detail):
    upstream = detail["upstream"] if status == "active" else "unknown"
    if plan_status == "conflicting_versions" or (candidate and upstream == "no_fix_available"):
        fix_status, kind = "conflicting", "reconcile_evidence"
    elif candidate:
        fix_status = "fix_available" if upstream == "fix_available" else "candidate"
        kind = "verify_candidate"
    elif plan_status == "candidate_has_findings":
        fix_status, kind = upstream, "review_affected_target"
    elif upstream == "no_fix_available":
        fix_status, kind = upstream, "verify_mitigation"
    elif upstream == "fix_available":
        fix_status, kind = upstream, "identify_fixed_release"
    else:
        fix_status, kind = "unknown", "check_upstream"
    if status == "expired":
        kind = "review_expired_mitigation"
    elif status == "ambiguous":
        kind = "reconcile_policy"
    action = {"kind": kind, "recheck_on": ["advisory_change", "new_release"]}
    if detail:
        action.update(owner=detail["owner"], review_by=detail["review_by"])
        action["recheck_on"].append("review_date")
    return fix_status, action


def open_risks(findings: list[dict], plan: dict, *, policy=None, today=None) -> list[dict]:
    """Report one open risk per installed PURL and advisory, even with no plan."""
    today = datetime.now(timezone.utc).date() if today is None else _date(today)
    entries = _index(policy)
    by_purl = defaultdict(list)
    for action in plan.get("actions", []):
        by_purl[action["purl"]].append(action)
    result = []
    for purl, ids, rows in _groups(findings):
        ordered = sorted(ids, key=lambda key: (not key.startswith("CVE-"), key))
        matches = [entries[purl, key] for key in ordered if (purl, key) in entries]
        status, detail = _mitigation(matches, today)
        plan_status, candidate = _decision(purl, ids, by_purl[purl])
        fix_status, next_action = _next_action(plan_status, candidate, status, detail)
        refs = {ref for row in rows if isinstance(row.get("component_refs"), list)
                for ref in row["component_refs"] if isinstance(ref, str)}
        result.append({"purl": purl, "advisory": ordered[0] if ordered else None, "aliases": ordered[1:],
                       "component_refs": sorted(refs), "status": "open", "plan_status": plan_status,
                       "candidate_version": candidate, "fix_status": fix_status,
                       "mitigation_status": status, "mitigation": detail, "next_action": next_action})
    return sorted(result, key=lambda risk: (risk["purl"], risk["advisory"] or ""))
