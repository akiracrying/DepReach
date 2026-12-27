"""Compare advisory observations without importing prior mitigation contents."""
import hashlib
import json
import re
from collections import Counter, defaultdict
from itertools import pairwise

from scripts import ci_diff
from scripts.mitigations import open_risks
from scripts.osv import LEVELS


def validate_observation(row, *, source):
    """Check a complete, digest-bound finding before reducing it to event fields."""
    if (type(row) is not dict or not {"source", "severity", "score", "references"} <= row.keys()
            or source not in ("osv", "vdb", "purl") or row["source"] != source):
        raise ValueError("Invalid saved advisory observation")
    if source == "purl":
        from scripts.purl_catalog import validate_finding
        return validate_finding(row)
    if "purl_evidence" in row:
        raise ValueError("Invalid saved advisory evidence")

    level, score, refs = row["severity"], row["score"], row["references"]
    if type(refs) is not list or any(type(ref) is not str for ref in refs):
        raise ValueError("Invalid saved advisory references")
    if source == "osv":
        if {"vdb_fix_versions", "affected_version", "CWE"}.intersection(row):
            raise ValueError("Invalid saved OSV fields")
        if level not in LEVELS:
            raise ValueError("Invalid saved OSV severity")
        # OSV projects a sorted set. Check the original order in one pass.
        if (any(not ref.startswith("https://") for ref in refs)
                or any(left >= right for left, right in pairwise(refs))):
            raise ValueError("Invalid saved OSV references")
    else:
        if {"source_records", "osv_fix_versions", "go_package_evidence"}.intersection(row):
            raise ValueError("Invalid saved VDB fields")
        if level is not None and not (type(level) is str and level.isascii()
                                      and level.upper() in (*LEVELS, "NONE")):
            raise ValueError("Invalid saved VDB severity")
        # The VDB extractor can pass through a decimal string from the source record.
        if type(score) is str and re.fullmatch(r"(?:[0-9](?:\.[0-9]{1,15})?|10(?:\.0{1,15})?)", score):
            return
    if score is not None and not (type(score) in (int, float) and 0 <= score <= 10):
        raise ValueError("Invalid saved advisory score")


def severity(row):
    """Distinguish a reported unknown from missing or malformed historical data."""
    if "severity" not in row:
        return None
    level = row["severity"]
    if level is None and row.get("source") == "vdb":
        return "UNKNOWN"
    if isinstance(level, str) and level.upper() in LEVELS:
        return level.upper()
    return None


def _level(rows):
    levels = [severity(row) for row in rows]
    if not levels or None in levels:
        return None
    return max(levels, key=LEVELS.index)


def _risk_key(risk):
    if not isinstance(risk["aliases"], list) or not isinstance(risk["component_refs"], list):
        raise ValueError("Invalid risk identity")
    return risk["purl"], risk["advisory"], tuple(risk["aliases"]), tuple(risk["component_refs"])


def _by_id(risks):
    return {(risk["purl"], key): risk for risk in risks
            for key in (risk["advisory"], *risk["aliases"]) if key}


def previous_mitigations(saved, rows, pending, *, legacy):
    """Verify identity against the previous inventory. Keep only status by advisory ID."""
    if not isinstance(saved, list):
        raise ValueError("Invalid risk list")
    observed = Counter(_risk_key(risk) for risk in saved)
    expected = Counter(_risk_key(risk) for risk in open_risks(rows + pending, {}))
    if legacy and pending and observed != expected:
        # Early watch reports recorded missing advisories in summary.json alone.
        expected = Counter(_risk_key(risk) for risk in open_risks(rows, {}))
    if observed != expected or any(
        risk["status"] != "open" or risk["mitigation_status"] not in
        ("none", "active", "expired", "ambiguous", "unconfirmed") for risk in saved
    ):
        raise ValueError("Inconsistent open risk evidence")
    return {key: risk["mitigation_status"] for key, risk in _by_id(saved).items()
            if risk["mitigation_status"] != "none"}


def _hints(rows):
    values = set()
    for row in rows:
        go = row.get("purl", "").startswith("pkg:golang/")
        for field in ("osv_fix_versions", "vdb_fix_versions"):
            for value in row.get(field, []):
                # Go advisories and module records may spell the same release
                # differently. Only normalize unambiguous stable tags.
                if go and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
                    value = "v" + value
                values.add(value)
    return sorted(values)


def _event(row, kind, previous, current, field):
    key = [kind, row["fingerprint"], previous, current]
    identity = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()
    return {"id": identity, "kind": kind, "manifest": row["manifest"], "purl": row["purl"],
            "cve": row["cve"], "previous_" + field: previous, field: current, "status": "open"}


def _mitigation_change(row, ids, previous, current):
    keys = [(row["purl"], key) for key in ids]
    known = {previous[key] for key in keys if key in previous}
    if not known:
        return None
    matches = {current[key]["advisory"]: current[key] for key in keys if key in current}
    # A missing entry or a split in the provider's aliases cannot silently
    # disable an existing mitigation. Never copy an old owner or instruction.
    for risk in matches.values():
        if risk["mitigation_status"] == "none":
            risk["mitigation_status"] = "unconfirmed"
            risk["next_action"]["kind"] = "confirm_mitigation"
    if (known == {"active"} and len(matches) == 1
            and next(iter(matches.values()))["mitigation_status"] == "expired"):
        return _event(row, "mitigation_expired", "active", "expired", "mitigation_status")
    return None


def _go_change(before, after):
    """Only a confirmed absence in this same saved build can become a first match."""
    if len(before) != 1 or len(after) != 1:
        return None
    old, row = before[0], after[0]
    prior = old.get("go_import_count")
    if (type(prior) is not int or prior != 0 or old.get("pending") or row.get("pending")
            or not row["purl"].startswith("pkg:golang/")
            or row["manifest"].rsplit("/", 1)[-1] != "go-deps.json"):
        return None
    # _pairs has already joined aliases by exact PURL and manifest. Check
    # the current observation against the same set of inventory references.
    evidence = row.get("go_package_evidence")
    if (type(evidence) is not dict or evidence.get("status") != "imported"
            or evidence.get("complete") is not True or evidence.get("reasons") != []
            or evidence.get("is_reachable", False) is not None
            or any(evidence.get(k) is not False for k in ("calls_evaluated", "platform_evaluated", "runtime_proven"))
            or any(type(evidence.get(k)) is not bool for k in ("platform_restricted", "symbols_declared"))):
        return None
    from scripts import go_list
    package = ci_diff._package(row["purl"])
    owner = f"{package.namespace}/{package.name}"
    paths = evidence.get("affected_packages")
    if (package.qualifiers or package.subpath or type(paths) is not list or not 0 < len(paths) <= 128
            or any(not go_list._path(path) or not (path == owner or path.startswith(owner + "/")) for path in paths)
            or paths != sorted(set(paths))):
        return None
    original, current = old.get("component_refs"), row.get("component_refs")
    if not all(type(refs) is list and refs and all(type(ref) is str for ref in refs)
               for refs in (original, current)):
        return None
    refs = set(current)
    if len(original) != len(current) or len(refs) != len(current) or refs != set(original):
        return None
    matches = sorted(refs.intersection("go-import:" + path for path in paths))
    if matches and matches == evidence.get("imported_refs"):
        return _event(row, "go_import_match", 0, len(matches), "import_count")
    return None


def _pairs(old, rows, pending):
    # Watch inventories never change version. An alias on one installed
    # version must not merge two separate advisories on another version.
    history, current = defaultdict(list), defaultdict(list)
    for row in old:
        history[row["purl"]].append(row)
    for row in pending:
        history[row["purl"]].append({**row, "pending": True})
    for row in rows:
        current[row["purl"]].append(row)
    for purl in sorted(history.keys() | current.keys()):
        for group in ci_diff._groups(history[purl], current[purl]):
            yield next(iter(group["base"].values()), []), next(iter(group["head"].values()), [])


def compare_project(old, rows, pending, plan, *, previous, policy, today, old_complete, complete):
    """Return all independent changes, open risks and retained unmatched findings."""
    pairs = list(_pairs(old, rows, pending))
    unconfirmed = []
    for before, after in pairs:
        if after:
            continue
        # A changed database cannot prove that the installed risk is gone.
        for row in before:
            item = {k: v for k, v in row.items()
                    if k not in ("pending", "go_import_count", "go_import_scope", "go_package_evidence")}
            if not old_complete and not row.get("pending"):
                item.pop("severity", None)
            unconfirmed.append(item)
    risks = open_risks(rows + unconfirmed, plan, policy=policy, today=today)
    current = _by_id(risks)
    events = []
    for before, after in pairs:
        row = min(after or before, key=lambda r: (not r["cve"].startswith("CVE-"), r["cve"]))
        previous_hints, hints = _hints(before), _hints(after)
        waiting = bool(before) and all(item.get("pending") for item in before)
        if not after:
            kind = None if waiting else "advisory_unconfirmed"
        elif not before:
            kind = "new_advisory"
        else:
            kind = "fix_hints_changed" if hints != previous_hints else None
        if kind:
            events.append(_event(row, kind, previous_hints, hints, "fix_hints"))
        if before and after and complete and (old_complete or waiting):
            prior, level = _level(before), _level(after)
            if prior and level and prior != level:
                events.append(_event(row, "severity_changed", prior, level, "severity"))
        if old_complete is True and complete is True:
            change = _go_change(before, after)
            if change:
                events.append(change)
        if before and previous:
            ids = {key for finding in before + after for key in ci_diff._ids(finding)}
            change = _mitigation_change(row, ids, previous, current)
            if change:
                events.append(change)
    return events, risks, unconfirmed
