"""OSV querybatch and revision-checked advisory expansion for one CI prefetch.

The transport is supplied by ci_data._fetch_json. Endpoints are fixed here,
redirects and HTTP errors are rejected by that transport. A positional result
belongs only to its own query, even when a fetched record names more packages.
"""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import json
import re
import time
from urllib.parse import quote

from packageurl import PackageURL

from scripts import wordpress_version
from scripts.osv import OsvIndex, package_key, supported_coordinate

QUERY_URL = "https://api.osv.dev/v1/querybatch"
DETAIL_URL = "https://api.osv.dev/v1/vulns/"
BATCH_SIZE = 100
MAX_POSTS = 128
MAX_PAGES = 16
MAX_DETAILS = 1024
MAX_STUBS = 50_000
MAX_DETAIL_BYTES = 64 * 1024 * 1024
MAX_MATCH_BYTES = 128 * 1024 * 1024
MAX_SECONDS = 120

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,191}")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.+~-]*")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!~-]{0,255}")
_BAD_DATA = (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError)
_PER_INSTALLATION = frozenset({"vcpkg", "Julia", "Bioconductor"})


def query_key(purl):
    """Send only package identity. SwiftURL uses a canonical GitHub repository name."""
    try:
        pkg = PackageURL.from_string(purl)
        if not supported_coordinate(pkg, purl):
            return None
        ecosystem, name = package_key(pkg)
        if pkg.type == "generic":
            # Only validated public registry identities reach this branch.
            # The extension kind is encoded in the WordPress ecosystem.
            return ecosystem, name, pkg.version
        if pkg.type in {"opam", "deb", "apk"}:
            # The distribution namespaces and ecosystem-specific versions have already been checked.
            return ecosystem, name, pkg.version
        if not _VERSION.fullmatch(pkg.version):
            return None
    except _BAD_DATA:
        return None
    if len(name) > 512 or not _NAME.fullmatch(pkg.name):
        return None
    if pkg.namespace:
        if pkg.type == "npm":
            if not pkg.namespace.startswith("@") or not _NAME.fullmatch(pkg.namespace[1:]):
                return None
        elif pkg.type in {"golang", "swift"}:
            if not all(_NAME.fullmatch(part) for part in pkg.namespace.split("/")):
                return None
        elif pkg.type not in {"maven", "composer", "github"} or not _NAME.fullmatch(pkg.namespace):
            return None
    elif pkg.type in {"maven", "composer", "github"}:
        return None
    return ecosystem, name, pkg.version


def _revision(value):
    """OSV uses UTC RFC3339. Keep nanoseconds even on microsecond Python dates."""
    if not isinstance(value, str) or not _STAMP.fullmatch(value):
        return None
    try:
        datetime.fromisoformat(value[:19])
    except ValueError:
        return None
    return value[:19], value[20:-1].rstrip("0")


@dataclass
class _Reference:
    revision: tuple | None
    queries: set = field(default_factory=set)
    microsecond_stubs: bool = True

    def matches_detail(self, value):
        detail = _revision(value)
        if detail is None or self.revision is None:
            return False
        if detail == self.revision:
            return True
        # Only querybatch may omit sub-microsecond digits. Never round either timestamp.
        return (self.microsecond_stubs and len(detail[1]) > 6
                and (detail[0], detail[1][:6].rstrip("0")) == self.revision)


def _query(key, token):
    ecosystem, name, version = key
    query = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
    if token:
        query["page_token"] = token
    return query


def _page(pending, fetch):
    payload = {"queries": [_query(key, token) for key, token in pending.items()]}
    try:
        data = fetch(QUERY_URL, payload)
    except (OSError, RuntimeError, ValueError):
        return None, "osv_batch_fetch_failed"
    if (not isinstance(data, dict) or set(data) != {"results"}
            or not isinstance(data["results"], list) or len(data["results"]) != len(pending)):
        return None, "osv_batch_response_invalid"
    return data["results"], None


def _collect(keys, fetch, issues, deadline):
    references = {}
    posts, remaining = 0, MAX_STUBS
    for start in range(0, len(keys), BATCH_SIZE):
        pending = dict.fromkeys(keys[start:start + BATCH_SIZE])
        seen = defaultdict(set)
        for _ in range(MAX_PAGES):
            if not pending:
                break
            if posts >= MAX_POSTS or time.monotonic() >= deadline:
                for key in pending:
                    issues[key].add("osv_batch_request_limit")
                break
            posts += 1
            results, failure = _page(pending, fetch)
            if failure:
                for key in pending:
                    issues[key].add(failure)
                break
            follow = {}
            for key, result in zip(pending, results):
                if (not isinstance(result, dict) or set(result) - {"vulns", "next_page_token"}
                        or not isinstance(result.get("vulns", []), list)):
                    issues[key].add("osv_batch_result_invalid")
                    continue
                stubs = result.get("vulns", [])
                if len(stubs) > remaining:
                    issues[key].add("osv_batch_stub_limit")
                    stubs = stubs[:remaining]
                remaining -= len(stubs)
                for stub in stubs:
                    if (not isinstance(stub, dict) or set(stub) != {"id", "modified"}
                            or not isinstance(stub["id"], str) or not _ID.fullmatch(stub["id"])
                            or (revision := _revision(stub["modified"])) is None):
                        issues[key].add("osv_batch_reference_invalid")
                        continue
                    identifier = stub["id"]
                    if identifier not in references:
                        if len(references) >= MAX_DETAILS:
                            issues[key].add("osv_detail_count_limit")
                            continue
                        references[identifier] = _Reference(revision)
                    ref = references[identifier]
                    ref.queries.add(key)
                    # Equal instants can have different wire precision, including trailing zeros.
                    if len(stub["modified"][20:-1]) != 6:
                        ref.microsecond_stubs = False
                    if ref.revision != revision:
                        ref.revision = None  # conflicting pages or package queries
                token = result.get("next_page_token", "")
                if (not isinstance(token, str) or len(token) > 4096 or token in seen[key]
                        or (token and (not token.isascii() or not token.isprintable() or not token.strip()))):
                    issues[key].add("osv_batch_pagination_invalid")
                elif token:
                    seen[key].add(token)
                    follow[key] = token
            pending = follow
        else:
            for key in pending:
                issues[key].add("osv_batch_page_limit")
    return references


def _detail(identifier, ref, fetch):
    if ref.revision is None:
        return None, "osv_modified_mismatch"
    try:
        row = fetch(DETAIL_URL + quote(identifier, safe=""))
    except (OSError, RuntimeError, ValueError):
        return None, "osv_detail_fetch_failed"
    if row is None:
        return None, "osv_detail_missing"
    if (not isinstance(row, dict) or row.get("id") != identifier
            or "error" in row or "next_page_token" in row):
        return None, "osv_detail_invalid"
    if "withdrawn" in row:
        return None, "osv_detail_withdrawn"
    if not ref.matches_detail(row.get("modified")):
        return None, "osv_modified_mismatch"
    aliases = row.get("aliases", [])
    if not isinstance(aliases, list) or not all(isinstance(v, str) and _ID.fullmatch(v) for v in aliases):
        return None, "osv_detail_invalid"
    return row, None


def _check_affected(affected, issues):
    """Distinguish a missing range payload from unsupported local ordering."""
    for item in affected:
        if not (item.get("versions") or item.get("ranges")):
            issues.add("osv_affected_versions_missing")
        ranges = item.get("ranges", [])
        if not isinstance(ranges, list):
            issues.add("osv_detail_invalid")
            continue
        for interval in ranges:
            if (not isinstance(interval, dict) or not isinstance(interval.get("type"), str)
                    or not interval["type"] or not isinstance(interval.get("events"), list)
                    or not interval["events"]):
                issues.add("osv_detail_invalid")


def _expand(references, fetch, issues, deadline, grouped):
    records = defaultdict(list)
    remaining, match_budget = MAX_DETAIL_BYTES, MAX_MATCH_BYTES
    for identifier, ref in references.items():
        if remaining <= 0 or time.monotonic() >= deadline:
            for key in ref.queries:
                issues[key].add("osv_detail_resource_limit")
            continue
        row, failure = _detail(identifier, ref, fetch)
        if failure:
            for key in ref.queries:
                issues[key].add(failure)
            continue
        try:
            size = len(json.dumps(row, separators=(",", ":"), allow_nan=False))
            remaining -= size
            if remaining < 0:
                for key in ref.queries:
                    issues[key].add("osv_detail_resource_limit")
                continue
            index = OsvIndex([row])
        except _BAD_DATA:
            for key in ref.queries:
                issues[key].add("osv_detail_invalid")
            continue
        # A single large advisory may be shared across thousands of installed
        # versions. Bound repeated matching and expansion of its evidence too.
        for key in sorted(ref.queries):
            packages = index.by_package.get(key[:2])
            if not packages:
                issues[key].add("osv_package_mismatch")
                if key[0] in wordpress_version.ECOSYSTEMS.values():
                    # Preserve a reverse scope warning for an ambiguous slug or
                    # a PURL pointing at the opposite kind. No rows can match.
                    issues[key].update(index.lookup(grouped[key][0])[1])
                continue
            cost = size * (len(grouped[key]) if key[0] in _PER_INSTALLATION else 1)
            if cost > match_budget:
                issues[key].add("osv_detail_expansion_limit")
                continue
            match_budget -= cost
            for _, affected in packages:
                _check_affected(affected, issues[key])
            records[key].append(row)
    return records


def _match(purl, records, issues):
    if not records:
        return [], sorted(issues)
    try:
        findings, gaps = OsvIndex(records).lookup(purl, server_matched=True)
    except _BAD_DATA:
        # A bad affected-version payload must not discard other verified IDs.
        valid = []
        for row in records:
            try:
                OsvIndex([row]).lookup(purl, server_matched=True)
                valid.append(row)
            except _BAD_DATA:
                continue
        issues.add("osv_detail_invalid")
        if not valid or len(valid) == len(records):
            return [], sorted(issues)
        findings, gaps = OsvIndex(valid).lookup(purl, server_matched=True)
    return findings, sorted(issues.union(gaps))


def batch_lookup(purls, *, fetch):
    """Map original PURLs to (findings, issues), preserving partial evidence."""
    deadline = time.monotonic() + MAX_SECONDS
    grouped, output, issues = defaultdict(list), {}, defaultdict(set)
    for purl in dict.fromkeys(purls):
        key = query_key(purl)
        if key is None:
            output[purl] = [], ["osv_unsupported_package"]
        else:
            grouped[key].append(purl)
    references = _collect(list(grouped), fetch, issues, deadline)
    records = _expand(references, fetch, issues, deadline, grouped)
    for key, originals in grouped.items():
        if key[0] in _PER_INSTALLATION:
            # One upstream query can cover several differently affected installations.
            for purl in originals:
                output[purl] = _match(purl, records[key], set(issues[key]))
            continue
        findings, gaps = _match(originals[0], records[key], issues[key])
        for purl in originals:
            output[purl] = [{**row, "purl": purl} for row in findings], list(gaps)
    return output
