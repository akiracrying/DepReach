"""Data providers for one CI run. A failed lookup is never a negative result."""
import hashlib
import json
import re
import time
from collections import OrderedDict
from contextlib import ExitStack
from urllib.parse import quote

import requests
from packageurl import PackageURL
from packaging.utils import canonicalize_name

from scripts.osv import OsvIndex, package_key, supported_coordinate

MAX_BYTES = 16 * 1024 * 1024


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _document(path):
    from scripts.discovery import check_path
    check_path(path.absolute())
    if not path.is_file() or path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("Expected a bounded JSON snapshot")
    data = path.read_bytes()
    return json.loads(data, object_pairs_hook=_unique), hashlib.sha256(data).hexdigest()


def _request_json(session, url, payload):
    session.trust_env = False
    session.cookies.clear()
    with session.request("GET" if payload is None else "POST", url, json=payload,
                         stream=True, allow_redirects=False, timeout=(5, 15)) as response:
        if response.status_code == 404 and payload is None:
            return None
        if response.status_code != 200:
            raise RuntimeError(f"Data provider HTTP {response.status_code}")
        body = bytearray()
        for chunk in response.iter_content(chunk_size=65536):
            body.extend(chunk)
            if len(body) > MAX_BYTES:
                raise ValueError("Response too large")
        data = json.loads(body, object_pairs_hook=_unique)
        if not isinstance(data, dict):
            raise ValueError("Expected provider JSON object")
        return data


def _fetch_json(url, payload=None):
    """Fixed endpoints only. Do not send ambient credentials or follow redirects."""
    with requests.Session() as session:
        if url.startswith("https://pypi.org/simple/"):
            session.headers["Accept"] = "application/vnd.pypi.simple.v1+json"
        return _request_json(session, url, payload)


_DEFAULT_FETCH = _fetch_json


def _prefetch_osv(pending):
    from scripts import osv_batch

    # An injected transport owns its own lifetime and keeps the two-argument API.
    if _fetch_json is not _DEFAULT_FETCH:
        return osv_batch.batch_lookup(pending, fetch=_fetch_json)

    # Open only on the first permitted request, inside the existing batch deadline.
    with ExitStack() as stack:
        session = None

        def fetch(url, payload=None):
            nonlocal session
            valid = url.startswith(osv_batch.DETAIL_URL) if payload is None else url == osv_batch.QUERY_URL
            if not valid:
                raise ValueError("Invalid OSV batch endpoint")
            if session is None:
                session = stack.enter_context(requests.Session())
                stack.callback(session.cookies.clear)
            return _request_json(session, url, payload)

        return osv_batch.batch_lookup(pending, fetch=fetch)


def _osv_query(purl):
    from scripts.osv_batch import query_key
    key = query_key(purl)
    if key is None:
        return [], ["osv_unsupported_package"]
    ecosystem, name, version = key
    # SwiftURL uses the canonical GitHub name. Never pass raw lockfile URLs.
    query = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
    records = []
    for _ in range(16):
        data = _fetch_json("https://api.osv.dev/v1/query", query)
        if set(data) - {"vulns", "next_page_token"} or not isinstance(data.get("vulns", []), list):
            raise ValueError("Invalid OSV response")
        records.extend(data.get("vulns", []))
        token = data.get("next_page_token", "")
        if not isinstance(token, str):
            raise ValueError("Invalid OSV pagination")
        if not token:
            break
        query = {**query, "page_token": token}
    else:
        raise RuntimeError("OSV page limit")
    index = OsvIndex(records)
    findings, issues = index.lookup(purl, server_matched=True) if index.by_package else ([], [])
    if index.withdrawn:
        issues = sorted(set(issues) | {"osv_detail_withdrawn"})
    return findings, issues


class Advisories:
    """Cache per scan so that fix checks see the same data as the initial lookup."""
    def __init__(self, source="vdb", *, snapshot=None, offline=False):
        self._cache = {}
        self.index = None
        if snapshot is not None:
            data, digest = _document(snapshot)
            if isinstance(data, dict):
                if data.get("next_page_token", "") != "" or "error" in data:
                    raise ValueError("Incomplete OSV snapshot")
                data = data["vulns"] if "vulns" in data else [data]
            self.index = OsvIndex(data)
            self.info = {"source": "osv", "mode": "snapshot", "sha256": digest,
                         "records": len(data), "withdrawn": self.index.withdrawn}
        elif source == "osv":
            if offline:
                raise ValueError("Using OSV offline requires a snapshot")
            self.info = {"source": "osv", "mode": "network"}
        elif source == "vdb":
            from scripts.composition_analysis import ensure_vdb_available
            from scripts.update_db import snapshot_time, update_vdb
            update = "skipped" if offline else update_vdb(silent=True)
            ensure_vdb_available()
            self.info = {"source": "vdb", "mode": "local", "update": update,
                         "snapshot_time": snapshot_time()}
        else:
            raise ValueError("Unknown provider")

    def prefetch(self, purls):
        if self.info["mode"] != "network":
            return
        pending = sorted(set(purls) - self._cache.keys())
        if len(pending) > 1:
            if len(pending) + len(self._cache) > 50000:
                raise ValueError("Advisory query limit exceeded")
            self._cache.update(_prefetch_osv(pending))

    def lookup(self, purl):
        if purl not in self._cache:
            if len(self._cache) >= 50000:
                raise ValueError("Advisory query limit exceeded")
            self._cache[purl] = self._lookup(purl)
        return self._cache[purl]

    def _lookup(self, purl):
        if self.index is not None:
            return self.index.lookup(purl)
        if self.info["source"] == "osv":
            return _osv_query(purl)
        from scripts.composition_analysis import _process_one_component
        pkg = PackageURL.from_string(purl)
        if (pkg.type in ("vcpkg", "cran", "julia", "hackage", "opam", "github", "generic", "deb", "apk")
                or not supported_coordinate(pkg, purl)):
            return [], ["vdb_unsupported_package"]
        rows = _process_one_component({"purl": purl, "name": package_key(pkg)[1]})
        return [{**row, "source": "vdb"} for row in rows], []

    def checked(self, purl):
        rows, issues = self.lookup(purl)
        if issues or self.info.get("update") == "failed":
            raise ValueError("Incomplete candidate search")
        return rows


class CandidateSearch:
    """Reserve a bounded metadata window shared by both registries for this scan."""
    def __init__(self):
        self.started = None
        self.calls = 0
        self.index = {}
        self.remaining_bytes = 64 * 1024 * 1024

    def _reserve(self):
        now = time.monotonic()
        if self.started is None:
            self.started = now
        if self.calls >= 64 or self.remaining_bytes <= 0 or now - self.started >= 120:
            raise RuntimeError("Alternative search limit")
        self.calls += 1

    def _bounded(self, data):
        self.remaining_bytes -= len(json.dumps(data, separators=(",", ":"), allow_nan=False).encode())
        if self.remaining_bytes < 0:
            raise RuntimeError("Alternative search byte limit")
        return data

    def collect(self, registry, build_records, data, plan):
        started = self.calls
        stats_usage = {"cache_hits": 0}

        def fetch(url):
            if registry.info["source"] == "pypi":
                valid = re.fullmatch(r"https://pypi\.org/simple/[a-z0-9][a-z0-9-]*/", url)
            else:
                valid = re.fullmatch(r"https://registry\.npmjs\.org/(?:@[a-z0-9][a-z0-9._-]*%2F)?[a-z0-9][a-z0-9._-]*", url)
            if not valid:
                raise ValueError("Invalid registry endpoint")
            if url not in self.index:
                self._reserve()
                self.index[url] = self._bounded(_fetch_json(url))
            else:
                stats_usage["cache_hits"] += 1
            return self.index[url]

        def metadata(name, version):
            previous = self.calls
            result = registry.lookup(name, version, search=self)
            if self.calls == previous:
                stats_usage["cache_hits"] += 1
            return result

        if registry.info["mode"] != "network":
            raise ValueError("Explicit registry access required")
        records, stats = build_records(data, plan, fetch=fetch, lookup_release=metadata)
        stats.update(stats_usage, network_requests=self.calls - started)
        if records:
            encoded = json.dumps(records, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            stats["records_sha256"] = hashlib.sha256(encoded).hexdigest()
        return records, stats


class _ReleaseCache:
    """Reserve alternative-search budget only on a new registry lookup."""
    def __init__(self):
        self._records = OrderedDict()
        self._graph_limits = CandidateSearch()

    def graph_lookup(self, name, version):
        if self.info["mode"] == "network":
            return self.lookup(name, version, search=self._graph_limits)
        return self.lookup(name, version)

    def cached(self, name, version):
        """Only reuse the records already checked while validating the proposed graph."""
        return self._records.get((name, version))

    def lookup(self, name, version, *, search=None):
        key = name, version
        if key in self._records:
            self._records.move_to_end(key)
            return self._records[key]
        if search is not None:
            search._reserve()
        record = self._lookup(name, version)
        if search is not None:
            search._bounded(record)
        self._records[key] = record
        if len(self._records) > 10_000:
            self._records.popitem(last=False)
        return record


class Releases(_ReleaseCache):
    def __init__(self, *, snapshot=None, network=False):
        super().__init__()
        self.data = {}
        self.info = {"source": "pypi", "mode": "network" if network else "disabled"}
        if snapshot is not None:
            rows, digest = _document(snapshot)
            if isinstance(rows, dict):
                rows = [rows]
            if not isinstance(rows, list):
                raise ValueError("Expected a list of release documents")
            for row in rows:
                info = row.get("info") if isinstance(row, dict) else None
                if (not isinstance(info, dict) or not isinstance(info.get("name"), str)
                        or not isinstance(info.get("version"), str) or not info["version"]):
                    raise ValueError("Invalid release metadata")
                key = canonicalize_name(info["name"], validate=True), info["version"]
                if key in self.data:
                    raise ValueError("Duplicate release in snapshot")
                self.data[key] = row
            self.info.update(mode="snapshot", sha256=digest, records=len(rows))

    def _lookup(self, name, version):
        name = canonicalize_name(name, validate=True)
        if self.info["mode"] == "network":
            if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
                raise ValueError("Expected a plain release")
            return _fetch_json(f"https://pypi.org/pypi/{name}/{version}/json")
        return self.data.get((name, version))


class NpmReleases(_ReleaseCache):
    """Version metadata for registry.npmjs.org only, never fetch a tarball URL."""
    def __init__(self, *, snapshot=None, network=False):
        super().__init__()
        self.data = {}
        self.info = {"source": "npm", "mode": "network" if network else "disabled"}
        if snapshot is not None:
            rows, digest = _document(snapshot)
            if isinstance(rows, dict):
                rows = [rows]
            if not isinstance(rows, list):
                raise ValueError("Expected npm release metadata")
            for row in rows:
                if (not isinstance(row, dict) or not isinstance(row.get("name"), str)
                        or not isinstance(row.get("version"), str) or not row["version"]):
                    raise ValueError("Invalid npm metadata")
                key = row["name"], row["version"]
                if key in self.data:
                    raise ValueError("Duplicate npm release")
                self.data[key] = row
            self.info.update(mode="snapshot", sha256=digest, records=len(rows))

    def _lookup(self, name, version):
        if self.info["mode"] == "network":
            if (not re.fullmatch(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", name)
                    or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)):
                raise ValueError("Expected npm release identity")
            return _fetch_json(f"https://registry.npmjs.org/{quote(name, safe='@')}/{version}")
        return self.data.get((name, version))
