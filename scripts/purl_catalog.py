"""Exact offline observations from a protected, registry-specific advisory snapshot."""
from copy import deepcopy
import hashlib
import json
import re

from packageurl import PackageURL

from scripts.mitigations import _identifier
from scripts.osv import LEVELS
from scripts.review_catalog import _ID, _SHA, _exact, _reference, _text


REGISTRIES = {"cocoapods": "https://cdn.cocoapods.org/", "cpan": "https://www.cpan.org/",
              "luarocks": "https://luarocks.org", "github": "https://github.com"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_SUBSPEC = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
_AUTHOR = re.compile(r"[A-Z][A-Z0-9]*")
_POD_VERSION = re.compile(r"[0-9]+(?:[.-][A-Za-z0-9]+)*")
_CPAN_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?")
_ROCK_VERSION = re.compile(r"[0-9][0-9a-z]*(?:[._][0-9a-z]+)*-[1-9][0-9]*")
_MUTABLE = re.compile(r"[._-](?:x|latest|snapshot|dev|main|master|scm)(?:[._-]|$)", re.IGNORECASE)
_RECORD = {"registry", "purl", "id", "severity", "summary", "references"}
_FACTS = ("package", "installed_version", "purl", "source", "cve", "aliases", "severity", "score",
          "description", "references", "purl_evidence")
_FIELDS = {*_FACTS, "manifest", "component_refs", "dependency_paths", "reachability", "fingerprint", "risk"}
_PATH_BYTES = 16 * 1024 * 1024


def _require(ok):
    if not ok:
        raise ValueError("Invalid local PURL advisory evidence")


def coordinate(purl):
    """Validate the exact public profile. Never drop a qualifier or normalize an input to a match."""
    _require(_text(purl, 2048) and purl.isascii() and purl.startswith("pkg:"))
    try:
        pkg = PackageURL.from_string(purl)
    except (ValueError, TypeError, UnicodeError):
        raise ValueError("Invalid local package URL") from None
    _require(pkg.type in REGISTRIES and pkg.to_string() == purl and _text(pkg.name, 214, _NAME)
             and _text(pkg.version, 256) and not _MUTABLE.search(pkg.version))
    if pkg.type == "github":
        from scripts.actions_yaml import valid_repository
        # A reviewed source commit is distinct from an Actions release.
        _require(pkg.namespace and valid_repository(f"{pkg.namespace}/{pkg.name}")
                 and not pkg.qualifiers and not pkg.subpath
                 and re.fullmatch(r"[a-f0-9]{40}", pkg.version) and pkg.version != "0" * 40)
    elif pkg.type == "cocoapods":
        _require(not pkg.namespace and not pkg.qualifiers and _POD_VERSION.fullmatch(pkg.version))
        if pkg.subpath:
            _require(_text(pkg.subpath, 512) and all(_text(part, 128, _SUBSPEC)
                                                     for part in pkg.subpath.split("/")))
    elif pkg.type == "cpan":
        _require(not pkg.namespace and not pkg.subpath and _CPAN_VERSION.fullmatch(pkg.version)
                 and _exact(pkg.qualifiers, {"author"}) and _text(pkg.qualifiers["author"], 64, _AUTHOR))
    else:
        _require(not pkg.qualifiers and not pkg.subpath and _ROCK_VERSION.fullmatch(pkg.version)
                 and pkg.name == pkg.name.lower() and (not pkg.namespace or (
                     _text(pkg.namespace, 128, _NAME) and pkg.namespace == pkg.namespace.lower())))
    return pkg


def name(pkg):
    return "/".join(part for part in (pkg.namespace, pkg.name, pkg.subpath) if part)


def _finding(record):
    _require(_exact(record, _RECORD))
    pkg = coordinate(record["purl"])
    refs, identifier = record["references"], record["id"]
    _require(record["registry"] == REGISTRIES[pkg.type] and _text(identifier, 192, _ID)
             and _text(record["summary"], 1500) and record["severity"] in LEVELS
             and type(refs) is list and len(refs) <= 16 and all(_reference(url) for url in refs))
    # Keep one reproducible form for the reference set. The file digest also
    # binds the original ordering and any duplicate references in the input.
    refs = sorted(set(refs))
    raw = json.dumps(dict(record, references=refs), sort_keys=True, separators=(",", ":")).encode("ascii")
    evidence = {"registry": record["registry"], "record_sha256": hashlib.sha256(raw).hexdigest()}
    return {"package": name(pkg), "installed_version": pkg.version, "purl": record["purl"],
            "source": "purl", "cve": identifier, "aliases": [], "severity": record["severity"],
            "score": None, "description": record["summary"], "references": refs, "purl_evidence": evidence}


def validate_finding(row):
    """Verify saved source facts independently of the separate inventory and path checks."""
    _require(type(row) is dict and row.keys() >= set(_FACTS)
             and _exact(row["purl_evidence"], {"registry", "record_sha256"}))
    allowed = _FIELDS
    if row.get("manifest") == "luarocks.lock" and coordinate(row["purl"]).type == "luarocks":
        allowed = _FIELDS | {"lua_call_evidence"}
    _require(row.keys() <= allowed)
    expected = _finding({"registry": row["purl_evidence"]["registry"], "purl": row["purl"], "id": row["cve"],
                         "severity": row["severity"], "summary": row["description"], "references": row["references"]})
    _require(all(row[key] == expected[key] for key in _FACTS))


def facts(row):
    validate_finding(row)
    return {key: row[key] for key in _FACTS}


class Index:
    """A positive-only catalog. No entry means the release was not assessed."""

    def __init__(self, data, digest):
        self._remaining = _PATH_BYTES
        _require(_text(digest, 64, _SHA) and _exact(data, {"format", "schema_version", "records"})
                 and data["format"] == "depreach.purl.advisories" and type(data["schema_version"]) is int
                 and data["schema_version"] == 1 and type(data["records"]) is list and len(data["records"]) <= 10000)
        self.info = {"source": "purl", "mode": "snapshot", "sha256": digest, "records": len(data["records"])}
        self._rows = {}
        for record in data["records"]:
            row = _finding(record)
            group = self._rows.setdefault(row["purl"], {})
            # CI fingerprints compare CVE and GHSA identifiers case-insensitively.
            key = _identifier(row["cve"])
            _require(key and key not in group)
            group[key] = row

    def prefetch(self, purls):
        pass

    def paths(self, graph, refs, copies):
        """Bound aggregate path expansion across all release and record pairs."""
        result = []
        for ref in refs:
            path = graph.path(ref)
            self._remaining -= copies * len(json.dumps(path, separators=(",", ":")))
            if self._remaining < 0:
                raise ValueError("Local advisory dependency paths exceed the report budget")
            result.append(path)
        return result

    def lookup(self, purl):
        coordinate(purl)
        group = self._rows.get(purl)
        if not group:
            return [], ["purl_no_record"]
        return [deepcopy(group[key]) for key in sorted(group)], []
