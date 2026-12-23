"""Compare declarations for selected pnpm v9 releases, independent of peer contexts.

The private capture contains normalized digests, never URLs, SRI strings or
snapshot keys. Neither the effective registry nor archive contents are known.
"""
import hashlib
import re

from packageurl import PackageURL

from scripts import npm_supply


_LIMIT = npm_supply._MAX_INSTANCES
_SHA = re.compile(r"[0-9a-f]{64}")
_IMPLICIT = hashlib.sha256(b"pnpm-v9:implicit-registry").hexdigest()
_GAPS = frozenset({
    "pnpm_inventory_incomplete", "pnpm_source_unmodeled", "pnpm_package_metadata_missing",
    "npm_identity_invalid", "npm_inventory_invalid", "npm_supply_limit", "npm_integrity_invalid",
    "npm_integrity_missing", "npm_strong_integrity_missing",
})


class _Declarations:
    """Observe trusted registry identities only after the inventory has accepted them."""

    def __init__(self):
        self.keys = set()
        self.rows = {}
        self.gaps = set()

    def observe(self, name, version, purl, resolution):
        # A package descriptor can back many snapshots with different peers.
        key = name, version
        if key in self.keys or len(self.keys) > _LIMIT:
            return
        self.keys.add(key)
        if len(self.keys) > _LIMIT:
            self.gaps.add("npm_supply_limit")
            self.rows.clear()
            return
        item = {"name": name, "version": version, "purl": purl}
        if purl in self.rows or not npm_supply._identity(item):
            # Distinct spellings can collapse to the same canonical PURL.
            self.rows[purl] = None
            self.gaps.add("npm_identity_invalid")
            return
        if set(resolution) - {"tarball", "integrity"}:
            # The inventory permits revision metadata. A revision cannot
            # establish a comparable registry tarball declaration.
            self.gaps.add("pnpm_source_unmodeled")
            self.rows[purl] = None
            return
        if "tarball" in resolution:
            expected = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
            if resolution["tarball"] != expected:
                self.gaps.add("pnpm_source_unmodeled")
                self.rows[purl] = None
                return
            source, tarball = npm_supply._sha("https://registry.npmjs.org"), npm_supply._sha(expected)
        else:
            # This marker distinguishes omission from an explicit npmjs URL.
            # It deliberately does not infer a host from user configuration.
            source, tarball = _IMPLICIT, npm_supply._sha("pnpm-v9:implicit-tarball:" + purl)
        self.rows[purl] = {
            "purl": purl, "source_sha256": source, "tarball_sha256": tarball,
            "integrity": npm_supply._integrity(resolution.get("integrity"), self.gaps),
        }

    def finish(self, inventory):
        self.gaps.update(_GAPS.intersection(inventory["reasons"]))
        rows = [self.rows[key] for key in sorted(self.rows) if self.rows[key] is not None]
        complete = inventory["completeness"] == "complete" and len(self.keys) == len(rows)
        if not complete:
            self.gaps.add("pnpm_inventory_incomplete")
        if not rows:
            self.gaps.add("npm_inventory_invalid")
        return {"instances": rows, "tree_complete": complete, "gaps": sorted(self.gaps)}


def _valid(row):
    if (type(row) is not dict or row.keys() != {"purl", "source_sha256", "tarball_sha256", "integrity"}
            or not _SHA.fullmatch(row["source_sha256"]) or not _SHA.fullmatch(row["tarball_sha256"])
            or type(row["purl"]) is not str or len(row["purl"]) > 512):
        return False
    package = PackageURL.from_string(row["purl"])
    name = f"{package.namespace}/{package.name}" if package.namespace else package.name
    if not npm_supply._identity({"name": name, "version": package.version, "purl": row["purl"]}):
        return False
    sri = row["integrity"]
    if type(sri) is not dict or not sri.keys() <= npm_supply._DIGEST_BYTES.keys():
        return False
    total = 0
    for algorithm, hashes in sri.items():
        if type(hashes) is not list or not hashes:
            return False
        total += len(hashes)
        size = 2 * npm_supply._DIGEST_BYTES[algorithm]
        if (total > npm_supply._MAX_TOKENS or any(len(h) != size or not re.fullmatch(r"[a-f0-9]+", h)
                                                 for h in hashes) or hashes != sorted(set(hashes))):
            return False
    return True


def capture(data) -> tuple[list[dict], list[str]]:
    """Expose the same comparison fields as npm_supply, once per selected release."""
    try:
        if (type(data) is not dict or data.keys() != {"instances", "tree_complete", "gaps"}
                or type(data["tree_complete"]) is not bool or type(data["instances"]) is not list
                or type(data["gaps"]) is not list or len(data["gaps"]) > len(_GAPS)
                or not set(data["gaps"]) <= _GAPS):
            return [], ["npm_inventory_invalid"]
        rows, gaps = {}, set(data["gaps"])
        if len(data["instances"]) > _LIMIT:
            return [], ["npm_supply_limit", "pnpm_inventory_incomplete"]
        if not data["tree_complete"]:
            gaps.add("pnpm_inventory_incomplete")
        for item in data["instances"]:
            if not _valid(item) or item["purl"] in rows:
                return [], ["npm_inventory_invalid"]
            purl = item["purl"]
            # A pnpm resolution is not an installation slot and conveys no
            # install hook information. Only the exact release can be paired.
            rows[purl] = {**item, "location": purl, "has_install_script": False}
        if not rows:
            gaps.add("npm_inventory_invalid")
        return [rows[key] for key in sorted(rows)], sorted(gaps)
    except (ValueError, KeyError, TypeError, AttributeError):
        return [], ["npm_inventory_invalid"]
