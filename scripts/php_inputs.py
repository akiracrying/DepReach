"""Bind reviewed PHP classes to production Composer versions and PSR-4 declarations."""
from collections import defaultdict
import re

from packageurl import PackageURL

from scripts import composer_graph
from scripts.build_calls import require
from scripts.review_catalog import _ID, _SHA, _exact, _text


_MAX_FILES = 256
_MAX_FILE = 1 << 20
_MAX_TOTAL = 8 << 20
_MAX_TARGETS = 4096
_MAX_PREFIXES = 8192
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,127}")
_DIRECTORY = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}")


def _class(name):
    require(_text(name, 512) and all(_IDENTIFIER.fullmatch(part) for part in name.split("\\")))


def _owner(symbol):
    require(_text(symbol, 512))
    name, _, method = symbol.partition("::")
    _class(name)
    require(_IDENTIFIER.fullmatch(method))
    return name


def _autoload(owner, row, prefixes):
    # A files or classmap loader can supply a class before PSR-4 runs.
    autoload = row.get("autoload", {})
    require(isinstance(autoload, dict) and autoload.keys() <= {"psr-4"})
    mapping = autoload.get("psr-4", {})
    require(isinstance(mapping, dict) and len(mapping) <= _MAX_PREFIXES - len(prefixes))
    for prefix, directory in mapping.items():
        require(prefix.endswith("\\") and prefix not in prefixes)
        _class(prefix[:-1])
        require(_text(directory, 512))
        base = directory.removesuffix("/")
        require(all(_DIRECTORY.fullmatch(part) and not part.endswith(".") for part in base.split("/")))
        prefixes[prefix] = (owner, base)


def _production(manifest, lock):
    # Validate the full constraint graph and origin pairs before using any
    # package identity. A lock occurrence alone cannot establish production use.
    composer_graph.roots(manifest, lock, include_dev=False)
    prefixes, references = {}, {"root": None}
    _autoload("root", composer_graph._parse(manifest), prefixes)
    for row in lock["packages"]:
        vendor, name = row["name"].lower().split("/")
        purl = PackageURL(type="composer", namespace=vendor, name=name,
                          version=row["version"].removeprefix("v")).to_string()
        _autoload(purl, row, prefixes)
        if "source" in row:
            references[purl] = row["source"]["reference"]

    # A second prefix might redirect a reviewed class to an unsubmitted
    # package. Reject nested prefixes and case-only collisions, too.
    ordered = sorted(prefix.lower() for prefix in prefixes)
    require(all(not right.startswith(left) for left, right in zip(ordered, ordered[1:])))
    return prefixes, references


def _file_path(name, purl, prefixes):
    parts = name.split("\\")
    for end in range(1, len(parts)):
        prefix = "\\".join(parts[:end]) + "\\"
        if prefix in prefixes:
            owner, base = prefixes[prefix]
            require(purl == owner)
            return base + "/" + "/".join(parts[end:]) + ".php"
    raise ValueError("Missing reviewed PSR-4 mapping")


def _targets(items, files):
    require(isinstance(items, list) and 1 <= len(items) <= _MAX_TARGETS)
    result = defaultdict(list)
    seen = set()
    for item in items:
        require(_exact(item, {"purl", "advisory", "symbol"}))
        purl, advisory, symbol = item["purl"], item["advisory"], item["symbol"]
        owner = _owner(symbol)
        require(owner in files and purl == files[owner]["purl"] and purl != "root"
                and _text(advisory, 192, _ID))
        key = purl, advisory, symbol.lower()
        require(key not in seen)
        seen.add(key)
        result[purl, advisory].append(symbol)
    return dict(result)


def load(inputs, path, catalog, sources):
    """Read only fixed inventory names, the review and external content addresses."""
    require(path.name == "composer.lock")
    lock, lock_digest = inputs.document(path, inventory=True)
    manifest, manifest_digest = inputs.capture(path.with_name("composer.json"), 1 << 20, inventory=True)
    doc, digest = inputs.document(catalog, 1 << 20)
    require(_exact(doc, {"schema", "lock_sha256", "manifest_sha256", "entry", "files", "targets"})
            and type(doc["schema"]) is int and doc["schema"] == 1
            and doc["lock_sha256"] == lock_digest and doc["manifest_sha256"] == manifest_digest
            and isinstance(doc["files"], list) and 2 <= len(doc["files"]) <= _MAX_FILES)
    prefixes, references = _production(manifest, lock)
    files, selected = {}, {}
    classes, paths = set(), set()
    remaining = _MAX_TOTAL
    for item in doc["files"]:
        require(_exact(item, {"purl", "class", "path", "sha256", "reference"}))
        purl, name, sha = item["purl"], item["class"], item["sha256"]
        _class(name)
        require(_text(purl, 512) and purl in references and item["reference"] == references[purl]
                and _text(sha, 64, _SHA) and name.lower() not in classes)
        expected = _file_path(name, purl, prefixes)
        require(item["path"] == expected and (purl, expected.lower()) not in paths)
        classes.add(name.lower())
        paths.add((purl, expected.lower()))
        raw, actual = inputs.capture(sources / (sha + ".php"), min(remaining, _MAX_FILE))
        require(actual == sha and raw and b"\x00" not in raw)
        raw.decode("utf-8")
        remaining -= len(raw)
        files[name] = {"purl": purl, "sha256": sha, "source": raw}
        if purl != "root":
            selected[purl] = references[purl]
    entry_class = _owner(doc["entry"])
    require(entry_class in files and files[entry_class]["purl"] == "root")
    targets = _targets(doc["targets"], files)
    inputs.confirm()
    return {"files": files, "entry": doc["entry"], "targets": targets,
            "review_sha256": digest, "lock_sha256": lock_digest, "manifest_sha256": manifest_digest,
            "references": selected}
