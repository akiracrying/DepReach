"""Verify one public Dart Pub patch and preserve all other lockfile bytes."""
import hashlib
import re

import yaml

from scripts import pub_lock, pub_packages, pub_resolver


_SHA = re.compile(r"[a-f0-9]{64}")
_NUMERIC = re.compile(r"[0-9]+(?:e[0-9]+)?")
_MAX_PACKAGES = 128
_MAX_EDGES = 1024
_LOCK = "pub_invalid_lock"
_GRAPH = "pub_graph_changed"


def _check(condition, reason):
    if not condition:
        raise ValueError(reason)


def validate_graph(graph, versions):
    """Check all saved constraints and require the complete closure of the approved roots."""
    _check(type(versions) is dict and 0 < len(versions) <= _MAX_PACKAGES
           and all(pub_packages.valid_name(name) and pub_packages.valid_version(version)
                   for name, version in versions.items()), _GRAPH)
    _check(type(graph) is dict and graph.keys() == {"roots", "packages"}
           and type(graph["packages"]) is dict and graph["packages"].keys() == versions.keys(), _GRAPH)
    roots, children = graph["roots"], graph["packages"]
    remaining = _MAX_EDGES
    for edges in (roots, *children.values()):
        _check(type(edges) is dict and len(edges) <= remaining and edges.keys() <= versions.keys(), _GRAPH)
        remaining -= len(edges)
        for name, requirement in edges.items():
            _check(type(requirement) is str and pub_packages.satisfies(versions[name], requirement),
                   "pub_parent_constraint")

    active, visited = set(), set()

    def visit(name):
        _check(name not in active, _GRAPH)
        if name not in visited:
            active.add(name)
            for child in children[name]:
                visit(child)
            active.remove(name)
            visited.add(name)

    for name in roots:
        visit(name)
    _check(visited == versions.keys(), _GRAPH)


class _PatchLoader(pub_packages.PubLoader):
    def compose_node(self, parent, index):
        # A complete block lock has 16 nodes per release and seven for the envelope.
        _check(self.depth <= 4 and self.node_count < 16 * _MAX_PACKAGES + 7, _LOCK)
        return super().compose_node(parent, index)


def _lock(text):
    """Locate only literal scalars in the block maps of a Pub lock, including quoted values."""
    spans = {}

    def scalar(node):
        _check(isinstance(node, yaml.ScalarNode) and node.style in (None, "'", '"'), _LOCK)
        quote = node.style or ""
        start, end = node.start_mark.index, node.end_mark.index
        _check(text[start:end] == quote + node.value + quote and node.value.isascii(), _LOCK)
        return node.value

    def mapping(node, path):
        _check(len(path) <= 3 and isinstance(node, yaml.MappingNode) and not node.flow_style, _LOCK)
        for key_node, value_node in node.value:
            key = scalar(key_node)
            entry = (*path, key)
            if isinstance(value_node, yaml.MappingNode):
                mapping(value_node, entry)
            else:
                value = scalar(value_node)
                # Numeric scalars can receive a different implicit type in Dart.
                _check(value_node.style or not _NUMERIC.fullmatch(value), _LOCK)
                spans[entry] = (value_node.start_mark.index, value_node.end_mark.index, value_node.style)

    try:
        loader = _PatchLoader(text)
        try:
            document = loader.get_single_node()
            mapping(document, ())
            data = loader.construct_document(document)
        finally:
            loader.dispose()
    except (ValueError, yaml.YAMLError, RecursionError, OverflowError):
        raise ValueError(_LOCK) from None
    _check(data.keys() == {"packages", "sdks"} and type(data["sdks"]) is dict
           and data["sdks"].keys() == {"dart"} and type(data["packages"]) is dict
           and 0 < len(data["packages"]) <= _MAX_PACKAGES, _LOCK)
    return data, spans


def _selection(lock, root, digests):
    versions = {}
    for name, row in lock["packages"].items():
        _check(pub_packages.valid_name(name) and name != root["name"] and type(row) is dict
               and row.keys() == {"version", "dependency", "source", "description"}
               and pub_packages.valid_version(row["version"]) and row["source"] == "hosted", _LOCK)
        role = "direct main" if name in root["dependencies"] else "transitive"
        _check(row["dependency"] == role, "pub_manifest_mismatch")
        versions[name] = row["version"]
        desc = row["description"]
        _check(type(desc) is dict and desc.keys() == {"name", "url", "sha256"}
               and desc["name"] == name and desc["url"] == "https://pub.dev"
               and type(desc["sha256"]) is str and _SHA.fullmatch(desc["sha256"]), _LOCK)
        _check(digests.get((name, row["version"])) == desc["sha256"], "pub_checksum_mismatch")
    return versions


def _record(feed, digests, name, version):
    row = feed.lookup(name, version)
    _check(type(row) is dict and row.keys() == {"name", "version", "sdk", "dependencies", "sha256"}
           and row["name"] == name and row["version"] == version
           and type(row["sha256"]) is str and _SHA.fullmatch(row["sha256"])
           and row["sha256"] == digests.get((name, version)), "pub_release_mismatch")
    return row


def _replace(text, spans, lock, name, version, candidate):
    edits = [(spans["packages", name, "version"], version),
             (spans["packages", name, "description", "sha256"], candidate)]
    for (start, end, quote), value in sorted(edits, reverse=True):
        if not quote:
            quote = '"' if _NUMERIC.fullmatch(value) else ""
        text = text[:start] + quote + value + quote + text[end:]
    lock["packages"][name]["version"] = version
    lock["packages"][name]["description"]["sha256"] = candidate
    _check(pub_lock._parse(text) == lock, _LOCK)
    return text.encode("utf-8")


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _prepare(manifest, raw, name, current, version, feed, dart):
    _check(pub_packages.valid_name(name), "pub_release_mismatch")
    _check(pub_packages.valid_version(current) and pub_packages.valid_version(version), "pub_not_patch_upgrade")
    old, new = current.rsplit(".", 1), version.rsplit(".", 1)
    _check(old[0] == new[0] and int(old[1]) < int(new[1]), "pub_not_patch_upgrade")
    root = pub_packages.parse_manifest(manifest, root=True)
    _check(type(raw) is bytes and 0 < len(raw) <= 1 << 20, _LOCK)
    text = raw.decode("utf-8")
    lock, spans = _lock(text)
    digests = feed.digests
    versions = _selection(lock, root, digests)
    _check(versions.get(name) == current, "pub_release_mismatch")
    records = {key: _record(feed, digests, key, value) for key, value in versions.items()}
    graph = {"roots": root["dependencies"], "packages": {k: v["dependencies"] for k, v in records.items()}}
    validate_graph(graph, versions)
    validate_graph(graph, {**versions, name: version})
    before, after = records[name], _record(feed, digests, name, version)
    _check(before["dependencies"] == after["dependencies"] and before["sdk"] == after["sdk"],
           "pub_requirements_changed")
    _check(before["sha256"] != after["sha256"], "pub_release_mismatch")
    updated = _replace(text, spans, lock, name, version, after["sha256"])

    baseline = list(records.values())
    sdk = lock["sdks"]["dart"]
    _check(sdk == pub_resolver.sdk_constraint(root, baseline), "pub_sdk_mismatch")
    runtime = pub_resolver.verify(dart, root, baseline)
    _check(pub_packages.valid_version(runtime) and pub_packages.satisfies(runtime, sdk)
           and all(pub_packages.satisfies(runtime, p["sdk"]) for p in (root, *baseline)), "pub_sdk_mismatch")
    proposed = list({**records, name: after}.values())
    _check(pub_resolver.verify(dart, root, proposed) == runtime, "pub_resolver_changed")
    feed.confirm()
    return updated, {
        "strategy": "pub_locked_patch", "pub_graph": graph, "dart_version": runtime,
        "sdk_constraint": sdk,
        "incoming_requirements": sum(name in deps for deps in (graph["roots"], *graph["packages"].values())),
        "packages_checked": len(records), "before_sha256": _digest(raw), "after_sha256": _digest(updated),
        "project_sha256": _digest(manifest), "manifest_sha256": feed.info["sha256"],
        "previous_archive_sha256": before["sha256"], "candidate_archive_sha256": after["sha256"],
    }


def prepare(manifest, raw, name, current, version, *, feed, dart):
    """Propose new lock bytes only if both isolated selections match the protected feed."""
    try:
        return _prepare(manifest, raw, name, current, version, feed, dart)
    except (ValueError, KeyError, TypeError, IndexError, OSError, RuntimeError, OverflowError) as exc:
        if isinstance(exc, ValueError) and re.fullmatch("pub_[a-z_]{1,60}", str(exc)):
            raise
        raise ValueError("pub_invalid_inputs") from None
