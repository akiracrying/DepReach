"""A single, graph-preserving patch from an approved Composer library snapshot."""
import hashlib
import json

from scripts import composer_graph as graph, composer_resolver
from scripts.composer_packages import check_project


def _check(value, code="composer_invalid_inputs"):
    if not value:
        raise ValueError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _requirements(row, key):
    links = row.get(key, {})
    packages, platform = graph._links(links)
    _check(not platform, "composer_platform_unsupported")
    _check(packages == links, "composer_noncanonical_name")
    return packages


def _records(lock):
    selected = []
    for field, scope in (("packages", "runtime"), ("packages-dev", "dev")):
        for index, row in enumerate(lock.get(field, [])):
            name = graph._name(row["name"])
            _check(name == row["name"], "composer_noncanonical_name")
            selected.append((field, index, {"name": name, "version": row["version"].removeprefix("v"),
                                            "require": _requirements(row, "require"), "scope": scope}))
    _check(1 <= len(selected) <= 128, "composer_graph_limit")
    return selected


def _replace(raw, section, index, replacement):
    """Locate a top-level array member by decoding, never by matching untrusted text."""
    text = raw.decode("utf-8")
    decoder = json.JSONDecoder()

    def skip(i):
        while i < len(text) and text[i] in " \t\r\n":
            i += 1
        return i

    pos = skip(0) + 1
    while True:
        key, pos = decoder.raw_decode(text, skip(pos))
        pos = skip(skip(pos) + 1)
        if key == section:
            start = skip(pos + 1)
            for _ in range(index):
                _, end = decoder.raw_decode(text, start)
                start = skip(skip(end) + 1)
            _, end = decoder.raw_decode(text, start)
            if "\n" in text[start:end]:
                indent = text[text.rfind("\n", 0, start) + 1:start]
                indent = indent if not indent.strip() and len(indent) <= 32 else ""
                newline = "\r\n" if "\r\n" in text[start:end] else "\n"
                rendered = json.dumps(replacement, indent=4).replace("\n", newline + indent)
            else:
                rendered = json.dumps(replacement, separators=(",", ":"))
            return (text[:start] + rendered + text[end:]).encode("utf-8")
        _, end = decoder.raw_decode(text, pos)
        pos = skip(end) + 1


def prepare(manifest, raw, name, current, version, *, feed, php, phar):
    project, lock = graph._parse(manifest), graph._parse(raw)
    graph.roots(manifest, lock, include_dev=True)
    check_project(project, lock)
    before, after = graph._version(current), graph._version(version)
    _check(before[:2] == after[:2] and before < after, "composer_not_patch_upgrade")
    root = {key: _requirements(project, key) for key in ("require", "require-dev")}
    selected = _records(lock)
    records = [row for _, _, row in selected]
    incoming = [deps[name] for deps in [*root.values(), *(row["require"] for row in records)] if name in deps]
    _check(incoming and all(graph._satisfies(after, spec) for spec in incoming), "composer_parent_constraint")
    location = None
    for field, index, row in selected:
        package = feed.lookup(row["name"], row["version"])
        _check(package == lock[field][index], "composer_release_mismatch")
        if row["name"] == name:
            _check(row["version"] == current and location is None, "composer_release_mismatch")
            location = field, index
    _check(location, "composer_release_mismatch")
    field, index = location
    installed = lock[field][index]
    candidate = feed.lookup(name, version)
    _check(candidate["name"] == name and candidate["version"].removeprefix("v") == version
           and candidate["source"]["reference"] != installed["source"]["reference"]
           and feed.digests[name, current] != feed.digests[name, version], "composer_release_mismatch")
    _check(_requirements(candidate, "require") == _requirements(installed, "require"),
           "composer_requirements_changed")
    updated = _replace(raw, field, index, candidate)
    lock[field][index] = candidate
    _check(graph._parse(updated) == lock, "composer_graph_changed")
    graph.roots(manifest, lock, include_dev=True)
    changed = [record for _, _, record in _records(lock)]
    _check(changed == [dict(row, version=version) if row["name"] == name else row for row in records],
           "composer_graph_changed")
    # These are inert name/version/requirement projections. Neither the
    # checkout nor an archive is ever supplied to the resolver.
    composer_resolver.verify(php, phar, root, records)
    composer_resolver.verify(php, phar, root, changed)
    feed.confirm()
    return updated, {
        "strategy": "composer_locked_patch", "incoming_requirements": len(incoming),
        "packages_checked": len(records), "before_sha256": digest(raw), "after_sha256": digest(updated),
        "project_sha256": digest(manifest), "manifest_sha256": feed.info["sha256"],
        "previous_archive_sha256": feed.digests[name, current], "candidate_archive_sha256": feed.digests[name, version],
        "resolver_sha256": composer_resolver.PHAR_SHA256,
    }
