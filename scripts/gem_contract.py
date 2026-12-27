"""Verify a single pure-Ruby patch without evaluating a Gemfile or gemspec."""
import hashlib
import re

from scripts import gem_resolver, ruby_inputs
from scripts.gem_resolver import Rejected, check, requirement


_SOURCE = re.compile(r"""source +(['"])https://rubygems\.org/?\1""")
_DECLARATION = re.compile(rf"""gem +(['"])({ruby_inputs._NAME})\1(.*)""")
_ARGUMENT = re.compile(r""" *, *(['"])([^'"]+)\1""")
_SHA = re.compile(r"[0-9a-f]{64}")
_LIMIT = 1 << 20


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _manifest(raw):
    """Recognize only a source and literal root requirements, one call per line."""
    code = "gem_unsupported_manifest"
    check(type(raw) is bytes and 0 < len(raw) <= _LIMIT and raw.count(b"\n") <= 4096, code)
    lines = []
    for line in raw.decode("ascii").replace("\r\n", "\n").split("\n"):
        check(len(line) <= 1024 and line.isprintable(), code)
        if line.strip():
            lines.append(line.strip())
    check(2 <= len(lines) <= gem_resolver._MAX_PACKAGES + 1 and _SOURCE.fullmatch(lines[0]), code)
    roots = {}
    for line in lines[1:]:
        declaration = _DECLARATION.fullmatch(line)
        check(declaration and declaration[2] not in roots, code)
        rest, terms = declaration[3], []
        while rest:
            argument = _ARGUMENT.match(rest)
            check(argument and "," not in argument[2], code)
            terms.append(argument[2])
            rest = rest[argument.end():]
        roots[declaration[2]] = requirement(", ".join(terms) or ">= 0")
    return roots


def _link(value):
    item = ruby_inputs._DEPENDENCY.fullmatch(value)
    check(item, "gem_invalid_lock")
    return item[1], requirement(item[2] or ">= 0")


def _selection(raw, roots, digests):
    code = "gem_invalid_lock"
    check(type(raw) is bytes and 0 < len(raw) <= _LIMIT and raw.isascii(), code)
    ruby_inputs._locked(raw)
    sections = ruby_inputs._sections(raw)
    # No alternative sources, platform variants or additional Ruby directives.
    fields = ["GEM", "PLATFORMS", "DEPENDENCIES", "CHECKSUMS"]
    check(list(sections) in (fields, fields + ["BUNDLED WITH"]), code)
    if "BUNDLED WITH" in sections:
        bundler = sections["BUNDLED WITH"][0].strip()
        check(gem_resolver._RELEASE.fullmatch(bundler) and ruby_inputs._numeric(bundler) >= (2, 5, 0), code)
    check(dict(_link(line[2:]) for line in sections["DEPENDENCIES"]) == roots, "gem_manifest_mismatch")
    versions, graph = {}, {}
    for line in sections["GEM"][2:]:
        if spec := ruby_inputs._SPEC.fullmatch(line):
            parent, version = spec.groups()
            check(gem_resolver._RELEASE.fullmatch(version), code)
            versions[parent] = version
            graph[parent] = {}
        else:
            child, constraint = _link(line[6:])
            graph[parent][child] = constraint
    check(len(versions) <= gem_resolver._MAX_PACKAGES, code)
    for line in sections["CHECKSUMS"]:
        item = ruby_inputs._CHECKSUM.fullmatch(line)
        check(digests.get((item[1], item[2])) == line[-64:], "gem_checksum_mismatch")
    return versions, graph


def _record(feed, name, version, requirements):
    row = feed.lookup(name, version)
    check(type(row) is dict and row.keys() == {"name", "version", "require", "ruby", "rubygems"}
          and row["name"] == name and row["version"] == version, "gem_release_mismatch")
    check(type(row["require"]) is dict and row["require"].keys() == requirements.keys()
          and all(requirement(row["require"][key]) == value for key, value in requirements.items()),
          "gem_requirements_changed")
    return {**row, "require": requirements}


def _replace(raw, name, current, version, previous, candidate):
    old, new = f"{name} ({current})", f"{name} ({version})"
    edits = {f"    {old}".encode(): f"    {new}".encode(),
             f"  {old} sha256={previous}".encode(): f"  {new} sha256={candidate}".encode()}
    lines = raw.splitlines(keepends=True)
    for index, line in enumerate(lines):
        key = line.rstrip(b"\r\n")
        if key in edits:
            lines[index] = edits.pop(key) + line[len(key):]
    check(not edits, "gem_invalid_lock")
    return b"".join(lines)


def _prepare(manifest, raw, name, current, version, feed, ruby):
    check(type(name) is str and re.fullmatch(ruby_inputs._NAME, name), "gem_release_mismatch")
    check(all(type(v) is str and gem_resolver._RELEASE.fullmatch(v) for v in (current, version)),
          "gem_not_patch_upgrade")
    before, after = ruby_inputs._numeric(current), ruby_inputs._numeric(version)
    check(before[:2] == after[:2] and before < after, "gem_not_patch_upgrade")
    roots = _manifest(manifest)
    digests = feed.digests
    versions, graph = _selection(raw, roots, digests)
    check(versions.get(name) == current, "gem_release_mismatch")
    incoming = [deps[name] for deps in (roots, *graph.values()) if name in deps]
    try:
        for spec in incoming:
            ruby_inputs._matches(version, spec)
    except ValueError:
        raise Rejected("gem_parent_constraint") from None
    records = {key: _record(feed, key, value, graph[key]) for key, value in versions.items()}
    changed = {**records, name: _record(feed, name, version, graph[name])}
    previous, candidate = digests[name, current], digests[name, version]
    check(previous != candidate and _SHA.fullmatch(candidate), "gem_release_mismatch")
    updated = _replace(raw, name, current, version, previous, candidate)
    check(_selection(updated, roots, digests) == ({**versions, name: version}, graph), "gem_graph_changed")

    runtime = gem_resolver.verify(ruby, roots, list(records.values()))
    check(gem_resolver.verify(ruby, roots, list(changed.values())) == runtime, "gem_resolver_changed")
    feed.confirm()
    return updated, {
        "strategy": "bundler_locked_patch", "incoming_requirements": len(incoming),
        "packages_checked": len(records), "before_sha256": digest(raw), "after_sha256": digest(updated),
        "project_sha256": digest(manifest), "manifest_sha256": feed.info["sha256"],
        "previous_archive_sha256": previous, "candidate_archive_sha256": candidate,
        "ruby_version": runtime[0], "rubygems_version": runtime[1],
    }


def prepare(manifest, raw, name, current, version, *, feed, ruby):
    """Return edited lock bytes and evidence only after both native selections agree."""
    try:
        return _prepare(manifest, raw, name, current, version, feed, ruby)
    except Rejected:
        raise
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        if isinstance(exc, ValueError) and str(exc) in {"gem_package_missing", "gem_feed_changed"}:
            raise Rejected(str(exc)) from None
        raise Rejected("gem_invalid_inputs") from None
