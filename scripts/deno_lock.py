"""Read Deno v5 locks without resolving imports or inferring public provenance."""
import base64
from collections import defaultdict
import hashlib
import json
import re

from packageurl import PackageURL

from scripts.go_graph import _cyclic
from scripts.npm_constraints import satisfies
from scripts.npm_inventory import VERSION
from scripts.pnpm_lock import _NAME
from scripts.polyglot import _ROOT, _invalid_constant, _unique


_LIMIT = 10_000
_LINK_LIMIT = 50_000
_FIELDS = {"version", "specifiers", "npm", "jsr", "remote", "redirects", "workspace"}
_DEPENDENCIES = ("dependencies", "optionalDependencies", "optionalPeers")
_NPM = {"integrity", *_DEPENDENCIES, "os", "cpu", "deprecated", "scripts", "bin", "tarball"}
_GAPS = {"jsr": "deno_jsr_unmodeled", "remote": "deno_remote_unmodeled",
         "redirects": "deno_redirect_unmodeled", "optional": "deno_optional_unmodeled",
         "peers": "deno_peer_context_opaque", "missing": "deno_dependency_unresolved",
         "workspace": "deno_workspace_unmodeled", "platform": "deno_platform_unverified",
         "links": "deno_links_unmodeled", "overrides": "deno_overrides_unmodeled"}
REASONS = frozenset({"deno_installation_unverified", "deno_registry_unapproved",
                     "deno_unverified_package", "deno_roots_unknown", *_GAPS.values()})


def reasons(counts):
    gaps = {"deno_installation_unverified"}
    gaps.update(reason for key, reason in _GAPS.items() if counts[key])
    if not counts["approved"]:
        gaps.add("deno_registry_unapproved")
    if counts["npm"] > counts["approved"]:
        gaps.add("deno_unverified_package")
    if counts["approved"] and not counts["roots"]:
        gaps.add("deno_roots_unknown")
    return gaps


def _check(ok):
    if not ok:
        raise ValueError("Invalid Deno lock selection")


def _text(value):
    return type(value) is str and 0 < len(value) <= 4096 and value.isprintable()


def _mapping(data):
    _check(type(data) is dict and len(data) <= _LIMIT and all(map(_text, data)))
    return data


def _strings(items):
    _check(type(items) is list and len(items) <= _LINK_LIMIT and all(map(_text, items)))
    return items


def valid_integrity(s):
    if type(s) is not str or len(s) != 95 or not s.startswith("sha512-"):
        return False
    try:
        raw = base64.b64decode(s[7:], validate=True)
    except ValueError:
        return False
    return len(raw) == 64 and base64.b64encode(raw).decode() == s[7:]


def valid_name(s):
    return type(s) is str and len(s) <= 214 and s == s.lower() and bool(_NAME.fullmatch(s))


def package(name, version):
    _check(valid_name(name) and type(version) is str and len(version) <= 256
           and VERSION.fullmatch(version) and satisfies(version, version) is True)
    namespace, _, short = name.rpartition("/")
    return PackageURL(type="npm", namespace=namespace or None, name=short, version=version)


def _split(identifier):
    # Split the first non-leading @. Peer suffixes contain more @ signs.
    pos = identifier.find("@", 1)
    if pos == -1:
        return identifier, None
    _check(pos + 1 < len(identifier))
    return identifier[:pos], identifier[pos + 1:]


def _identity(identifier):
    name, full = _split(identifier)
    _check(full)
    version, separator, suffix = full.partition("_")
    # Each underscore run marks a peer nesting level. Check the encoding
    # iteratively but keep the context opaque. It cannot supply any edges.
    level = 0
    while separator:
        rest = suffix.lstrip("_")
        depth = len(suffix) - len(rest) + 1
        _check(depth <= level + 1)
        peer, pin = _split(rest)
        _check(pin and "/" not in peer)
        peer_version, separator, suffix = pin.partition("_")
        package(peer.replace("+", "/"), peer_version)
        level = depth
    return name, version, level > 0


def _workspace(data):
    _check(type(data) is dict and data.keys() <= {
        "members", "dependencies", "packageJson", "links", "patches", "npmOverrides"})
    _check(not ("links" in data and "patches" in data))
    members = _mapping(data.get("members", {}))
    links = _mapping(data.get("links", data.get("patches", {})))
    overrides = _mapping(data.get("npmOverrides", {}))
    for member in [data, *members.values()]:
        _check(member is data or (type(member) is dict and member.keys() <= {"dependencies", "packageJson"}))
        _strings(member.get("dependencies", []))
        manifest = member.get("packageJson", {})
        _check(type(manifest) is dict and manifest.keys() <= {"dependencies", "overrides"})
        _strings(manifest.get("dependencies", []))
        if "overrides" in manifest:
            _check(member is data and "npmOverrides" not in data)
            overrides = _mapping(manifest["overrides"])
    return len(members), len(links), len(overrides)


def _parse(text):
    _check(type(text) is str and text.count("[") + text.count("{") <= 300_000 and text.count(",") <= 1_000_000)
    try:
        lock = json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_constant, parse_float=_invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid Deno lock document") from None
    _check(type(lock) is dict and lock.keys() <= _FIELDS and lock.get("version") == "5")
    specifiers = _mapping(lock.get("specifiers", {}))
    _check(all(map(_text, specifiers.values())))
    workspace, links, overrides = _workspace(lock.get("workspace", {}))
    counts = {field: len(_mapping(lock.get(field, {}))) for field in ("npm", "jsr", "remote", "redirects")}
    counts.update(approved=0, roots=0, edges=0, aliases=0, peers=0, optional=0, missing=0,
                  workspace=workspace, links=links, overrides=overrides, platform=0)
    npm = lock.get("npm", {})
    by_name = defaultdict(list)
    total = 0
    for identifier, item in npm.items():
        name, version = _split(identifier)
        _check(version and type(item) is dict and item.keys() <= _NPM)
        by_name[name].append(identifier)
        for key in ("integrity", "tarball"):
            _check(key not in item or _text(item[key]))
        for key in ("deprecated", "scripts", "bin"):
            _check(key not in item or type(item[key]) is bool)
        for key in ("os", "cpu"):
            _strings(item.get(key, []))
        counts["platform"] += bool(item.get("os") or item.get("cpu"))
        for key in _DEPENDENCIES:
            size = len(_strings(item.get(key, [])))
            total += size
            _check(total <= _LINK_LIMIT)
            if key != "dependencies":
                counts["optional"] += size
    return npm, specifiers, counts, by_name


def _approve(npm, packages):
    _check(type(packages) is list and 0 < len(packages) <= len(npm))
    selected, digests = {}, {}
    for entry in packages:
        _check(type(entry) is dict and entry.keys() == {"id", "integrity"})
        identifier, digest = entry["id"], entry["integrity"]
        _check(_text(identifier) and identifier in npm and identifier not in selected
               and valid_integrity(digest) and npm[identifier].get("integrity") == digest
               and "tarball" not in npm[identifier])
        name, version, peer = _identity(identifier)
        pkg = package(name, version)
        _check(digests.setdefault((name, version), digest) == digest)
        deno_id = hashlib.sha256(identifier.encode()).hexdigest()
        selected[identifier] = ((name, version, deno_id), pkg, peer)
    # A peer suffix selects a dependency context, not another tarball. An
    # excluded copy still contradicts a reviewed release if the bytes differ.
    for identifier, item in npm.items():
        name, full = _split(identifier)
        digest = digests.get((name, full.partition("_")[0]))
        if digest is not None:
            _check(item.get("integrity") == digest and "tarball" not in item)
    return selected


def _direct(specifiers, selected, roots):
    _check(type(roots) is list and len(roots) <= len(specifiers))
    # Deno normalizes equivalent requests (for example 1.x and ^1).
    # Check the whole lock, even when only one spelling was approved.
    by_name = defaultdict(list)
    for spec, pin in specifiers.items():
        if spec.startswith("npm:"):
            name, constraint = _split(spec[4:])
            by_name[name].append((constraint or "*", pin))
    budget = _LINK_LIMIT
    direct = {}
    for spec in roots:
        _check(_text(spec) and spec.startswith("npm:") and spec in specifiers and spec not in direct)
        name, constraint = _split(spec[4:])
        pin = specifiers[spec]
        identifier = name + "@" + pin
        _check(identifier in selected)
        version = selected[identifier][1].version
        _check(satisfies(version, constraint or "*") is True)
        budget -= len(by_name[name])
        _check(budget >= 0)
        for other, candidate in by_name[name]:
            if candidate != pin and satisfies(version, other) is not False:
                # If both resolutions fit both requests, the spelling alone
                # cannot establish which instance the native resolver chose.
                other_version = candidate.partition("_")[0]
                _check(satisfies(other_version, other) is True
                       and satisfies(other_version, constraint or "*") is False)
        direct[spec] = identifier
    return direct


def _entry_bindings(specifiers, direct, refs, selected):
    """Keep approved keys authoritative when Deno shortens a request in a v5 lock."""
    bindings = {specifier: refs[target] for specifier, target in direct.items()}
    for specifier, target in direct.items():
        name, pin = _split(specifier[4:])
        if not pin or not re.fullmatch(r"[1-9][0-9]*(?:\.(?:0|[1-9][0-9]*))?", pin):
            continue
        # Deno 2.9.10 writes npm:pkg@2 for npm:pkg@^2. Never authorize a
        # separately locked spelling unless the approval also named it.
        equivalents = [f"{pin}.x"] if "." in pin else [
            f"{pin}.x", f"{pin}.X", f"{pin}.*", f"^{pin}", f"^{pin}.0", f"^{pin}.0.0"]
        for constraint in equivalents:
            request = f"npm:{name}@{constraint}"
            if request not in specifiers and satisfies(selected[target][1].version, constraint) is True:
                bindings[request] = refs[target]
    return bindings


def _edges(npm, selected, by_name, counts):
    links = {identifier: {} for identifier in selected}
    aliases = defaultdict(list)
    for parent in selected:
        seen = set()
        optional = {_split(dep)[0] for kind in _DEPENDENCIES[1:] for dep in npm[parent].get(kind, [])}
        for dep in npm[parent].get("dependencies", []):
            key, version = _split(dep)
            _check(key not in seen and key not in optional)
            seen.add(key)
            alias = version is not None and version.startswith("npm:")
            if alias:
                target = version[4:]
                _check(valid_name(key) and _split(target)[1])
            elif version is None:
                # The shorthand is unambiguous only over the whole lock,
                # including unapproved versions and alternate peer contexts.
                instances = by_name.get(key, ())
                target = instances[0] if len(instances) == 1 else None
            else:
                target = dep
            if target not in selected:
                counts["missing"] += 1
                continue
            # A package accessible under an alias is not automatically bound under its real name.
            links[parent][key] = target
            if alias:
                aliases[parent].append((key, target))
                counts["aliases"] += 1
        counts["edges"] += len(set(links[parent].values()))
    _check(not _cyclic({key: set(children.values()) for key, children in links.items()}))
    return links, aliases


def read_deno(inv, text, *, packages=None, roots=None, bindings=None):
    """Project only a separately approved subset of the npm lock graph."""
    npm, specifiers, counts, by_name = _parse(text)
    if packages is None:
        _check(roots is None)
    else:
        _check(not counts["links"] and not counts["overrides"])
        selected = _approve(npm, packages)
        root_imports = _direct(specifiers, selected, roots)
        direct = set(root_imports.values())
        links, aliases = _edges(npm, selected, by_name, counts)
        counts.update(approved=len(selected), roots=len(direct))
        ordered = sorted(selected, key=lambda identifier: selected[identifier][0])
        refs = {identifier: f"depreach:deno:{i}" for i, identifier in enumerate(ordered, 1)}
        if bindings is not None:
            # Preserve exact import spellings only in memory for the reviewed source pass.
            bindings[None] = _entry_bindings(specifiers, root_imports, refs, selected)
            for parent, children in links.items():
                bindings[refs[parent]] = {label: refs[child] for label, child in children.items()}
        for identifier in ordered:
            (_, _, deno_id), pkg, peer = selected[identifier]
            counts["peers"] += peer
            outgoing = sorted([alias, refs[target]] for alias, target in aliases[identifier])
            inv.add(pkg, ref=refs[identifier], deno_id=deno_id, integrity=npm[identifier]["integrity"],
                    root=str(identifier in direct).lower(), peer=str(peer).lower(),
                    aliases=json.dumps(outgoing, separators=(",", ":")))
            if identifier in direct:
                inv.link(_ROOT, [refs[identifier]])
            for target in set(links[identifier].values()):
                inv.link(refs[identifier], [refs[target]])
    inv.reasons.update(reasons(counts))
    return counts
