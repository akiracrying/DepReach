"""Project a bounded dpkg status export without inferring public package identities."""
import io
import operator
import re

from packageurl import PackageURL

from scripts.build_calls import require
from scripts.debian_version import key, valid_name, valid_release
from scripts.polyglot import _ROOT


_FIELD = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]{0,127}):")
_SIMPLE = {"package", "status", "version", "architecture", "source", "multi-arch"}
_RELATIONS = ("depends", "pre-depends", "provides")
_TRACKED = _SIMPLE.union(_RELATIONS)
PURL_LIMIT = 1024
_SOURCE = re.compile(r"([a-z0-9+.-]{2,128})(?:[ \t]+\(([^() \t]{1,256})\))?")
_DEPENDENCY = re.compile(
    r"([a-z0-9+.-]{2,128})(?::([a-z0-9-]{1,64}))?"
    r"(?:[ \t]*\([ \t]*(<<|<=|=|>=|>>)[ \t]*([^() \t]{1,256})[ \t]*\))?")
_COMPARE = {"<<": operator.lt, "<=": operator.le, "=": operator.eq, ">=": operator.ge, ">>": operator.gt}
_STATUS = re.compile(
    r"(unknown|install|hold|deinstall|purge)[ \t]+(ok|reinstreq)[ \t]+"
    r"(not-installed|config-files|half-installed|unpacked|half-configured|triggers-awaited|triggers-pending|installed)")


def valid_arch(value):
    return (type(value) is str and value not in ("any", "native", "source")
            and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value) is not None
            and "any" not in value.split("-") and not value.endswith("-") and "--" not in value)


def _paragraphs(text):
    """Unfold only relationship fields. Never reinterpret continuation lines as fields."""
    require(type(text) is str and len(text) <= 16 * 1024 * 1024)
    fields, field = {}, None
    for line in io.StringIO(text):
        line = line.removesuffix("\n").removesuffix("\r")
        require(not re.search(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]", line))
        if not line:
            if fields:
                yield fields
                fields, field = {}, None
        elif line.startswith((" ", "\t")):
            require(field and field not in _SIMPLE)
            value = line.strip(" \t")
            hidden = _FIELD.match(value)
            require(not hidden or hidden[1].lower() not in _TRACKED)
            if field in _RELATIONS:
                require(len(fields[field]) < 50_000)
                fields[field].append(value)
        else:
            match = _FIELD.match(line)
            require(match and len(fields) < 256)
            field = match[1].lower()
            require(field not in fields)
            fields[field] = [line[match.end():].strip(" \t")]
    if fields:
        yield fields


def _records(text):
    installed, seen, providers, foreign = {}, set(), set(), {}
    records = requirements = provided = 0
    for fields in _paragraphs(text):
        records += 1
        row = {name: values[0] for name, values in fields.items() if name in _SIMPLE}
        name, arch = row.get("package"), row.get("architecture")
        status = _STATUS.fullmatch(row.get("status", ""))
        require(records <= 10_000 and valid_name(name) and status and (arch is None or valid_arch(arch))
                and (name, arch) not in seen)
        seen.add((name, arch))
        for field in _RELATIONS:
            if field not in fields:
                row[field] = []
                continue
            value = " ".join(fields[field])
            count = value.count(",") + 1
            if field == "provides":
                provided += count
            else:
                requirements += count
            require(provided <= 50_000 and requirements <= 50_000)
            row[field] = [entry.strip(" \t") for entry in value.split(",")]
            require(all(row[field]))
        if status[2] != "ok" or status[3] != "installed":
            continue
        require(arch and row.get("multi-arch", "no") in ("no", "same", "foreign", "allowed"))
        key(row.get("version"))
        source = _SOURCE.fullmatch(row.get("source", name))
        require(source and valid_name(source[1]))
        row["source"], row["source_version"] = source[1], source[2] or row["version"]
        key(row["source_version"])
        installed[name, arch] = row
        if row.get("multi-arch") == "foreign":
            foreign.setdefault(name, set()).add(arch)
        # A virtual name can collide with an approved concrete binary, even
        # when the provider itself was never approved for export.
        for provided_name in row["provides"]:
            match = _DEPENDENCY.fullmatch(provided_name)
            require(match and valid_name(match[1]) and match[3] in (None, "="))
            if match[4]:
                key(match[4])
            providers.add(match[1])
    return records, installed, providers, foreign


def _approved(installed, packages, release):
    require(type(packages) is list and 0 < len(packages) <= len(installed))
    selected = {}
    for package in packages:
        require(type(package) is dict and package.keys() == {
            "binary", "architecture", "version", "source", "source_version", "root"})
        identity = package["binary"], package["architecture"]
        require(valid_name(identity[0]) and valid_arch(identity[1]) and identity in installed
                and identity not in selected and type(package["root"]) is bool
                and all(package[k] == installed[identity][k] for k in ("version", "source", "source_version")))
        pkg = PackageURL(type="deb", namespace="debian", name=package["source"], version=package["source_version"],
                         qualifiers={"arch": "source", "distro": release})
        # Percent encoding can expand a valid name and version beyond the replay limit.
        require(len(pkg.to_string()) <= PURL_LIMIT)
        selected[identity] = pkg, package["root"]
    return selected


def _resolve(group, parent, installed, providers, foreign, refs):
    match = _DEPENDENCY.fullmatch(group)
    if not match:
        return "ambiguous"
    name, arch, op, version = match.groups()
    if not valid_name(name) or name in providers or arch == "all" or (arch and not valid_arch(arch)):
        return "ambiguous"
    if not arch and name in foreign and not foreign[name].issubset({parent[1], "all"}):
        return "ambiguous"
    candidates = {(name, arch)} if arch else {(name, parent[1]), (name, "all")}
    targets = [identity for identity in candidates if identity in installed]
    if len(targets) > 1 or parent in targets:
        return "ambiguous"
    if not targets or targets[0] not in refs:
        return "missing"
    target = targets[0]
    if op:
        try:
            expected = key(version)
        except ValueError:
            return "ambiguous"
        if not _COMPARE[op](key(installed[target]["version"]), expected):
            return "missing"
    return refs[target]


def unrooted(inv):
    pending = list(inv.edges.get(_ROOT, ()))
    seen = set()
    while pending:
        ref = pending.pop()
        if ref not in seen:
            seen.add(ref)
            pending.extend(inv.edges.get(ref, ()))
    return len(inv.components) - len(seen)


def reasons(counts):
    result = {"dpkg_binary_inclusion_unverified", "dpkg_runtime_unverified"}
    if not counts["approved"]:
        result.add("dpkg_registry_unapproved")
    for field, reason in (("other", "dpkg_unverified_package"), ("unrooted", "dpkg_unrooted_package"),
                          ("missing", "dpkg_missing_dependency"), ("ambiguous", "dpkg_ambiguous_dependency")):
        if counts[field]:
            result.add(reason)
    return result


def read_dpkg(inv, text, *, packages=None, release=None):
    records, installed, providers, foreign = _records(text)
    require((packages is None and release is None) or (packages is not None and valid_release(release)))
    selected = _approved(installed, packages, release) if packages is not None else {}
    counts = dict(records=records, installed=len(installed), approved=len(selected), other=len(installed) - len(selected),
                  roots=0, requirements=0, edges=0, missing=0, ambiguous=0, unrooted=0)
    refs = {}
    for identity, (pkg, root) in sorted(selected.items()):
        row = installed[identity]
        refs[identity] = inv.add(pkg, binary=identity[0], architecture=identity[1],
                                 binary_version=row["version"], root=str(root).lower())
        if root:
            counts["roots"] += 1
            inv.link(_ROOT, [refs[identity]])
    for parent, ref in refs.items():
        row = installed[parent]
        for group in row["depends"] + row["pre-depends"]:
            counts["requirements"] += 1
            target = _resolve(group, parent, installed, providers, foreign, refs)
            if target in ("missing", "ambiguous"):
                counts[target] += 1
            else:
                inv.link(ref, [target])
        counts["edges"] += len(inv.edges.get(ref, ()))
    counts["unrooted"] = unrooted(inv)
    inv.reasons.update(reasons(counts))
    return counts
