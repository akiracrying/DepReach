"""Read bounded Alpine installed records and project approved package instances."""
import io
import operator
import re

from packageurl import PackageURL

from scripts.alpine_version import key, valid_name, valid_release
from scripts.build_calls import require
from scripts.polyglot import _ROOT


# A private virtual build group may start with a dot. Keep it local.
_LOCAL_NAME = re.compile(r"[A-Za-z0-9.][A-Za-z0-9+._-]{0,255}")
_FILES = frozenset("FMRaZ")
_DEPENDENCY = re.compile(r"([a-z0-9][a-z0-9+._-]{0,127})(?:(<=|>=|=|<|>)([^<>=]{1,256}))?")
_PROVIDES = re.compile(r"([A-Za-z0-9.+_:\[\],/-]{1,512})(?:=[^=<>]{1,256})?")
_COMPARE = {"<": operator.lt, "<=": operator.le, "=": operator.eq, ">=": operator.ge, ">": operator.gt}


def valid_arch(value):
    return (type(value) is str and len(value) <= 64 and value not in ("any", "all", "native", "source")
            and re.fullmatch(r"[a-z0-9]+(?:[_-][a-z0-9]+)*", value) is not None)


def _paragraphs(text):
    """Treat fields as case sensitive and never fold file metadata into package data."""
    require(type(text) is str and len(text) <= 16 * 1024 * 1024)
    fields, files = {}, False
    for line in io.StringIO(text):
        line = line.removesuffix("\n").removesuffix("\r")
        if not line:
            if fields:
                yield fields
                fields, files = {}, False
            continue
        require(re.match(r"[A-Za-z]:", line) and not re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", line))
        tag = line[0]
        if tag in _FILES:
            require("P" in fields)
            files = True
            continue
        require(not files and tag not in fields)
        fields[tag] = line[2:] if tag in "PVAoDpf" else None
    if fields:
        yield fields


def _records(text):
    installed, providers, architectures = {}, set(), set()
    requirements = provided = 0
    for fields in _paragraphs(text):
        name, arch = fields.get("P"), fields.get("A")
        require(len(installed) < 10_000 and name and _LOCAL_NAME.fullmatch(name) and name not in installed
                and valid_arch(arch) and ("o" not in fields or _LOCAL_NAME.fullmatch(fields["o"])))
        if arch != "noarch":
            architectures.add(arch)
            require(len(architectures) == 1)
        key(fields.get("V"))
        dependencies = []
        for match in re.finditer(r"[^ ]+", fields.get("D", "")):
            requirements += 1
            require(requirements <= 50_000 and match.end() - match.start() <= 1024)
            token = match[0]
            # Do not turn malformed space-separated alternatives into two edges.
            require(token.isascii() and token != "!" and token[0] not in "<>=~|" and not token.endswith("|"))
            if not token.startswith("!"):
                dependencies.append(token)
        # Even a private provider can make a concrete public name ambiguous.
        for match in re.finditer(r"[^ ]+", fields.get("p", "")):
            provided += 1
            require(provided <= 50_000)
            provision = _PROVIDES.fullmatch(match[0])
            require(provision)
            providers.add(provision[1])
        installed[name] = {"architecture": arch, "version": fields["V"], "origin": fields.get("o"),
                           "dependencies": dependencies, "broken": fields.get("f", "") not in ("", "S")}
    return installed, providers


def _approved(installed, packages, release):
    require(type(packages) is list and 0 < len(packages) <= len(installed))
    selected = {}
    for package in packages:
        require(type(package) is dict and package.keys() == {"binary", "architecture", "version", "origin", "root"})
        name = package["binary"]
        require(valid_name(name) and name not in selected and name in installed and not installed[name]["broken"]
                and valid_name(package["origin"]) and type(package["root"]) is bool
                and all(package[k] == installed[name][k] for k in ("architecture", "version", "origin")))
        source = PackageURL(type="apk", namespace="alpine", name=package["origin"], version=package["version"],
                            qualifiers={"arch": "source", "distro": "alpine-" + release})
        require(len(source.to_string()) <= 1024)
        selected[name] = source, package["root"]
    return selected


def _resolve(token, parent, installed, providers, refs):
    match = _DEPENDENCY.fullmatch(token)
    if not match:
        return "ambiguous"
    name, op, version = match.groups()
    if name == parent or name in providers:
        return "ambiguous"
    if name not in refs:
        return "missing"
    if op:
        try:
            expected = key(version)
        except ValueError:
            return "ambiguous"
        if not _COMPARE[op](key(installed[name]["version"]), expected):
            return "missing"
    return refs[name]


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
    # Conflicts, install_if rules and provider preferences are never solved.
    result = {"apk_binary_inclusion_unverified", "apk_runtime_unverified", "apk_resolution_unverified"}
    if not counts["approved"]:
        result.add("apk_registry_unapproved")
    for field, reason in (("other", "apk_unverified_package"), ("unrooted", "apk_unrooted_package"),
                          ("missing", "apk_missing_dependency"), ("ambiguous", "apk_ambiguous_dependency")):
        if counts[field]:
            result.add(reason)
    return result


def read_apk(inv, text, *, packages=None, release=None):
    installed, providers = _records(text)
    require((packages is None and release is None) or (packages is not None and valid_release(release)))
    selected = _approved(installed, packages, release) if packages is not None else {}
    counts = dict(records=len(installed), approved=len(selected), other=len(installed) - len(selected),
                  roots=0, requirements=0, edges=0, missing=0, ambiguous=0, unrooted=0)
    refs = {}
    for name, (source, root) in sorted(selected.items()):
        refs[name] = inv.add(source, binary=name, architecture=installed[name]["architecture"], root=str(root).lower())
        if root:
            counts["roots"] += 1
            inv.link(_ROOT, [refs[name]])
    for parent, ref in refs.items():
        for token in installed[parent]["dependencies"]:
            counts["requirements"] += 1
            target = _resolve(token, parent, installed, providers, refs)
            if target in ("missing", "ambiguous"):
                counts[target] += 1
            else:
                inv.link(ref, [target])
        counts["edges"] += len(inv.edges.get(ref, ()))
    counts["unrooted"] = unrooted(inv)
    inv.reasons.update(reasons(counts))
    return counts
