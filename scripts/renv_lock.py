"""Read public CRAN pins, approved Bioconductor releases and their required edges."""
from collections import Counter, defaultdict
import operator
import re

from packageurl import PackageURL

from scripts.go_graph import _cyclic
from scripts.renv_version import key, valid_name


_MAX_PACKAGES = 10_000
_MAX_MENTIONS = 50_000
_URLS = frozenset(f"https://{host}.r-project.org{suffix}" for host in ("cloud", "cran") for suffix in ("", "/"))
_REQUIRED = ("Depends", "Imports", "LinkingTo")
_OPTIONAL = ("Suggests", "Enhances")
_MENTIONS = ("Requirements", *_REQUIRED, *_OPTIONAL)
_DECLARATION = re.compile(r"([A-Za-z][A-Za-z0-9.]{0,99})(?:[ \t]*\([ \t]*(>=|<=|==|!=|>|<)[ \t]*([0-9.-]+)[ \t]*\))?")
_COMPARE = {">=": operator.ge, "<=": operator.le, "==": operator.eq, "!=": operator.ne,
            ">": operator.gt, "<": operator.lt}
REASONS = frozenset({
    "renv_roots_unknown", "renv_installation_unverified", "renv_registry_unknown", "renv_unverified_package",
    "renv_dependency_unmodeled", "renv_dependency_conflict", "renv_missing_dependency",
    "renv_optional_dependencies", "renv_version_mismatch", "renv_case_conflict",
})


def _require(ok):
    if not ok:
        raise ValueError("Invalid renv.lock or parser limit exceeded")


def _public_registry(settings):
    if type(settings) is not dict:
        return False
    repos = settings.get("Repositories")
    if type(repos) is not list or len(repos) != 1:
        return False
    repo, = repos
    return (type(repo) is dict and repo.keys() == {"Name", "URL"} and repo["Name"] == "CRAN"
            and type(repo["URL"]) is str and repo["URL"] in _URLS)


def _identity(name, row, *, release=None):
    if not valid_name(name) or row.get("Package") != name:
        return None
    if release is not None:
        if (row.get("Source") != "Bioconductor" or "Repository" in row
                and row["Repository"] not in ("Bioconductor", f"Bioconductor {release}")):
            return None
    elif row.get("Source") != "Repository" or row.get("Repository") != "CRAN":
        return None
    # Remote fields can override the apparent repository. Modern snapshots
    # also retain arbitrary descriptive metadata, which never becomes output.
    for field in row:
        if release is not None and field == "biocViews":
            continue
        folded = field.lower()
        if (folded.startswith(("remote", "git", "path", "local", "bioc", "registry"))
                or folded in {"repo", "repos", "repositories", "archive", "file", "location"}
                or folded.startswith(("repository", "source")) and field not in ("Repository", "Source")
                or folded in {"package", "version"} and field not in ("Package", "Version")):
            return None
    try:
        return key(row.get("Version"))
    except ValueError:
        return None


def _declaration(value, classic):
    if type(value) is not str or len(value) > 512:
        return None
    match = _DECLARATION.fullmatch(value.strip(" \t"))
    if not match:
        return None
    name, op, version = match.groups()
    if name != "R" and not valid_name(name):
        return None
    if op is None:
        return name, None
    if classic:
        return None
    try:
        return name, (_COMPARE[op], key(version))
    except ValueError:
        return None


def _requirements(row, reasons, *, runtime=None):
    """Check all constraints on each edge. Malformed declarations cannot hide a stricter one."""
    classic, modern, optional = set(), defaultdict(list), set()
    invalid = False
    for field in _MENTIONS:
        values = row.get(field, [])
        if type(values) is not list:
            reasons.add("renv_dependency_unmodeled")
            invalid |= field not in _OPTIONAL
            continue
        for value in values:
            parsed = _declaration(value, field == "Requirements")
            if parsed is None:
                reasons.add("renv_dependency_unmodeled")
                invalid |= field not in _OPTIONAL
                continue
            name, constraint = parsed
            if name == "R":
                # The inventory alone makes no claim about a selected R
                # interpreter. A reviewed call graph must honor its version.
                if runtime is not None and field not in _OPTIONAL and constraint:
                    compare, required = constraint
                    invalid |= not compare(runtime, required)
                continue
            if field in _OPTIONAL:
                optional.add(name)
            elif field == "Requirements":
                classic.add(name)
            else:
                modern[name].append(constraint)
    if "Requirements" in row and any(k in row for k in _REQUIRED) and classic != modern.keys():
        reasons.add("renv_dependency_conflict")
        invalid = True
    if optional:
        reasons.add("renv_optional_dependencies")
    return classic | modern.keys(), modern, invalid, len(optional)


def supports_runtime(row, version):
    """Reject malformed or inconsistent required constraints on a selected source."""
    _, _, invalid, _ = _requirements(row, set(), runtime=key(version))
    return not invalid


def read_renv(inv, doc, *, approved=None):
    """Keep package versions even when a parent or the application roots are unknown."""
    _require(type(doc) is dict and type(doc.get("Packages")) is dict and len(doc["Packages"]) <= _MAX_PACKAGES)
    packages = doc["Packages"]
    remaining = _MAX_MENTIONS
    spellings = Counter()
    for name, row in packages.items():
        _require(type(name) is str and type(row) is dict and all(type(field) is str for field in row))
        if valid_name(name):
            spellings[name.lower()] += 1
        # A second record can claim an approved namespace even if its key or
        # its source would otherwise cause that record to be skipped.
        declared = row.get("Package")
        if approved is not None and declared != name and valid_name(declared):
            spellings[declared.lower()] += 1
        for field in _MENTIONS:
            if field in row:
                remaining -= len(row[field]) if type(row[field]) is list else 1
        _require(remaining >= 0)
    inv.reasons.update({"renv_roots_unknown", "renv_installation_unverified"})
    public = _public_registry(doc.get("R"))
    if approved is not None:
        _require(public and approved.keys() <= packages.keys()
                 and all(spellings[name.lower()] == 1 for name in approved))
    if not public:
        inv.reasons.add("renv_registry_unknown")
    refs, versions = {}, {}
    for name in sorted(packages):
        row = packages[name]
        if spellings[name.lower()] > 1:
            inv.reasons.add("renv_case_conflict")
            continue
        if approved is not None and name in approved:
            pkg, digest = approved[name]
            version = _identity(name, row, release=pkg.qualifiers["bioconductor_release"])
            # Numeric equivalence is appropriate for constraints, but does not
            # identify the exact package revision approved in the public index.
            _require(version is not None and row["Version"] == pkg.version)
            versions[name] = version
            refs[name] = inv.add(pkg, index_sha256=digest)
            continue
        version = _identity(name, row) if public else None
        if version is None:
            continue
        versions[name] = version
        refs[name] = inv.add(PackageURL(type="cran", name=name, version=row["Version"]))
    if len(refs) != len(packages):
        inv.reasons.add("renv_unverified_package")

    edges = missing = optional = 0
    for name, ref in refs.items():
        required, constraints, invalid, omitted = _requirements(packages[name], inv.reasons)
        optional += omitted
        for child in required:
            if name == child:
                inv.reasons.add("renv_dependency_conflict")
            elif child not in refs:
                inv.reasons.add("renv_missing_dependency")
            elif any(rule and not rule[0](versions[child], rule[1]) for rule in constraints.get(child, ())):
                inv.reasons.add("renv_version_mismatch")
            elif not invalid:
                inv.link(ref, [refs[child]])
                edges += 1
                continue
            missing += 1
    _require(not _cyclic({ref: inv.edges.get(ref, ()) for ref in refs.values()}))
    return {"packages": len(packages), "public": len(refs), "other": len(packages) - len(refs),
            "edges": edges, "missing_edges": missing, "optional": optional}
