"""Read a captured Go package listing without resolving imports or opening source files."""
import json
import math
import re
from datetime import datetime

from packageurl import PackageURL


_MAX_BYTES = 16 * 1024 * 1024
_MAX_PACKAGES = 20_000
_MAX_EDGES = 100_000
_MAX_PER_PACKAGE = 4096
_WHITESPACE = re.compile(r"[ \t\r\n]*")
_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_~.+-]{0,213}")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
_NUMBER = r"(?:0|[1-9][0-9]*)"
_VERSION = re.compile(
    rf"v({_NUMBER})\.{_NUMBER}\.{_NUMBER}(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?(\+incompatible)?"
)


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _number(value):
    if len(value) > 256:
        raise ValueError
    number = float(value)
    if not math.isfinite(number):
        raise ValueError
    return number


def _records(text, *, allow_empty=False):
    """Decode one object at a time, accepting either a stream or one JSON array."""
    if (type(text) is not str or len(text) > _MAX_BYTES or len(text.encode("utf-8")) > _MAX_BYTES
            or text.count(",") + text.count("[") + text.count("{") > 1_500_000):
        raise ValueError
    decoder = json.JSONDecoder(object_pairs_hook=_unique, parse_constant=_number,
                               parse_int=_number, parse_float=_number)
    index = _WHITESPACE.match(text).end()
    array = text.startswith("[", index)
    if array:
        index = _WHITESPACE.match(text, index + 1).end()
        if allow_empty and text.startswith("]", index) and _WHITESPACE.match(text, index + 1).end() == len(text):
            return
    count = 0
    while True:
        count += 1
        if count > _MAX_PACKAGES or not text.startswith("{", index):
            raise ValueError
        package, end = decoder.raw_decode(text, index)
        yield package
        index = _WHITESPACE.match(text, end).end()
        if array:
            if text.startswith("]", index) and _WHITESPACE.match(text, index + 1).end() == len(text):
                return
            if not text.startswith(",", index):
                raise ValueError
            index = _WHITESPACE.match(text, index + 1).end()
        elif index == len(text):
            return


def _path(value):
    if type(value) is not str or not 0 < len(value) <= 1024:
        return False
    parts = value.split("/")
    return len(parts) <= 64 and all(_PART.fullmatch(part) and not part.endswith(".") for part in parts)


def _version(module, value):
    if type(value) is not str or len(value) > 256:
        return False
    match = _VERSION.fullmatch(value)
    if not match:
        return False
    major, pre, incompatible = match.groups()
    if pre:
        if any(len(part) > 1 and part.startswith("0") and part.isdigit() for part in pre.split(".")):
            return False
        # Check the shape of a pseudo-version, never the history of the commit.
        pseudo = re.search(r"(?:^|\.)([0-9]{14})-([A-Za-z0-9-]+)$", pre)
        if pseudo:
            if not re.fullmatch(r"[a-f0-9]{12}", pseudo[2]):
                return False
            t = pseudo[1]
            try:
                datetime(int(t[:4]), *(int(t[i:i + 2]) for i in range(4, 14, 2)))
            except ValueError:
                return False
    leaf = module.rsplit("/", 1)[-1]
    if module.startswith("gopkg.in/"):
        return not incompatible and bool(re.search(rf"\.v{major}(?:-unstable)?$", leaf))
    if re.fullmatch(r"v[0-9.]+", leaf):
        return not incompatible and major not in ("0", "1") and leaf == "v" + major
    return bool(incompatible) == (major not in ("0", "1"))


def _imports(package, path, reasons):
    raw, mapping = package.get("Imports"), package.get("ImportMap")
    # -json=fields may explicitly emit null for nil slices and maps.
    if raw is not None and type(raw) is not list:
        reasons.add("go_list_imports_invalid")
        return []
    selected = set()
    for target in raw or []:
        if not _path(target) or target == path:
            reasons.add("go_list_imports_invalid")
        elif target in selected:
            reasons.add("go_list_duplicate_import")
        else:
            selected.add(target)
    if mapping is not None and type(mapping) is not dict:
        reasons.add("go_list_import_map_invalid")
        return []
    # Imports already contains expanded import paths. A map never contributes
    # a new edge. In particular, do not follow a contradictory source spelling.
    conflicts = set()
    for source, resolved in (mapping or {}).items():
        if (not _path(source) or not _path(resolved) or resolved not in selected
                or source in selected and source != resolved):
            reasons.add("go_list_import_map_invalid")
            conflicts.add(source)
    return sorted(selected - conflicts)


class _Graph:
    def __init__(self):
        self.reasons = set()
        self.seen, self.duplicates = set(), set()
        self.identities, self.blocked = {}, set()
        self.entries = {}
        self.edges = 0

    def _module(self, path, module):
        if type(module) is not dict or not _path(module.get("Path")) or "+" in module["Path"]:
            self.reasons.add("go_list_module_unknown")
            return None
        owner = module["Path"]
        if path != owner and not path.startswith(owner + "/"):
            self.reasons.add("go_list_module_mismatch")
            return None
        main, version = module.get("Main", False), module.get("Version", "")
        if type(main) is not bool:
            self.reasons.add("go_list_module_unknown")
            self.blocked.add(owner)
            return None
        identity = (main, version if type(version) is str else None)
        if self.identities.setdefault(owner, identity) != identity:
            self.reasons.add("go_list_module_conflict")
            self.blocked.add(owner)
        if module.get("Replace") is not None:
            self.reasons.add("go_list_replacement")
            self.blocked.add(owner)
            return None
        if module.get("Error") is not None:
            self.reasons.add("go_list_package_error")
            self.blocked.add(owner)
            return None
        if main:
            if version != "":
                self.reasons.add("go_list_module_conflict")
                self.blocked.add(owner)
            return owner, None
        parts = owner.split("/")
        if len(parts) < 2 or not _HOST.fullmatch(parts[0]):
            self.reasons.add("go_list_module_unknown")
            return None
        if not _version(owner, version):
            self.reasons.add("go_list_version_unknown")
            self.blocked.add(owner)
            return None
        purl = PackageURL(type="golang", namespace="/".join(parts[:-1]), name=parts[-1], version=version)
        return owner, purl.to_string()

    def add(self, package):
        declared = sum(len(package[k]) for k in ("Imports", "ImportMap") if type(package.get(k)) in (list, dict))
        self.edges += declared
        if declared > _MAX_PER_PACKAGE or self.edges > _MAX_EDGES:
            raise ValueError
        path = package.get("ImportPath")
        if package.get("ForTest", "") != "" or (type(path) is str and path.endswith(".test") and "/" in path):
            self.reasons.add("go_list_test_package")
            return
        if package.get("Error") is not None:
            self.reasons.add("go_list_package_error")
        if not _path(path):
            self.reasons.add("go_list_import_path_invalid")
            return
        if path in self.seen:
            self.reasons.add("go_list_duplicate_package")
            self.duplicates.add(path)
        self.seen.add(path)
        if package.get("Error") is not None:
            # A package failure cannot cancel a module-wide replacement or
            # conflicting version reported alongside it.
            if type(package.get("Module")) is dict:
                self._module(path, package["Module"])
            return
        if any(type(package.get(key, False)) is not bool for key in ("Standard", "DepOnly", "Incomplete")):
            self.reasons.add("go_list_package_invalid")
            return
        errors = package.get("DepsErrors")
        if package.get("Incomplete") or (errors is not None and errors != []):
            self.reasons.add("go_list_package_incomplete")
        if package.get("Standard"):
            if package.get("Module") is not None or "." in path.split("/")[0]:
                self.reasons.add("go_list_package_invalid")
                return
            owner, purl = None, None
        else:
            if "vendor" in path.split("/")[:-1]:
                self.reasons.add("go_list_module_unknown")
                return
            identity = self._module(path, package.get("Module"))
            if identity is None:
                return
            owner, purl = identity
        self.entries[path] = owner, purl, package.get("DepOnly", False), _imports(package, path, self.reasons)

    def result(self):
        packages, imports = {}, {}
        standard, local, roots = set(), set(), set()
        for path, (owner, purl, dep_only, children) in self.entries.items():
            if path in self.duplicates or owner in self.blocked:
                continue
            if owner is None:
                standard.add(path)
            elif purl is None:
                local.add(path)
                if not dep_only:
                    roots.add(path)
            else:
                packages[path] = purl
            # Keep declared targets for the caller's missing-package check.
            imports[path] = children
        return {"packages": packages, "local": local, "standard": standard, "roots": roots,
                "imports": imports, "reasons": self.reasons}


def parse(text: str) -> dict:
    """Read package declarations only. The caller checks reachability from roots."""
    try:
        graph = _Graph()
        for package in _records(text):
            graph.add(package)
        return graph.result()
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("invalid_go_list") from None
