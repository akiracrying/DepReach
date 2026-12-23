"""Project Go OSV import declarations independently of advisory matching.

Only version-confirmed import paths leave this module. Symbol and platform
conditions participate in alias comparisons but are never evaluated or emitted.
"""
import re

from scripts import go_list


REASONS = frozenset({
    "go_osv_imports_missing", "go_osv_imports_invalid", "go_osv_range_unresolved",
    "go_osv_alias_disagreement", "go_osv_server_unconfirmed", "go_osv_imports_limit",
})
_MAX_ITEMS = 128
_MAX_BYTES = 16 * 1024
_LOOKUP_ITEMS = 65_536
_LOOKUP_BYTES = 1024 * 1024
_PLATFORM = re.compile(r"[a-z0-9]{1,32}")
_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_SYMBOL = re.compile(rf"(?:(?:{_NAME}|\(\*{_NAME}\))\.)?{_NAME}")


class _Limit(Exception):
    pass


def _has_imports(row):
    meta = row.get("ecosystem_specific")
    return type(meta) is dict and "imports" in meta


def valid_import(path, module):
    if not go_list._path(path):
        return False
    if path == module:
        return True
    leaf = path.rsplit("/", 1)[-1].lower()
    return (path.startswith(module + "/") and not leaf.endswith(".go")
            and leaf not in {"go.mod", "go.sum", "go.work", "go.work.sum"})


class ImportScopes:
    """Share a bounded amount of extra work between findings in one lookup."""

    def __init__(self, package, module, match, *, server_matched):
        self.module = module
        self.package = package
        self.match = match
        self.server_matched = server_matched
        self.items = _LOOKUP_ITEMS
        self.bytes = _LOOKUP_BYTES
        self._purls = None

    def agrees(self, purl):
        if self._purls is None:
            version = self.package.version.removeprefix("v")
            self._purls = {self.package._replace(version=value).to_string()
                           for value in (None, version, "v" + version)}
        return purl in self._purls

    def charge(self, values):
        if len(values) > _MAX_ITEMS or len(values) > self.items:
            raise _Limit
        self.items -= len(values)

    def project(self, group):
        if not any(_has_imports(row) for _, rows in group for row in rows):
            return None
        scope = _Group(self)
        try:
            scope.collect(group)
        except _Limit:
            scope.reasons.add("go_osv_imports_limit")
        return {"paths": sorted(scope.paths), "complete": bool(scope.paths) and not scope.reasons,
                "platform_restricted": scope.platform, "symbols_declared": scope.symbols,
                "reasons": sorted(scope.reasons)}


class _Group:
    def __init__(self, reader):
        self.reader = reader
        self.paths, self.reasons = set(), set()
        self.platform = self.symbols = False
        self.remaining = _MAX_BYTES

    def _text(self, value):
        if type(value) is not str:
            return False
        size = len(value)
        if size > min(self.remaining, self.reader.bytes):
            raise _Limit
        self.remaining -= size
        self.reader.bytes -= size
        return bool(value) and value.isascii()

    def _conditions(self, item, field):
        if field not in item:
            return ()
        values = item[field]
        if type(values) is not list or not values:
            return None
        self.reader.charge(values)
        pattern = _SYMBOL if field == "symbols" else _PLATFORM
        if not all(self._text(v) and len(v) <= 256 and pattern.fullmatch(v) for v in values):
            return None
        return tuple(sorted(set(values)))

    def _entry(self, item):
        if type(item) is not dict or not item.keys() <= {"path", "symbols", "goos", "goarch"}:
            return None
        path, module = item.get("path"), self.reader.module
        if not self._text(path) or not valid_import(path, module):
            return None
        systems = self._conditions(item, "goos")
        arches = self._conditions(item, "goarch")
        symbols = self._conditions(item, "symbols")
        if systems is None or arches is None or symbols is None:
            return None
        if path not in self.paths and len(self.paths) == _MAX_ITEMS:
            raise _Limit
        self.paths.add(path)
        self.platform |= bool(systems or arches)
        self.symbols |= bool(symbols)
        return path, systems, arches, symbols

    def _imports(self, row, declarations):
        identity = row["package"]
        if "purl" in identity and not (self._text(identity["purl"]) and self.reader.agrees(identity["purl"])):
            self.reasons.add("go_osv_imports_invalid")
            return
        meta = row.get("ecosystem_specific", {})
        if type(meta) is not dict or not meta.keys() <= {"imports"} or type(meta.get("imports", [])) is not list:
            self.reasons.add("go_osv_imports_invalid")
            return
        if not meta.get("imports"):
            self.reasons.add("go_osv_imports_missing")
            return
        self.reader.charge(meta["imports"])
        for item in meta["imports"]:
            entry = self._entry(item)
            if entry is None:
                self.reasons.add("go_osv_imports_invalid")
            else:
                declarations.add(entry)

    def collect(self, group):
        reader, previous = self.reader, None
        package, module = reader.package, reader.module
        if (package.qualifiers or package.subpath or len(package.version) > 256 or not go_list._path(module)
                or "+" in module or not go_list._HOST.fullmatch(module.partition("/")[0])
                or not go_list._version(module, "v" + package.version.removeprefix("v"))):
            self.reasons.add("go_osv_imports_invalid")
            return
        reader.charge(group)
        for _, rows in group:
            reader.charge(rows)
            matched, declarations = False, set()
            for row in rows:
                # The ordinary OSV lookup already validated these lists. Bound
                # the second, row-specific pass before parsing any intervals.
                reader.charge(row.get("versions", []))
                reader.charge(row.get("ranges", []))
                for interval in row.get("ranges", []):
                    events = interval.get("events", [])
                    if isinstance(events, list):
                        reader.charge(events)
                applies, gaps, _ = reader.match([row], package)
                if gaps:
                    self.reasons.add("go_osv_range_unresolved")
                if applies:
                    matched = True
                    self._imports(row, declarations)
            if not matched:
                if reader.server_matched:
                    self.reasons.add("go_osv_server_unconfirmed")
                if len(group) > 1:
                    self.reasons.add("go_osv_alias_disagreement")
            elif declarations:
                if previous is not None and declarations != previous:
                    self.reasons.add("go_osv_alias_disagreement")
                previous = declarations
