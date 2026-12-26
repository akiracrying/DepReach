"""Read the literal Rebar3 lock format without consulting Erlang or project configuration."""
import re


_MAX_BYTES = 16 << 20
_MAX_PINS = 10_000
_ERROR = "Invalid rebar.lock or parser limit exceeded"
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,255}")
_SHA = re.compile(r"[0-9A-Fa-f]{64}")
_QUOTED = re.compile(r'"([^"\\\x00-\x1f]{1,4096})"')
_SPACE = re.compile(r"[ \t\r\n]+|%[^\r\n]*")
_LEVEL = re.compile(r"0|[1-9][0-9]?")
_ATTRIBUTES = {"pkg_hash": "inner_sha256", "pkg_hash_ext": "outer_sha256"}


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


class _Reader:
    """Consume only the known tuple shapes. There is no general term evaluator."""

    def __init__(self, text):
        _require(type(text) is str and len(text) <= _MAX_BYTES
                 and not re.search(r"\x00|[\ud800-\udfff]|\r(?!\n)", text)
                 and len(text.encode("utf-8")) <= _MAX_BYTES)
        self.text = text
        self.pos = 0

    def skip(self):
        while match := _SPACE.match(self.text, self.pos):
            self.pos = match.end()

    def accept(self, token):
        self.skip()
        if self.text.startswith(token, self.pos):
            self.pos += len(token)
            return True
        return False

    def take(self, token):
        _require(self.accept(token))

    def string(self):
        self.skip()
        match = _QUOTED.match(self.text, self.pos)
        _require(match and match[1].isprintable() and "#{" not in match[1])
        self.pos = match.end()
        return match[1]

    def binary(self, pattern):
        self.take("<<")
        value = self.string()
        _require(pattern.fullmatch(value))
        self.take(">>")
        return value

    def entries(self, limit):
        self.take("[")
        if self.accept("]"):
            return
        for _ in range(limit):
            self.take("{")
            yield
            self.take("}")
            if self.accept("]"):
                return
            self.take(",")
        raise ValueError(_ERROR)

    def end_term(self):
        self.take(".")
        _require(self.pos == len(self.text) or self.text[self.pos] in " \t\r\n%")
        self.skip()

    def opaque_text(self):
        binary = self.accept("<<")
        self.string()
        if binary:
            self.take(">>")

    def source(self):
        self.take("{")
        if self.accept("pkg"):
            self.take(",")
            name = self.binary(_NAME)
            self.take(",")
            version = self.binary(_VERSION)
            self.take("}")
            return name, version

        # Do not keep repository URLs, checkout paths or revisions.
        subdir = self.accept("git_subdir")
        _require(subdir or self.accept("git") or self.accept("hg"))
        self.take(",")
        self.opaque_text()
        self.take(",")
        self.take("{")
        _require(self.accept("ref") or self.accept("tag") or self.accept("branch"))
        self.take(",")
        self.opaque_text()
        self.take("}")
        if subdir:
            self.take(",")
            self.opaque_text()
        self.take("}")
        return None, None

    def pins(self):
        records = {}
        for _ in self.entries(_MAX_PINS):
            app = self.binary(_NAME)
            _require(app not in records)
            self.take(",")
            package, version = self.source()
            self.take(",")
            self.skip()
            level = _LEVEL.match(self.text, self.pos)
            _require(level and int(level[0]) <= 63)
            self.pos = level.end()
            records[app] = {"app": app, "level": int(level[0]), "package": package, "version": version,
                            "inner_sha256": None, "outer_sha256": None}
        return records

    def attributes(self, records):
        seen = set()
        for _ in self.entries(len(_ATTRIBUTES)):
            key = "pkg_hash_ext" if self.accept("pkg_hash_ext") else "pkg_hash"
            if key == "pkg_hash":
                self.take(key)
            _require(key not in seen)
            seen.add(key)
            field = _ATTRIBUTES[key]
            self.take(",")
            for _ in self.entries(len(records)):
                # Hash tables use the application alias, not the package name.
                row = records.get(self.binary(_NAME))
                _require(row is not None and row["package"] is not None and row[field] is None)
                self.take(",")
                row[field] = self.binary(_SHA).lower()


def parse(text):
    """Preserve file order and all distinct application aliases for a separate approval."""
    reader = _Reader(text)
    tagged = reader.accept("{")
    if tagged:
        _require(reader.string() in {"1.1.0", "1.2.0"})
        reader.take(",")
    records = reader.pins()
    if tagged:
        reader.take("}")
    reader.end_term()
    if tagged and reader.pos != len(text):
        reader.attributes(records)
        reader.end_term()
    _require(reader.pos == len(text))
    return list(records.values())


def counts(records):
    packages = sum(row["package"] is not None for row in records)
    return {"pins": len(records), "packages": packages, "other": len(records) - packages,
            "direct": sum(row["level"] == 0 for row in records)}


def read_rebar(inv, text):
    """Rebar3 removes registry identity from locked packages. A raw lock authorizes no lookup."""
    summary = counts(parse(text))
    inv.reasons.add("rebar_registry_unknown")
    if summary["other"]:
        inv.reasons.add("rebar_non_package_source")
    return summary
