"""Read a bounded literal subset of Mix locks without evaluating Elixir."""
import re

from packageurl import PackageURL

from scripts.osv import hex_coordinate


_MAX_BYTES = 16 * 1024 * 1024
_MAX_PACKAGES = 10_000
_MAX_EDGES = 50_000
_MAX_TOKENS = 1_500_000
_ERROR = "Invalid mix.lock or parser limit exceeded"
_NAME = re.compile(r"[a-z][a-z0-9_]{0,99}")
_SHA = re.compile(r"[0-9a-fA-F]{64}")
_SPACE = re.compile(r"[ \t\r\n]*")
_KEY = r'(?:[a-z_][a-zA-Z0-9_]{0,254}|"[a-zA-Z0-9_.-]{1,255}")'
_TOKEN = re.compile(
    rf'{_KEY}:(?=\s)|:{_KEY}|%{{|[{{}}\[\],]|"[^"\\\x00-\x1f]{{0,4096}}"|true|false|nil|-?[0-9]{{1,16}}'
)


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


class _Atom(str):
    """Keep Elixir atoms distinct from binary strings during shape checks."""


class _Reader:
    def __init__(self, text):
        _require(type(text) is str and len(text) <= _MAX_BYTES and "#{" not in text
                 and not re.search(r"[\ud800-\udfff]", text) and len(text.encode()) <= _MAX_BYTES)
        self.text = text
        self.pos = 0
        self.left = _MAX_TOKENS
        self.advance()

    def advance(self):
        self.pos = _SPACE.match(self.text, self.pos).end()
        if self.pos == len(self.text):
            self.token = ""
            return
        match = _TOKEN.match(self.text, self.pos)
        _require(match and self.left)
        self.left -= 1
        self.token, self.pos = match.group(), match.end()

    def entries(self, close):
        while self.token != close:
            yield
            if self.token != close:
                _require(self.token == ",")
                self.advance()
        self.advance()

    def key(self):
        _require(self.token.endswith(":"))
        name = self.token[:-1].strip('"')
        self.advance()
        return name

    def literal(self, depth=0):
        _require(depth <= 8)
        token = self.token
        self.advance()
        if token in ("[", "{"):
            close = "]" if token == "[" else "}"
            if token == "[" and self.token.endswith(":"):
                options = {}
                for _ in self.entries(close):
                    key = self.key()
                    _require(key not in options and len(options) < 64)
                    options[key] = self.literal(depth + 1)
                return options
            items = []
            for _ in self.entries(close):
                _require(len(items) < (_MAX_PACKAGES if token == "[" else 64))
                items.append(self.literal(depth + 1))
            return items if token == "[" else tuple(items)
        if token.startswith(":"):
            return _Atom(token[1:].strip('"'))
        if token.startswith('"') and token.endswith('"'):
            return token[1:-1]
        if token in ("true", "false", "nil"):
            return {"true": True, "false": False, "nil": None}[token]
        _require(token and token[0] in "-0123456789")
        return int(token)

    def pins(self):
        _require(self.token == "%{")
        self.advance()
        seen = set()
        for _ in self.entries("}"):
            app = self.key()
            _require(app not in seen and len(seen) < _MAX_PACKAGES)
            seen.add(app)
            pin = self.literal()
            _require(type(pin) is tuple and len(pin) >= 2 and type(pin[0]) is _Atom)
            yield app, pin
        _require(not self.token)


def _coordinate(inv, pin):
    if pin[0] != "hex":
        inv.reasons.add("hex_source_unmodeled")
        return None
    _require(3 <= len(pin) <= 8)
    if len(pin) < 7:
        inv.reasons.add("hex_registry_unknown")
        return None
    _, name, version, inner, managers, deps, repo, *outer = pin
    _require(type(repo) is str and repo and type(deps) is list and type(managers) is list
             and all(type(m) is _Atom for m in managers) and len(set(managers)) == len(managers))
    if repo != "hexpm":
        inv.reasons.add("hex_non_public_registry")
        return None
    if not all(type(digest) is str and _SHA.fullmatch(digest) for digest in (inner, *outer)):
        inv.reasons.add("hex_invalid_content_hash")
        return None
    if isinstance(name, str) and _NAME.fullmatch(name) and type(version) is str:
        package = PackageURL(type="hex", name=str(name), version=version)
        if package.version == version and hex_coordinate(package):
            return package
    inv.reasons.add("hex_package_identity_unmodeled")
    return None


def _required(inv, dependencies):
    seen = set()
    for dep in dependencies:
        _require(type(dep) is tuple and len(dep) == 3)
        app, requirement, opts = dep
        _require(type(app) is _Atom and app not in seen and type(requirement) is str and requirement.strip()
                 and (type(opts) is dict or opts == []))
        seen.add(app)
        inv.reasons.add("hex_requirements_unverified")
        if not opts or opts.keys() != {"hex", "repo", "optional"} or type(opts["optional"]) is not bool:
            inv.reasons.add("hex_dependency_source_unmodeled")
        elif opts["optional"]:
            inv.reasons.add("hex_optional_dependency_unresolved")
        elif (type(opts["repo"]) is not str or opts["repo"] != "hexpm"
              or not isinstance(opts["hex"], str) or not _NAME.fullmatch(opts["hex"])):
            inv.reasons.add("hex_dependency_source_unmodeled")
        else:
            yield str(app), str(opts["hex"])


def read_hex(inv, text):
    """Project public lock instances and declared edges without guessing application roots."""
    inv.reasons.add("hex_roots_unknown")
    remaining = _MAX_EDGES
    selected, pending = {}, []
    for app, pin in _Reader(text).pins():
        if pin[0] == "hex" and len(pin) >= 6:
            _require(type(pin[5]) is list)
            remaining -= len(pin[5])
            _require(remaining >= 0)
        package = _coordinate(inv, pin)
        if package is None:
            selected[app] = None
            continue
        ref = inv.add(package)
        selected[app] = (package.name, ref)
        pending.extend((ref, child, name) for child, name in _required(inv, pin[5]))

    # A Mix app may alias a package. A matching package under another app
    # cannot repair a missing, private or mismatched lock entry.
    for parent, child, name in pending:
        if child not in selected:
            inv.link(parent, [])
        elif selected[child] is None:
            inv.link(parent, [None])
        elif selected[child][0] != name:
            inv.reasons.add("hex_dependency_identity_mismatch")
        else:
            inv.link(parent, [selected[child][1]])
