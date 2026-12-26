"""Reconstruct selected Python pin edges from declarations and supplied release metadata.

No resolver, includes, distribution imports or source URLs are used. A resolved
projection of the declarations does not establish an installed dependency tree.
"""
import json
import re
from collections import defaultdict, deque
from copy import deepcopy

from packaging import markers
from packaging.markers import UndefinedComparison, UndefinedEnvironmentName
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version
from packageurl import PackageURL


_ROOT = "depreach:root"
_CLOSURE = "transitive_closure_not_established"
_MAX_PINS = 128
_MAX_DECLARATIONS = 4096
_MAX_EDGES = 2048
_MAX_CHECKS = 32_768
_MAX_EXTRAS = 32
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?")
_OPERAND = r'(?:[a-z_]+|"[^"\\]*")'
_COMPARISON = re.compile(rf"({_OPERAND}) (not in|in|===|==|!=|~=|<=|>=|<|>) ({_OPERAND})")


class _Limit(Exception):
    """A truncated pass might still discover a conflicting constraint."""


def _name(value):
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ValueError
    return canonicalize_name(value)


def _extras(values):
    if not isinstance(values, list) or len(values) > _MAX_EXTRAS:
        raise ValueError
    return {_name(x) for x in values}


def _component(row):
    name = _name(row["name"])
    version = row["version"]
    if (not isinstance(version, str) or len(version) > 160 or str(Version(version)) != version
            or row["purl"] != PackageURL(type="pypi", name=name, version=version).to_string()
            or row["bom-ref"] != f"python:{name}@{version}"):
        raise ValueError
    values = [p["value"] for p in row.get("properties", []) if p["name"] == "depreach:requested-extras"]
    if len(values) > 1 or values and (not isinstance(values[0], str) or len(values[0]) > 8192):
        raise ValueError
    return name, (row["bom-ref"], version, _extras(json.loads(values[0])) if values else set())


def _marker_extras(marker, environment, root):
    """Check all variable names before packaging can fill absent fields from the host.

    Permit positive equality tests for extras so activation is monotone as
    additional parents request extras. Other comparisons aren't approximated.
    """
    extras = set()
    if marker is None:
        return extras
    expression = str(marker)
    position = 0
    for pair in _COMPARISON.finditer(expression):
        if not re.fullmatch(r"(?:[ ()]|and|or)*", expression[position:pair.start()]):
            raise ValueError
        position = pair.end()
        left, op, right = pair.groups()
        if left.startswith('"') == right.startswith('"'):
            raise ValueError
        field, literal = (right, left) if left.startswith('"') else (left, right)
        if field == "extra":
            if root or op != "==":
                raise ValueError
            extras.add(_name(literal[1:-1]))
        elif field not in environment or not isinstance(environment[field], str) or not environment[field]:
            raise ValueError
    if not position or not re.fullmatch(r"[ ()]*", expression[position:]):
        raise ValueError
    return extras


def _active(marker, environment):
    # Marker.evaluate() detects the host first, which may execute a platform
    # probe on Windows. The supplied target is already normalized and complete
    # for every field admitted by _marker_extras.
    prepared = getattr(marker, "evaluate_prepared", None)
    if prepared is not None:
        return prepared(environment)
    # packaging < 26.4 exposes no public host-free evaluator. Abstain on
    # incompatible versions instead of filling unknown fields from the host.
    legacy = getattr(markers, "_evaluate_markers", None)
    tree = getattr(marker, "_markers", None)
    if legacy is None or tree is None:
        raise ValueError
    return legacy(tree, environment)


class _Graph:
    def __init__(self, environment, lookup):
        self.environment = environment
        self.lookup = lookup
        self.pins = {}
        self.ambiguous = set()
        self.requirements = {}
        self.provided = {}
        self.incompatible = set()
        self.blocked = defaultdict(set)
        self.uncertain = set()
        self.reasons = set()
        self.checked = self.declarations = self.checks = 0

    def gap(self, owner, reason):
        self.uncertain.add(owner)
        self.reasons.add(reason)

    def unsupported(self, owner, raw, reason):
        self.gap(owner, reason)
        # A second malformed clause for a recognizable name can hide a
        # conflict. It must not leave the first clause as a positive edge.
        if isinstance(raw, str):
            match = re.match(r"[ \t]*([A-Za-z0-9._-]+)", raw[:2048])
            if match and _NAME.fullmatch(match[1]):
                self.blocked[owner].add(_name(match[1]))

    def index(self, components):
        if len(components) > _MAX_PINS:
            raise _Limit
        for row in components:
            try:
                name, pin = _component(row)
            except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
                self.reasons.add("pin_inventory_incomplete")
                continue
            if name in self.pins:
                self.ambiguous.add(name)
                self.reasons.add("ambiguous_pin")
            self.pins[name] = pin

    def parse(self, owner, raw):
        self.declarations += 1
        if self.declarations > _MAX_DECLARATIONS:
            raise _Limit
        try:
            if (not isinstance(raw, str) or not 0 < len(raw) <= 2048 or not raw.isascii()
                    or any(c in raw for c in ("\r", "\n", "\\", "\0")) or raw.count("(") > 24):
                raise ValueError
            req = Requirement(raw)
            name = _name(req.name)
            requested = _extras(list(req.extras))
            if any(s.operator == "===" for s in req.specifier):
                raise ValueError
        except (ValueError, TypeError, RecursionError, OverflowError):
            self.unsupported(owner, raw, "invalid_root_requirement" if owner == _ROOT else "invalid_requires_dist")
            return
        if req.url:
            self.gap(owner, "direct_url_dependency")
            self.blocked[owner].add(name)
            return
        try:
            implied = _marker_extras(req.marker, self.environment, owner == _ROOT)
        except (ValueError, RecursionError, TypeError):
            self.gap(owner, "unresolved_environment_marker")
            self.blocked[owner].add(name)
            return
        self.requirements[owner].append((name, req, requested))
        self.provided[owner].update(implied)

    def roots(self, raw):
        self.requirements[_ROOT], self.provided[_ROOT] = [], set()
        if not isinstance(raw, bytes) or len(raw) > 128 * 1024 or raw.count(b"\n") > 1024:
            raise _Limit
        try:
            text = raw.decode("utf-8-sig").replace("\r\n", "\n")
        except UnicodeError:
            self.reasons.add("invalid_root_requirement")
            return
        continued = False
        for line in text.split("\n"):
            stripped = line.strip(" \t")
            if continued or stripped.endswith("\\"):
                continued = stripped.endswith("\\")
                self.unsupported(_ROOT, stripped, "unsupported_root_directive")
                continue
            if not stripped or stripped.startswith("#"):
                continue
            spec = re.split(r"[ \t]#", stripped, maxsplit=1)[0].strip(" \t")
            if spec.startswith("-") or re.search(r"[ \t]--", spec):
                self.unsupported(_ROOT, spec, "unsupported_root_directive")
                continue
            self.parse(_ROOT, spec)

    def release(self, name):
        if name in self.requirements:
            return
        _, version, _ = self.pins[name]
        # A provider exception is an infrastructure error, distinct from
        # absent metadata. Let the caller handle it without relabeling it.
        data = self.lookup(name, version)
        self.checked += 1
        self.requirements[name], self.provided[name] = [], set()
        if data is None:
            self.gap(name, "pin_metadata_unavailable")
            return
        info = data.get("info") if isinstance(data, dict) else None
        try:
            if not isinstance(info, dict) or _name(info.get("name")) != name or info.get("version") != version:
                raise ValueError
        except ValueError:
            self.gap(name, "pin_metadata_mismatch")
            return
        spec = info.get("requires_python")
        if spec not in (None, ""):
            try:
                if (not isinstance(spec, str) or len(spec) > 512
                        or not SpecifierSet(spec).contains(self.environment["python_full_version"], prereleases=True)):
                    raise ValueError
            except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
                self.incompatible.add(name)
                self.gap(name, "incompatible_requires_python")
                return
        declarations = info.get("requires_dist")
        if declarations is None:
            self.gap(name, "missing_requires_dist")
            return
        if not isinstance(declarations, list):
            self.gap(name, "invalid_requires_dist")
            return
        if len(declarations) > 256:
            self.gap(name, "pin_graph_limit")
            return
        for raw in declarations:
            self.parse(name, raw)
        if "provides_extra" in info:
            try:
                self.provided[name] = _extras(info["provides_extra"])
            except ValueError:
                self.provided[name] = set()
                self.gap(name, "unverified_extra")

    def constraint(self, owner, name, req, extra):
        self.checks += 1
        if self.checks > _MAX_CHECKS:
            raise _Limit
        if name in self.blocked[owner]:
            return False
        try:
            if req.marker and not _active(req.marker, {**self.environment, "extra": extra}):
                return False
        except (UndefinedComparison, UndefinedEnvironmentName, RecursionError, ValueError, TypeError, KeyError):
            self.reasons.add("unresolved_environment_marker")
        else:
            if name not in self.pins:
                self.reasons.add("missing_pin")
            elif name in self.ambiguous:
                self.reasons.add("ambiguous_pin")
            elif not req.specifier.contains(self.pins[name][1], prereleases=True):
                self.reasons.add("pin_version_conflict")
            else:
                return True
        self.uncertain.add(owner)
        self.blocked[owner].add(name)
        return False

    def select(self, owner, extra):
        selected = defaultdict(set)
        for name, req, requested in self.requirements[owner]:
            if self.constraint(owner, name, req, extra):
                selected[name].update(requested)
        for name in selected.keys() & self.blocked[owner]:
            del selected[name]
        return selected

    def traverse(self):
        """Expand each selected pin once for base requirements and once per extra.

        A later extra may invalidate an earlier edge. Recompute from the root
        without it to drop any extras it would otherwise have left activated.
        Blocked pairs only grow. The check budget spans all passes.
        """
        while True:
            edges, count = defaultdict(set), 0
            pending, scheduled = deque([(_ROOT, "")]), {(_ROOT, "")}
            while pending:
                owner, extra = pending.popleft()
                selected = self.select(owner, extra)
                if self.blocked[owner] & edges[owner]:
                    break
                for name in sorted(selected):
                    self.release(name)
                    if name in self.incompatible:
                        self.uncertain.add(owner)
                        continue
                    if name not in edges[owner]:
                        count += 1
                        if count > _MAX_EDGES:
                            raise _Limit
                        edges[owner].add(name)
                    extras = selected[name] | self.pins[name][2]
                    if extras - self.provided[name]:
                        self.gap(name, "unverified_extra")
                    for requested in ["", *sorted(extras & self.provided[name])]:
                        key = (name, requested)
                        if key not in scheduled:
                            if len(scheduled) >= _MAX_PINS * (_MAX_EXTRAS + 1) + 1:
                                raise _Limit
                            scheduled.add(key)
                            pending.append(key)
            else:
                return edges


def roots_compatible(roots: bytes, pins: dict[str, str], *, environment: dict[str, str]) -> bool:
    """Preflight direct declarations only. Transitive pins and extras need release metadata later."""
    if not pins or len(pins) > _MAX_PINS:
        return False
    graph = _Graph(environment, None)
    try:
        for name, version in pins.items():
            if (_name(name) != name or not isinstance(version, str) or len(version) > 160
                    or str(Version(version)) != version):
                return False
            graph.pins[name] = (None, version, set())
        graph.roots(roots)
        selected = graph.select(_ROOT, "")
    except (_Limit, ValueError, RecursionError, OverflowError):
        return False
    return bool(selected) and not graph.reasons


def enrich(bom: dict, inventory: dict, roots: bytes, *, lookup_release) -> dict:
    """Return a separate CycloneDX projection. Never promote declaration coverage."""
    result, metadata = deepcopy(bom), deepcopy(inventory)
    result.setdefault("metadata", {})["component"] = {"type": "application", "name": "project", "bom-ref": _ROOT}
    components = result["components"]
    graph = _Graph(metadata.get("environment", {}), lookup_release)
    original = set(metadata.get("reasons", []))
    if original - {_CLOSURE}:
        graph.reasons.add("pin_inventory_incomplete")
    edges = {_ROOT: set()}
    if (metadata.get("provider") != "pinned_requirements" or not isinstance(graph.environment, dict)
            or result.get("dependencies")):
        graph.reasons.add("pin_inventory_incomplete")
    else:
        try:
            graph.index(components)
            graph.roots(roots)
            edges = graph.traverse()
        except _Limit:
            graph.reasons.add("pin_graph_limit")
    reached = set(edges) - {_ROOT}
    if not edges[_ROOT]:
        graph.reasons.add("no_active_roots")
    if len(reached) != len(components):
        graph.reasons.add("unreachable_pin")
    refs = {name: pin[0] for name, pin in graph.pins.items()}
    refs[_ROOT] = _ROOT
    # In CycloneDX an explicit empty dependsOn array describes a leaf. A
    # missing release or unverified declaration cannot establish that fact.
    result["dependencies"] = [{"ref": refs[parent], "dependsOn": sorted(refs[name] for name in edges[parent])}
                              for parent in sorted(edges, key=refs.get)
                              if parent == _ROOT or edges[parent] or parent not in graph.uncertain]
    metadata["pin_graph"] = {
        "status": "incomplete" if graph.reasons else "resolved", "reasons": sorted(graph.reasons),
        "pins": len(components), "roots": len(edges[_ROOT]), "reachable": len(reached),
        "metadata_checked": graph.checked, "edges": sum(map(len, edges.values())),
    }
    metadata["reasons"] = sorted(original | graph.reasons | {_CLOSURE})
    metadata["completeness"] = "unknown" if metadata.get("completeness") == "unknown" else "partial"
    metadata.setdefault("issues", []).extend({"reason": reason} for reason in sorted(graph.reasons - original))
    result["depreach"] = metadata
    return result
