"""Bind protected LuaRocks dependency metadata to exact, scope-specific lock entries."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json

from packageurl import PackageURL

from scripts import luarocks_lock, polyglot, purl_catalog, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.go_graph import _cyclic
from scripts.review_catalog import _SHA, _exact, _text


_FILE = "luarocks.lock"
_REGISTRY = purl_catalog.REGISTRIES["luarocks"]
_ROLES = {"dependencies": "runtime", "build_dependencies": "build", "test_dependencies": "test"}
_COUNTS = {"locked", "approved", *_ROLES.values(), "interpreter", "roots", "edges", "missing", "undeclared"}
_PROPERTIES = ("scope", "root", "requirements")
_MAX_LINKS = 50_000
_MAX_METADATA = 16 * 1024 * 1024


@dataclass(frozen=True)
class _Rock:
    pkg: PackageURL
    root: bool
    requires: dict[str, str] | None
    missing: int = 0


def _approved(approval, lock, raw):
    if approval is None:
        return {}, None
    receipt, digest = approval
    require(_exact(receipt, {"schema", "lock_sha256", "registry", "packages"})
            and type(receipt["schema"]) is int and receipt["schema"] == 1
            and receipt["registry"] == _REGISTRY and _text(digest, 64, _SHA)
            and receipt["lock_sha256"] == hashlib.sha256(raw).hexdigest()
            and type(receipt["packages"]) is list and 0 < len(receipt["packages"]) <= sum(map(len, lock.values())))
    selected = {}
    remaining = _MAX_LINKS
    for row in receipt["packages"]:
        require(_exact(row, {"scope", "purl", "root", "dependencies"})
                and type(row["scope"]) is str and row["scope"] in lock and type(row["root"]) is bool)
        pkg = purl_catalog.coordinate(row["purl"])
        scope, name = row["scope"], purl_catalog.name(pkg)
        require(pkg.type == "luarocks" and name != "lua" and lock[scope].get(name) == pkg.version
                and (scope, name) not in selected)
        requires = None
        if row["dependencies"] is not None:
            require(type(row["dependencies"]) is list and len(row["dependencies"]) <= remaining)
            remaining -= len(row["dependencies"])
            requires = {}
            for dep in row["dependencies"]:
                require(_exact(dep, {"name", "requirement"}) and luarocks_lock.valid_name(dep["name"])
                        and dep["name"] not in requires)
                requires[dep["name"]] = dep["requirement"]
        selected[scope, name] = _Rock(pkg, row["root"], requires)
    build = {"schema": 1, "lock_sha256": receipt["lock_sha256"], "registry": _REGISTRY, "build_sha256": digest}
    return selected, build


def _reasons(counts, unrooted):
    reasons = {"luarocks_installation_unverified"}
    if not counts["approved"]:
        reasons.add("luarocks_registry_unapproved")
    if unrooted:
        reasons.add("luarocks_roots_unknown")
    if counts["locked"] > counts["approved"] + counts["interpreter"]:
        reasons.add("luarocks_unapproved_rock")
    if counts["interpreter"]:
        reasons.add("luarocks_interpreter_unverified")
    if counts["missing"]:
        reasons.add("luarocks_dependency_unresolved")
    if counts["undeclared"]:
        reasons.add("luarocks_dependencies_undeclared")
    return reasons


def _encode(requires, missing):
    return json.dumps({"requires": requires, "missing": missing}, sort_keys=True, separators=(",", ":"))


def _project(inv, selected, counts, *, lock=None):
    """Build only same-scope edges. On replay every named target must have been retained."""
    refs = {key: f"depreach:luarocks:{i}" for i, key in enumerate(sorted(selected), 1)}
    edges = {ref: set() for ref in refs.values()}
    unrooted = {scope for scope, _ in refs}
    remaining = _MAX_METADATA
    counts.update(approved=len(selected), roots=0, edges=0, undeclared=0, missing=0)
    for (scope, name), ref in refs.items():
        rock = selected[scope, name]
        missing = rock.missing
        resolved = None if rock.requires is None else {}
        for child, requirement in (rock.requires or {}).items():
            target = scope, child
            if target not in selected:
                # A known lock entry must satisfy the declaration even if its
                # origin was not approved. Retain no excluded names or versions.
                require(lock is not None)
                if child in lock[scope]:
                    require(luarocks_lock.satisfies(lock[scope][child], requirement))
                else:
                    luarocks_lock.validate_requirement(requirement)
                missing += 1
                continue
            require(luarocks_lock.satisfies(selected[target].pkg.version, requirement))
            resolved[child] = requirement
            edges[ref].add(refs[target])
        data = _encode(resolved, missing)
        remaining -= len(data)
        require(remaining >= 0)
        inv.add(rock.pkg, ref=ref, scope=scope, root=str(rock.root).lower(), requirements=data)
        if rock.root:
            unrooted.discard(scope)
            inv.link(polyglot._ROOT, [ref])
            counts["roots"] += 1
        for child_ref in edges[ref]:
            inv.link(ref, [child_ref])
        counts["edges"] += len(edges[ref])
        counts["missing"] += missing
        counts["undeclared"] += int(rock.requires is None)
    require(not _cyclic(edges))
    inv.reasons.update(_reasons(counts, unrooted))


def project(inv, text, raw, *, approval=None):
    require(inv.provider == "luarocks" and (approval is None or inv.include_dev)
            and len(raw) <= polyglot._LIMIT and text == raw.decode("utf-8-sig"))
    lock = luarocks_lock.read_lock(text)
    selected, build = _approved(approval, lock, raw)
    counts = {role: len(lock.get(scope, {})) for scope, role in _ROLES.items()}
    counts.update(locked=sum(counts.values()), interpreter=sum("lua" in section for section in lock.values()))
    _project(inv, selected, counts, lock=lock)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["luarocks_counts"] = counts
    inventory["luarocks_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == _FILE)
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("luarocks", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="luarocks"), None


def package(item):
    require(type(item) is dict and item.get("type") == "library")
    pkg = purl_catalog.coordinate(item.get("purl"))
    require(pkg.type == "luarocks" and item.get("group") == pkg.namespace
            and ("group" in item) == bool(pkg.namespace)
            and item.get("name") == pkg.name and item.get("version") == pkg.version
            and luarocks_lock.purl(purl_catalog.name(pkg), pkg.version) == item["purl"])
    return pkg


def _decode(item):
    props = item.get("properties")
    require(type(props) is list and len(props) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + key
                    for p, key in zip(props, _PROPERTIES)))
    scope, root, data = (p["value"] for p in props)
    require(type(scope) is str and scope in _ROLES and root in ("true", "false")
            and type(data) is str and len(data) <= _MAX_METADATA and data.count("{") <= 2
            and "[" not in data and data.count(":") <= _MAX_LINKS + 2)
    try:
        info = json.loads(data, object_pairs_hook=polyglot._unique, parse_constant=polyglot._invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid LuaRocks dependency evidence") from None
    require(_exact(info, {"requires", "missing"}))
    deps, missing = info["requires"], info["missing"]
    require(type(missing) is int and 0 <= missing <= _MAX_LINKS)
    if deps is None:
        require(not missing)
    else:
        require(type(deps) is dict and len(deps) <= _MAX_LINKS - missing
                and all(luarocks_lock.valid_name(key) and type(value) is str for key, value in deps.items()))
    require(data == _encode(deps, missing))
    return scope, root == "true", deps, missing


def details(item):
    scope, root, deps, _ = _decode(item)
    return {"scope": scope, "root": root, "dependencies_known": deps is not None}


def _restore(bom, counts):
    selected = {}
    per_scope = Counter()
    remaining = _MAX_METADATA
    links = _MAX_LINKS
    for item in bom["components"]:
        pkg = package(item)
        scope, root, deps, missing = _decode(item)
        key = scope, purl_catalog.name(pkg)
        per_scope[scope] += 1
        remaining -= len(item["properties"][-1]["value"])
        links -= missing + len(deps or {})
        require(key not in selected and remaining >= 0 and links >= 0)
        selected[key] = _Rock(pkg, root, deps, missing)
    # A lock cannot mix unqualified and namespaced copies of the same rock in one scope.
    interpreter_slots = {scope for scope, role in _ROLES.items() if per_scope[scope] < counts[role]}
    for (scope, _), rock in selected.items():
        if rock.pkg.namespace:
            require((scope, rock.pkg.name) not in selected)
            if rock.pkg.name == "lua":
                interpreter_slots.discard(scope)
    require(all(per_scope[scope] <= counts[role] for scope, role in _ROLES.items())
            and counts["interpreter"] <= len(interpreter_slots))
    return selected


def validate_saved(saved, bom, include_dev):
    """Reconstruct roots, scopes, dependency links and constraints without the original source."""
    counts = saved["luarocks_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and n >= 0 for n in counts.values())
            and counts["approved"] + counts["interpreter"] <= counts["locked"] <= 10_000
            and counts["locked"] == sum(counts[role] for role in _ROLES.values())
            and counts["edges"] + counts["missing"] <= _MAX_LINKS
            and saved["provider"] == "luarocks" and saved["update"] == "not_requested"
            and _text(saved["manifest"], 4096) and saved["manifest"].rsplit("/", 1)[-1] == _FILE
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and type(bom["components"]) is list and len(bom["components"]) == counts["approved"]
            and type(bom["version"]) is int and type(bom["dependencies"]) is list
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    build = saved.get("luarocks_build")
    if "luarocks_build" in saved:
        require(include_dev and counts["approved"] and saved["manifest"] == _FILE
                and _exact(build, {"schema", "lock_sha256", "registry", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["registry"] == _REGISTRY and build["lock_sha256"] == saved["input_sha256"]
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"])
    inv = polyglot._Inventory("luarocks", include_dev=include_dev)
    rebuilt = counts.copy()
    _project(inv, _restore(bom, counts), rebuilt)
    expected = inv.export(b"")
    reasons = expected.pop("depreach")["reasons"]
    require(rebuilt == counts and expected == bom and saved["inventory_reasons"] == reasons
            and saved["luarocks_graph_sha256"] == snapshot_graph.digest(
                bom, saved["input_sha256"], counts, reasons, build))
