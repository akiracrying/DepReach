"""Bind a trusted IL capture to a selected NuGet restore and independent review."""
from collections import Counter
import re

from packageurl import PackageURL

from scripts import nuget_assets, polyglot
from scripts.review_catalog import _ID, _SHA, _exact, _text


_GAPS = frozenset({"reflection", "virtual_dispatch", "interface_dispatch", "indirect_call", "unsupported_call",
                   "unresolved_call", "missing_body", "exception_handler", "unsupported_il",
                   "class_initialization", "access_unverified"})
_ASSEMBLY = re.compile(
    r"([A-Za-z0-9_][A-Za-z0-9._-]{0,99}), Version=([0-9.]+), "
    r"Culture=[A-Za-z][A-Za-z0-9-]{0,63}, PublicKeyToken=(?:null|[a-f0-9]{16})")
_GUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
_PRIMITIVES = frozenset("Boolean Char SByte Byte Int16 UInt16 Int32 UInt32 Int64 UInt64 Single Double "
                         "String IntPtr UIntPtr Object".split())
_MAIN = frozenset(f"static {result}({args})" for result in ("Void", "Int32") for args in ("", "String[]"))
_SYMBOL = {"owner", "name", "signature"}
ENTRY_SCOPES = {1: "dotnet_entry_static_v1", 2: "dotnet_entry_static_v2"}


def _check(ok):
    if not ok:
        raise ValueError


def _headers(il, review, input_digest, il_digest):
    common = {"schema_version", "format", "target"}
    version = il["schema_version"]
    _check(type(version) is int and version in ENTRY_SCOPES)
    review_keys = common | {"il_sha256", "entry_sha256", "libraries", "targets"}
    if version == 2:
        review_keys.add("entry")
    _check(_exact(il, common | {"input_sha256", "assemblies"})
           and _exact(review, review_keys))
    for doc, kind in ((il, "il"), (review, "review")):
        _check(doc["format"] == "depreach.dotnet." + kind and type(doc["schema_version"]) is int
               and doc["schema_version"] == version)
    _check(_text(input_digest, 64, _SHA) and input_digest == il["input_sha256"]
           and _text(il_digest, 64, _SHA) and il_digest == review["il_sha256"])
    target = il["target"]
    _check(_text(target, 257) and target == review["target"])
    tfm, slash, rid = target.partition("/")
    _check(tfm in ("net8.0", "net9.0", "net10.0") and nuget_assets.valid_target(tfm, rid if slash else None))


def _assembly(identity):
    _check(_text(identity, 256))
    match = _ASSEMBLY.fullmatch(identity)
    _check(match)
    name, version = match.groups()
    _check(".." not in name and not name.endswith("."))
    values = version.split(".")
    _check(len(values) == 4 and all(len(v) <= 5 and str(int(v)) == v and int(v) <= 65535 for v in values))
    return name, version


def _identifier(value):
    # Match the IL reader's UTF-16 letter/digit categories without Python's XID normalization.
    return (0 < len(value) <= 256 and not value[0].isdecimal()
            and all(ord(c) <= 0xFFFF and (c == "_" or c.isalpha() or c.isdecimal()) for c in value))


def _symbol(method):
    owner, name, signature = (method[k] for k in ("owner", "name", "signature"))
    _check(_text(owner, 512))
    outer, *nested = owner.split("+")
    _check(len(nested) < 32 and all(_identifier(part) for part in outer.split(".") + nested))
    _check(_text(name, 256) and (name in (".ctor", ".cctor") or _identifier(name)))
    _check(_text(signature, 1024) and signature.endswith(")"))
    kind, _, tail = signature[:-1].partition(" ")
    result, opening, args = tail.partition("(")
    values = args.split(",") if args else []
    _check(kind in ("static", "instance") and opening and len(values) <= 64)
    _check(result == "Void" or result.removesuffix("[]") in _PRIMITIVES)
    _check(all(param.removesuffix("[]") in _PRIMITIVES for param in values))
    if name == ".ctor":
        _check(kind == "instance" and result == "Void")
    elif name == ".cctor":
        _check(signature == "static Void()")
    return owner, name, signature


def entry_scope(method):
    """The PE token chooses the method. Its spelling determines the approval format."""
    _, name, signature = _symbol(method)
    _check(name not in (".ctor", ".cctor") and signature in _MAIN)
    return ENTRY_SCOPES[1 if name == "Main" else 2]


def _declarations(il, review):
    rows = il["assemblies"]
    _check(type(rows) is list and 2 <= len(rows) <= 65)
    assemblies, methods, digests = {}, {}, {}
    names, ids = set(), set()
    entry, remaining = None, 100_000
    for i, row in enumerate(rows):
        _check(_exact(row, {"id", "sha256", "mvid", "entry", "methods"}))
        identity, digest, mvid = row["id"], row["sha256"], row["mvid"]
        name, _ = _assembly(identity)
        _check(name.lower() not in names and _text(digest, 64, _SHA) and digest not in digests)
        _check(_text(mvid, 36, _GUID) and mvid not in ids and int(mvid.replace("-", ""), 16) != 0)
        if not i:
            _check(digest == review["entry_sha256"] and type(row["entry"]) is int)
        else:
            _check(row["entry"] is None)
        names.add(name.lower())
        ids.add(mvid)
        assemblies[identity] = row
        digests[digest] = identity
        tokens = set()
        _check(type(row["methods"]) is list and 1 <= len(row["methods"]) <= 20_000 - len(methods))
        for method in row["methods"]:
            _check(_exact(method, _SYMBOL | {"token", "calls", "gaps"}))
            token, calls, gaps = method["token"], method["calls"], method["gaps"]
            _check(type(token) is int and 0x06000001 <= token <= 0x06ffffff and token not in tokens)
            tokens.add(token)
            key = identity, *_symbol(method)
            _check(key not in methods)
            _check(type(gaps) is list and len(gaps) <= len(_GAPS) and len(gaps) == len(set(gaps))
                   and set(gaps) <= _GAPS)
            _check(type(calls) is list and len(calls) <= remaining and (not calls or "missing_body" not in gaps))
            remaining -= len(calls)
            if token == row["entry"]:
                _check("missing_body" not in gaps and entry_scope(method) == ENTRY_SCOPES[il["schema_version"]])
                if il["schema_version"] == 2:
                    approved = review["entry"]
                    _check(_exact(approved, _SYMBOL | {"token"}) and type(approved["token"]) is int
                           and all(approved[k] == method[k] for k in approved))
                entry = key
            methods[key] = method
    _check(entry is not None)
    return entry, assemblies, methods, digests


def _edges(methods):
    for method in methods.values():
        offsets = set()
        for call in method["calls"]:
            _check(_exact(call, _SYMBOL | {"assembly", "offset", "opcode"}))
            key = call["assembly"], call["owner"], call["name"], call["signature"]
            _check(key in methods and call["name"] != ".cctor")
            offset, op = call["offset"], call["opcode"]
            _check(type(offset) is int and 0 <= offset < 2**31 and offset not in offsets)
            offsets.add(offset)
            _check(op in ("call", "newobj", "callvirt"))
            if op == "newobj":
                _check(call["name"] == ".ctor")
            if op == "callvirt":
                _check(call["name"] != ".ctor" and call["signature"].startswith("instance "))


def _assets(assets, target):
    """Use the same graph as inventory. Flat library records cannot supply a missing edge."""
    inventory = polyglot._Inventory("nuget-assets", True)
    nuget_assets.project(inventory, assets, polyglot._ROOT)
    _check(not inventory.reasons)
    packages = nuget_assets._libraries(assets["targets"][target])
    libraries = nuget_assets._libraries(assets["libraries"])
    selected, basenames = {}, Counter()
    for key, (_, _, _, row) in packages.items():
        name, version, _, library = libraries[key]
        purl = PackageURL(type="nuget", name=name, version=version).to_string()
        ref = nuget_assets.component_ref(target, name, version)
        selected[purl] = ref, row, library
        # Two selected packages can supply the same assembly. The restore
        # export does not identify which file won a later output collision.
        runtime = row.get("runtime", {})
        _check(type(runtime) is dict)
        for path in runtime:
            _check(_text(path, 1024) and "\\" not in path)
            basenames[path.rsplit("/", 1)[-1].casefold()] += 1
    return selected, basenames


def _runtime_asset(asset, identity, target, row, library, basenames):
    """Matching paths are metadata only. No path in the restore is opened."""
    name, version = _assembly(identity)
    _check(_text(asset, 512))
    parts = asset.split("/")
    if len(parts) == 5:
        rid = target.partition("/")[2]
        _check(rid and parts[:2] == ["runtimes", rid])
        parts = parts[2:]
    _check(len(parts) == 3 and parts[0] == "lib" and nuget_assets.valid_target(parts[1], None)
           and parts[2] == name + ".dll" and basenames[parts[2].casefold()] == 1)
    runtime, files = row["runtime"], library["files"]
    _check(type(runtime) is dict and type(runtime[asset]) is dict and type(files) is list and asset in files)
    # The assembly version is independent of the NuGet package and file versions.
    meta = runtime[asset]
    _check(meta.get("assemblyVersion", version) == version
           and all(k == "assemblyVersion" or k.lower() != "assemblyversion" for k in meta))
    _check(all(_text(path, 1024) for path in files))
    _check(sum(path.casefold() == asset.casefold() for path in files) == 1)


def _bindings(review, selected, basenames, digests, methods):
    libs = review["libraries"]
    _check(type(libs) is list and len(libs) == len(digests) - 1)
    refs, owners = {}, {}
    for item in libs:
        _check(_exact(item, {"purl", "asset", "sha256"}))
        purl, digest = item["purl"], item["sha256"]
        identity = digests[digest]
        _check(digest != review["entry_sha256"] and identity not in refs)
        ref, row, library = selected[purl]
        _runtime_asset(item["asset"], identity, review["target"], row, library, basenames)
        refs[identity] = ref
        owners[digest] = purl
    targets = review["targets"]
    _check(type(targets) is list and 1 <= len(targets) <= 256)
    seen = set()
    for item in targets:
        _check(_exact(item, _SYMBOL | {"purl", "sha256", "advisory"}))
        _check(_text(item["advisory"], 192, _ID) and owners[item["sha256"]] == item["purl"])
        key = digests[item["sha256"]], item["owner"], item["name"], item["signature"]
        _check(key in methods and item["name"] != ".cctor" and (key, item["advisory"]) not in seen)
        seen.add((key, item["advisory"]))
    return refs


def validate(assets: dict, il: dict, review: dict, *, input_sha256: str, il_sha256: str) -> dict:
    """Digests must be taken from the exact bytes used for each parsed input."""
    try:
        _headers(il, review, input_sha256, il_sha256)
        entry, assemblies, methods, digests = _declarations(il, review)
        _edges(methods)
        selected, basenames = _assets(assets, il["target"])
        refs = _bindings(review, selected, basenames, digests, methods)
        return {"entry": entry, "methods": methods, "assemblies": assemblies, "refs": refs,
                "targets": review["targets"], "target": il["target"]}
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, AttributeError):
        raise ValueError("invalid_dotnet_capture") from None
