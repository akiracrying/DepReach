"""Offline Express handler review against one selected, lock-bound npm export."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import express_entries as entries, express_imports as imports, express_paths as paths
from scripts import node_reviewed as reviewed
from scripts.javascript_syntax import _identifier_text, _literal
from scripts.node_entrypoints import validate_entry_files
from scripts.node_resolution import NodeResolver
from scripts.npm_inventory import read_npm_inventory
from scripts.npm_paths import InstallationPaths, instance_ref
from scripts.npm_sources import prepare_npm_sources
from scripts.reach_entrypoints import _file, _root


def _result(status, reason=None, **evidence):
    return dict(status=status, reasons=[reason] if reason else [], runtime_proven=False,
                is_reachable=None, limitations=[
                    "Static calls and locked installations only. Deployment, runtime dispatch and "
                    "exploitability are unverified."], **evidence)


def _inventory(root, expected):
    if _file(root / "package.json", 8 << 20) is None:
        raise ValueError
    if (_file(root / "npm-shrinkwrap.json", 8 << 20) is None
            and _file(root / "package-lock.json", 8 << 20) is None):
        raise ValueError
    inv = read_npm_inventory(root)
    if (inv["input_sha256"] != expected or not inv["tree_complete"] or inv["omitted"]
            or len(inv["instances"]) > 256):
        raise ValueError
    return inv


def _installation(inventory, target, ref):
    if len(ref) > 2048:
        return None
    path, = InstallationPaths(inventory).for_finding(dict(purl=target.purl, component_refs=[ref]))
    return path if path["status"] == "resolved" else None


def _resolve(root, source, caller, target, package, ref, inventory, cache):
    if any(item["source_kind"] != "registry_tarball" for item in inventory["instances"]):
        return _result("unsupported", "non_registry_tree")
    installation = None if ref == "auto" else _installation(inventory, target, ref)
    if ref != "auto" and installation is None:
        return _result("unknown", "unverified_installation")
    with TemporaryDirectory(prefix="dr-express-") as directory:
        work = Path(directory).resolve()
        if work.is_relative_to(root.resolve()) or work.is_relative_to(cache.resolve()):
            raise ValueError
        sources = prepare_npm_sources(inventory, work / "sources", archive_cache=cache, jobs=1,
                                      offline=True, bind_sources=True)
        if not sources["complete"]:
            return _result("unknown", "archive_evidence_unavailable")
        profile = "node24-strip" if reviewed.typescript_entry(source) else None
        resolver = NodeResolver(inventory, sources, typescript=profile)
        app = resolver.templates[resolver.roots[""]]
        if (app["contents"].get(source) != caller.syntax.raw or app["warnings"] or app["errors"]
                or sha256(app["contents"]["package.json"]).hexdigest() != inventory["manifest_sha256"]):
            return _result("unknown", "application_capture_mismatch")
        if resolver._file(source)["module_format"] != "esm":
            return _result("unsupported", "application_format")
        resolved = resolver.resolve("", source, package, mode="import")
        if resolved["status"] != "resolved":
            return _result("unsupported" if resolved["status"] in {"unsupported", "builtin"} else "unknown",
                           "package_resolution_failed")
        location = resolved["instance"]
        actual = instance_ref(location)
        if (not location or ref not in ("auto", actual) or resolved["purl"] != target.purl
                or reviewed._identity(location, resolver.instances) != target.purl
                or resolved["relative_file"] != target.relative_file):
            return _result("unknown", "resolved_target_mismatch")
        if ref == "auto":
            ref = actual
            installation = _installation(inventory, target, ref)
            if installation is None:
                return _result("unknown", "unverified_installation")
        if resolved["module_format"] != "esm":
            return _result("unsupported", "package_format")
        record, = [s for s in sources["sources"] if s["location"] == location]
        template = resolver.templates[resolver.roots[location]]
        if (template["warnings"] or template["errors"] or template["sha256"] != record["capture_sha256"]
                or record["provenance"] != "npm_lockfile_verified_tarball"
                or record["integrity_algorithm"] not in {"sha256", "sha384", "sha512"}
                or resolved["source_sha256"] != target.module_source_sha256):
            return _result("unknown", "module_capture_mismatch")
        module = entries._capture(Path(record["source"]), target.relative_file, "app")
        if (module.syntax.raw != template["contents"][target.relative_file] or paths._binding_error(module)):
            return _result("unknown", "invalid_module")
        function = imports._export(module, target.qualified_name, target.start_byte)
        if (function is None or sha256(module.syntax.raw[function.start_byte:function.end_byte]).hexdigest()
                != target.source_sha256):
            return _result("unknown", "unverified_export")
        return _result("path_found", installation=installation, target=asdict(target),
                       archive_sha256=record["archive_sha256"], component_ref=ref,
                       resolution_profile=resolved["profile"],
                       path=[dict(source=target.relative_file, component_ref=ref,
                                  name=target.qualified_name, **paths._position(function))])


def _namespace(caller, package):
    raw = caller.syntax.raw
    statements = [node for node in caller.syntax.tree.root_node.named_children
                  if node.type == "import_statement"
                  and _literal(node.child_by_field_name("source"), raw) != "express"]
    if len(statements) != 1:
        return None
    statement = statements[0]
    parts = entries._children(statement)
    if (len(parts) != 2 or parts[0].type != "import_clause"
            or _literal(statement.child_by_field_name("source"), raw) != package
            or any(child.type == "type" for child in statement.children)):
        return None
    clause = entries._children(parts[0])
    if len(clause) != 1 or clause[0].type != "namespace_import":
        return None
    binding, = entries._children(clause[0])
    name = entries._name(binding, raw)
    if not paths._valid_name(name) or name == "arguments" or not entries._stable(caller, name):
        return None
    declaration, = caller.root.bindings[name]
    if declaration["kind"] != "import" or declaration["start_byte"] != binding.start_byte:
        return None
    for _, write in caller.writes:
        if entries._name(write.child_by_field_name("object"), raw) == name:
            return None
    return name, statement


def _namespace_call(caller, call, local, target):
    member, _ = entries._call(call)
    if (member is None or member.type != "member_expression"
            or any(child.type in {"optional_chain", "?."} for child in member.children)):
        return False
    obj = member.child_by_field_name("object")
    prop = member.child_by_field_name("property")
    if (entries._name(obj, caller.syntax.raw) != local or prop is None or prop.type != "property_identifier"
            or _identifier_text(prop, caller.syntax.raw) != target):
        return False
    # Block functions can introduce an additional binding under Annex B.
    scope = caller.node_scopes[obj.id]
    for _ in range(128):
        if scope is caller.root:
            return True
        if scope is None or scope.dynamic or local in scope.bindings or (id(scope), local) in caller.annex_b_names:
            return False
        scope = scope.parent
    return False


def review(root, *, source, source_sha256, app, handler, catalog, target_index, component_ref,
           inventory_sha256, archive_cache, via=None):
    """Check a pinned npm export directly or through one explicitly named local helper."""
    try:
        if (not isinstance(catalog, reviewed.ReviewedCatalog) or type(target_index) is not int
                or not 1 <= target_index <= len(catalog.targets)
                or not all(paths._valid_name(name) for name in (app, handler))
                or (via is not None and (not paths._valid_name(via) or via == handler))
                or not isinstance(component_ref, str) or not 1 <= len(component_ref) <= 2048):
            return _result("unknown", "invalid_selection")
        target = catalog.targets[target_index - 1]
        package, _ = reviewed._package(target.purl)
        if (package == "express" or not paths._valid_name(target.qualified_name)
                or not source.endswith((".js", ".mjs", ".ts", ".mts"))):
            return _result("unsupported", "unsupported_selection")
        root, cache = _root(root), _root(archive_cache)
        if cache.resolve().is_relative_to(root.resolve()):
            raise ValueError
        if validate_entry_files([source]) != [source]:
            raise ValueError
        before = imports._identity(root, source)
        caller = entries._capture(root, source, app)
        # The parser stores native separators. Compare exact strings after validating
        # the POSIX key so Windows path equality cannot hide a case mismatch.
        if (caller.syntax.file != str(Path(source)) or caller.facts["source_sha256"] != source_sha256
                or len(caller.syntax.raw) != before[2]):
            return _result("unknown", "source_mismatch")
        error = paths._binding_error(caller)
        if error:
            return _result("unknown", error)
        routes, gaps, functions = entries._discover(caller, app)
        selected = [dict(row, source=source) for row in routes if row["handler"] == handler]
        if gaps or not selected:
            return _result("unknown", "unverified_registration")
        imported = imports._import(caller, package, target.qualified_name)
        namespace = imported is None
        if namespace:
            imported = _namespace(caller, package)
        if imported is None:
            return _result("unknown", "unverified_import")
        local, statement = imported
        budget = iter(range(paths.MAX_CALLS))
        definition = functions[handler]
        path = [dict(source=source, name=handler, **paths._position(definition))]
        calls = []
        if via is not None:
            helpers = paths._definitions(caller)
            # A verified arrow may be the registration root, never the helper.
            helpers[handler] = definition
            prefix = paths._search(caller, helpers, handler, definition.start_byte, via,
                                   1, budget, {}, "call_limit")
            if prefix["status"] != "path_found":
                reason = "call_limit" if "call_limit" in prefix["reasons"] else "unverified_helper"
                return _result("unknown", reason)
            path = [dict(source=source, **step) for step in prefix["path"]]
            edge, = prefix["calls"]
            calls.append(dict(source=source, local=via, **edge))
            definition = helpers[via]
        for call in paths._calls(definition):
            if next(budget, None) is None:
                return _result("unknown", "call_limit")
            if namespace:
                if _namespace_call(caller, call, local, target.qualified_name):
                    break
            elif paths._callee(caller, call) == (local, None):
                break
        else:
            return _result("unknown", "no_supported_direct_call")
        inventory = _inventory(root, inventory_sha256)
        report = _resolve(root, source, caller, target, package, component_ref, inventory, cache)
        if report["status"] != "path_found":
            return report
        if _inventory(root, inventory_sha256) != inventory or before != imports._identity(root, source):
            return _result("unknown", "source_mismatch")
        report["path"] = path + report["path"]
        callee = f"{local}.{target.qualified_name}" if namespace else local
        calls.append(dict(source=source, caller=via or handler, local=callee, callee=target.qualified_name,
                          component_ref=report["component_ref"], **paths._position(call)))
        report.update(routes=selected, calls=calls, source_sha256=source_sha256, inventory_sha256=inventory_sha256,
                      catalog_sha256=catalog.sha256, target_index=target_index,
                      import_site=dict(source=source, package=package, local=local,
                                       exported=target.qualified_name, **paths._position(statement)))
        return report
    except (ImportError, RuntimeError):
        return _result("unknown", "analysis_unavailable")
    except (OSError, ValueError, LookupError, TypeError, AttributeError, OverflowError):
        return _result("unknown", "invalid_or_limited_input")
