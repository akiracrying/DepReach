"""Validate recorded build witnesses before projecting anonymous ranking features.

The saved CI directory must come from a trusted run. These checks detect
inconsistent evidence without reading source files or re-running a build.
"""
from collections import Counter
from types import SimpleNamespace

from packageurl import PackageURL

from scripts.discovery import DependencyPaths
from scripts.osv import package_key
from scripts.reach_explain import _check, _hash, _int, _reasons, _same
from scripts.review_catalog import _ID, _text


# Adapter, provider, root input, package type and supported evidence schema.
_PROFILES = {
    "go": ("go-list", "go-deps.json", "golang", "go_main_static_v1"),
    "jvm": ("maven-tree", "maven-deps.json", "maven", "jvm_main_static_v1"),
    "dotnet": ("nuget-assets", "project.assets.json", "nuget", "dotnet_entry_static_v1"),
    "rust": ("cargo", "Cargo.lock", "cargo", "rust_entry_static_v1"),
    "php": ("composer", "composer.lock", "composer", "php_psr4_static_v1"),
    "ruby": ("bundler", "Gemfile.lock", "gem", "ruby_singleton_static_v1"),
    "dart": ("pub", "pubspec.lock", "pub", "dart_main_static_v1"),
    "swift": ("swift", "Package.resolved", "swift", "swift_sil_static_v1"),
    "erlang": ("rebar", "rebar.lock", "hex", "erlang_beam_static_v1"),
    "elixir": ("hex", "mix.lock", "hex", "elixir_beam_static_v1"),
    "gleam": ("gleam", "manifest.toml", "hex", "gleam_beam_static_v1"),
    "deno": ("deno", "deno.lock", "npm", "deno_esm_static_v1"),
    "julia": ("julia", "Manifest.toml", "julia", "julia_module_static_v1"),
    "haskell": ("cabal", "cabal-plan.json", "hackage", "haskell_core_static_v1"),
    "ocaml": ("opam", "opam-switch.export", "opam", "ocaml_typed_static_v1"),
    "cpp": ("conan", "conan.lock", "conan", "cpp_clang_elf_static_v1"),
    "r": ("renv", "renv.lock", "cran", "r_namespace_static_v1"),
}
_GRADLE = ("gradle", "gradle.lockfile", "maven", "gradle_main_static_v1")
_BUILD_INPUTS = {name: name + "_build" for name in ("cargo", "gradle", "pub", "swift")}
_MOBILE = {"dart", "swift"}
_SELECTIONS = _MOBILE | {"erlang", "elixir", "gleam", "deno", "r", "julia", "haskell", "ocaml", "cpp"}
_FIELDS = {"status", "is_reachable", "calls_evaluated", "runtime_proven", "reasons", "witnesses"}
_WITNESS = {"advisory", "component_ref", "steps"}
_VALUE = {"reachable": True, "no_path_found": False, "unknown": None, "unsupported": None}
_INVENTORY_GAPS = {
    "go": set(), "dotnet": set(), "jvm": {"maven_tree_coverage_not_verified"},
    "rust": {"cargo_features_and_target_unknown"}, "php": {"composer_platform_not_verified"},
    "ruby": {"version_ranges_not_validated", "bundler_platform_selection_unknown"},
}


def _policy(language, summary, project, rows):
    """Check adapter-specific gaps before replaying the single-build gate."""
    # These profiles derive inventory gaps from their validated build selections.
    if language not in _SELECTIONS:
        gaps = ({"gradle_dependency_graph_unknown"} if project["provider"] == "gradle"
                else set(_INVENTORY_GAPS[language]))
        if language == "php" and "composer_platform_requirement_unmodeled" in project["inventory_reasons"]:
            gaps.add("composer_platform_requirement_unmodeled")
        _check(project["inventory_reasons"] == sorted(gaps)
               and project["completeness"] == ("partial" if gaps else "complete"))
    validate_policy(summary, rows)


def validate_policy(summary, rows):
    """Recompute decisions from original CI facts even if no candidate reaches the queue."""
    from scripts import ci, risk

    policy = summary["policy"]
    _check(policy["fail_on"] in ("never", "any", "high", "critical")
           and type(policy["require_complete"]) is bool and policy["new_only"] is False
           and not {"comparison", "supply_chain", "migration", "mitigation_control",
                    "scan_exit_codes", "scan_exit_code"}.intersection(summary))
    args = SimpleNamespace(fail_on=policy["fail_on"], require_complete=policy["require_complete"],
                           new_only=False, signals=None, fail_on_kev=False)
    args.signals = risk.restore(summary, rows)
    if args.signals is not None:
        args.fail_on_kev = summary["risk"]["fail_on_kev"]
    expected = {key: summary[key] for key in ("projects", "skipped", "errors")}
    ci._summarize(expected, rows, args)
    for key in expected.keys() - {"projects", "skipped", "errors"}:
        _same(summary[key], expected[key])


def _row(language, stats, row, paths, package_type, gradle):
    pkg = PackageURL.from_string(row["purl"])
    if language == "cpp" and package_type == "vcpkg":
        from scripts.vcpkg_osv import coordinate
        _check(coordinate(pkg, row["purl"]))
    elif language == "r" and pkg.type == "generic":
        from scripts.bioconductor import public_purl
        _check(public_purl(pkg, row["purl"]))
    else:
        _check(pkg.type == package_type and not pkg.subpath
               and (pkg.qualifiers.keys() == {"uuid"} if language == "julia" else not pkg.qualifiers))
    _check(row["package"] == package_key(pkg)[1] and pkg.version and pkg.version == row["installed_version"])
    build = _BUILD_INPUTS.get(paths.provider)
    _check({k for k in row if k.endswith("_build_evidence")} == ({build + "_evidence"} if build else set())
           and ("go_package_evidence" not in row or language == "go"))
    refs = row["component_refs"]
    _check(refs and refs == sorted(set(refs)))
    _same(row["dependency_paths"], paths.for_finding(row))
    reach = row["reachability"]
    _check(_text(reach["analyzer_version"], 128))
    _same(reach, {"status": "unsupported", "is_reachable": None, "paths": [], "reasons": ["inventory_only"],
                  "analyzer_version": reach["analyzer_version"]})
    data = row[language + "_call_evidence"]
    status, reasons, witnesses = data["status"], data["reasons"], data["witnesses"]
    extra = {"target"} if language in ("rust", "dotnet") else set()
    _check(data.keys() == _FIELDS | extra and (not extra or data["target"] == stats["target"])
           and data["runtime_proven"] is False and data["calls_evaluated"] is (status != "unsupported")
           and data["is_reachable"] is _VALUE[status] and type(witnesses) is list and len(witnesses) <= 8
           and bool(witnesses) == (status == "reachable"))
    _reasons(reasons)
    if status == "unsupported":
        _check(reasons == [f"no_reviewed_{language}_target"])
        return status
    expected = set(stats["reasons"])
    if language in ("erlang", "elixir", "gleam", "deno", "haskell") and "unreviewed_instances" in reasons:
        _check(len(refs) > 1)
        expected.add("unreviewed_instances")
    if "call_witness_limit" in reasons:
        _check(len(witnesses) == 8)
        expected.add("call_witness_limit")
    _check(reasons == sorted(expected) and (witnesses or bool(reasons) == (status == "unknown")))
    aliases = row.get("aliases", [])
    _check(type(aliases) is list and len(aliases) <= 128)
    ids = {row["cve"], *aliases}
    _check(all(_text(value, 512) for value in ids))
    keys = _WITNESS | {"php": {"reference"}, "dotnet": {"target"}, "swift": {"revision"}}.get(language, set())
    if language in _MOBILE:
        # The approved build can resolve a transitive path absent from the lock.
        # Its edges, membership and witness ownership are checked by the adapter.
        connected = set(refs)
    elif language in ("elixir", "gleam", "deno", "julia", "haskell", "ocaml", "cpp"):
        # The approved selection binds every reviewed instance to the rooted graph.
        # A dependency path beyond the display limit can still have a short call witness.
        connected = set(refs) & paths.previous.keys()
    elif gradle is not None:
        # A Gradle lock has no dependency edges. Only the approved export
        # identifies the runtime copy among all locked configurations.
        ref = gradle[row["purl"]]["ref"]
        _check(ref in refs)
        connected = {ref}
    else:
        connected = {p["component_ref"] for p in row["dependency_paths"] if p["status"] == "resolved"}
    for path in witnesses:
        _check(path.keys() == keys and path["component_ref"] in connected
               and _text(path["advisory"], 192, _ID) and path["advisory"] in ids
               and path["advisory"] == witnesses[0]["advisory"] and type(path["steps"]) is list
               and 2 <= len(path["steps"]) <= min(65, stats["visited"]))
    return status


def _selection_records(summary, project, rows, bom):
    """Recheck the advisory evidence before a recorded path can enter the queue."""
    from scripts.dependency_explain import _Hints

    source = summary["advisories"]
    hints = _Hints(source)
    if source["source"] == "osv":
        if source["mode"] == "snapshot":
            _hash(source["sha256"])
            total = _int(source["records"])
            _int(source["withdrawn"], 0, total - bool(rows))
        else:
            _check(set(source) == {"source", "mode"})
    _int(project["findings"], len(rows), len(rows))
    _int(project["instances"], len(bom["components"]), len(bom["components"]))
    checked = _int(project["versions_checked"], len({r["purl"] for r in rows}), len(project["packages"]))
    _check(project["lookup_issues"] or checked == len(project["packages"]))
    identities = set()
    for row in rows:
        _check(("risk" in row) == ("risk" in summary))
        hints.count(row, PackageURL.from_string(row["purl"]))
        for name in (row["cve"], *row.get("aliases", [])):
            key = row["purl"], name
            _check(key not in identities)
            identities.add(key)


def _maven_classpath(paths, stats, rows):
    # A reviewed classpath can select a subset of the Maven tree. Each
    # selected PURL still requires one occurrence and a runtime ancestor chain.
    counts = Counter(item["purl"] for item in paths.components.values())
    allowed = {paths.root}
    for ref, parent in paths.previous.items():
        if parent in allowed and ref != paths.root:
            component = paths.components[ref]
            scopes = [prop["value"] for prop in component["properties"] if prop["name"] == "depreach:scope"]
            if counts[component["purl"]] == 1 and scopes in (["compile"], ["runtime"]):
                allowed.add(ref)
    _int(stats["dependencies"], 1, len(allowed) - 1)
    for row in rows:
        if row["jvm_call_evidence"]["calls_evaluated"]:
            _check(len(row["component_refs"]) == 1 and row["component_refs"][0] in allowed)


def validate(summary, rows, boms):
    """Return one adapter name or None for a run without build call evidence."""
    fields = {k for project in summary["projects"] for k in project if k.endswith("_calls")}
    evidence = {k for row in rows for k in row if k.endswith("_call_evidence")}
    if not fields and not evidence:
        return None
    _check(len(fields) == len(summary["projects"]) == 1 and not summary["skipped"])
    language = fields.pop().removesuffix("_calls")
    project, = summary["projects"]
    profile = _GRADLE if language == "jvm" and project["provider"] == "gradle" else _PROFILES[language]
    if language == "cpp" and project["provider"] == "vcpkg":
        profile = ("vcpkg", "vcpkg.json", "vcpkg", "cpp_clang_elf_static_v1")
    provider, manifest, package_type, scope = profile
    # These receipts bind the selected graph at project level.
    # Each finding carries the corresponding paths, without a second build object.
    receipts = {"rebar": "rebar_build", "hex": "mix_build", "renv": "renv_build", "julia": "julia_build",
                "gleam": "gleam_build", "deno": "deno_build",
                "conan": "conan_build", "vcpkg": "vcpkg_build", "cabal": "cabal_build", "opam": "opam_build"}
    build = receipts.get(provider, _BUILD_INPUTS.get(provider))
    _check(project["manifest"] == manifest and project["provider"] == provider
           and not {"static_evidence", "test_evidence"}.intersection(project)
           and {k for k in project if k.endswith("_build")} == ({build} if build else set())
           and ("composer_graph" in project) == (language == "php")
           and evidence == ({language + "_call_evidence"} if rows else set()))
    _policy(language, summary, project, rows)
    stats = project[language + "_calls"]
    if language == "dotnet":
        from scripts.dotnet_capture import entry_scope
        scope = entry_scope(stats["entry"])
    _hash(project["input_sha256"])
    _hash(stats["review_sha256"])
    _int(stats["visited"], 1, 20000)
    maximum = 4096 if language in ("rust", "php", "ruby") else 256
    _int(stats["unmatched_reviews"], 0, maximum)
    _reasons(stats["reasons"])
    _check(stats["scope"] == scope and stats["runtime_proven"] is False
           and stats["reasons"] == sorted(set(stats["reasons"])))
    gradle = None
    if provider == "gradle" or language in _SELECTIONS:
        _check(summary["include_dev"] is True and "project_directory" not in summary
               and project["update"] == "not_requested"
               and (language in ("elixir", "gleam", "julia") or project["manifest_sha256"] is None)
               and all(summary[k] is None for k in ("target_os", "target_cpu", "node_version", "libc")))
    if provider == "gradle":
        from scripts import gradle_build
        gradle = gradle_build.validate_saved(project, boms[manifest], rows)
    paths = DependencyPaths(boms[manifest], provider=provider)
    counts = Counter(_row(language, stats, row, paths, package_type, gradle) for row in rows)
    reviewed = [r[language + "_call_evidence"] for r in rows if r[language + "_call_evidence"]["calls_evaluated"]]
    minimum = stats["unmatched_reviews"] + sum(max(1, len(data["witnesses"])) for data in reviewed)
    _check(1 <= minimum <= maximum)
    _same(stats["counts"], counts)
    incomplete = stats["reasons"] or any(row[language + "_call_evidence"]["reasons"] for row in rows)
    _check(stats["status"] == ("incomplete" if incomplete else "analyzed"))
    if language in _SELECTIONS:
        if language == "dart":
            from scripts.shadow_dart import validate as validate_selection
        elif language in ("erlang", "elixir", "gleam"):
            from scripts.shadow_erlang import validate as validate_selection
        elif language == "deno":
            from scripts.shadow_deno import validate as validate_selection
        elif language == "julia":
            from scripts.shadow_julia import validate as validate_selection
        elif language == "haskell":
            from scripts.shadow_haskell import validate as validate_selection
        elif language == "ocaml":
            from scripts.shadow_ocaml import validate as validate_selection
        elif language == "cpp":
            from scripts.shadow_cpp import validate as validate_selection
        elif language == "r":
            from scripts.shadow_r import validate as validate_selection
        else:
            from scripts.shadow_swift import validate as validate_selection
        _selection_records(summary, project, rows, boms[manifest])
        validate_selection(project, boms[manifest], rows)
    elif language in ("jvm", "dotnet"):
        from scripts import shadow_bytecode
        if provider == "maven-tree":
            _maven_classpath(paths, stats, rows)
        shadow_bytecode.validate(language, stats, rows, gradle=gradle)
    else:
        from scripts import shadow_source
        shadow_source.validate(language, stats, rows, project=project, bom=boms[manifest])
    return language
