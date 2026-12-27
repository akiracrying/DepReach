"""Exact offline inventory controls. Axes describe one asserted installation per test."""


_CORE = "tests/test_inventory_core.py::test_"
_PINS = "tests/test_ci_pin_graph.py::test_"
_GO = "tests/test_ci_go_list.py::test_"
_PHP = "tests/test_composer_paths.py::test_"
_BUN = "tests/test_bun_ci.py::test_"
_RESTORE = "tests/test_ci_resolved_exports.py::test_"
_ACTIONS = "tests/test_ci_actions.py::test_"


def _hit(node, path, detail, *, version="recorded"):
    return node, version, "matched", path, "unsupported", detail


def _withheld(node, detail):
    return node, "withheld", "withheld", "not_checked", "not_checked", detail


CASES = {
    "python": {
        "positive": _hit(_PINS + "paired_inputs_preserve_direct_indirect_and_alternate_parents", "transitive",
                         "Declared roots and release metadata connect the affected pin through a shared bridge.",
                         version="declared"),
        "guard": _hit(_PINS + "local_advisories_never_authorize_pypi_metadata_or_inferred_paths[True]", "unknown",
                      "Without a release snapshot, the affected pins have no inferred parent.", version="declared"),
    },
    "github-actions": {
        "positive": _hit(_ACTIONS + "approved_action_occurrences", "direct",
                         "Two declared steps use distinct subpaths at the same approved commit.", version="declared"),
        "guard": _withheld(_ACTIONS + "tag_does_not_authorize_lookup",
                           "A release-shaped tag does not bind the declared action to an approved commit."),
    },
    "npm": {
        "positive": _hit(_CORE + "npm_intermediate_identity[versioned]", "transitive",
                         "The locked bridge selects a hoisted leaf with a distinct installation reference."),
        "guard": _hit(_CORE + "npm_intermediate_identity[unversioned]", "unknown",
                      "An unversioned bridge leaves the affected installation disconnected."),
    },
    "go": {
        "positive": _hit(_GO + "go_import_path_and_module_match_are_preserved_by_watch[True]", "transitive",
                         "The selected Go module retains its import path after the checkout is removed."),
        "guard": _hit(_GO + "incomplete_graph_retains_the_finding_without_an_invented_path[go_list_import_missing]",
                      "unknown", "A missing package import leaves the affected module without a root path."),
    },
    "jvm": {
        "positive": _hit(_CORE + "maven_tree_parent_version[stable]", "transitive",
                         "A Maven tree records the selected codec below a versioned gateway."),
        "guard": _hit(_CORE + "maven_tree_parent_version[snapshot]", "unknown",
                      "An unresolved snapshot parent breaks the path to the recorded codec."),
    },
    "dotnet": {
        "positive": _hit(_CORE + "nuget_restore_matches_only_the_affected_framework", "transitive",
                         "Only the affected .NET 8 version matches across three restore targets."),
        "guard": _hit(_RESTORE + "missing_nuget_dependency_is_never_satisfied_from_a_sibling_target",
                      "transitive", "Two .NET 9 paths remain distinct and cannot fill a missing .NET 8 dependency."),
    },
    "rust": {
        "positive": _hit("tests/test_ci_cargo.py::test_inventory_alone_does_not_infer_registry_authorization",
                         "transitive", "A locked crates.io leaf remains affected without release lookup permission."),
        "guard": _withheld(_CORE + "cargo_git_copy_does_not_use_public_advisories",
                           "A Git source cannot inherit a crates.io advisory by name and version."),
    },
    "php": {
        "positive": _hit(_PHP + "composer_json_binds_direct_indirect_and_dev_paths_with_real_content_hash"
                         "[1.2.3-False]", "transitive",
                         "The matching Composer content hash binds an affected leaf below its bridge."),
        "guard": _hit(_PHP + "unconfirmed_graph_keeps_the_locked_finding_and_does_not_infer_a_root[stale_manifest]",
                      "unknown", "A stale Composer manifest leaves the locked finding without a root path."),
    },
    "ruby": {
        "positive": _hit(_CORE + "bundler_platform_selection[pure]", "transitive",
                         "Bundler records the affected RubyGems codec below a bridge."),
        "guard": _hit(_CORE + "bundler_platform_selection[ambiguous]", "unknown",
                      "A second platform variant prevents assignment of the parent to the pure Ruby copy."),
    },
    "uv": {
        "positive": _hit(_CORE + "uv_environment_and_edge_compatibility[selected]", "transitive",
                         "The Python 3.11 marker selects the affected transport below the client."),
        "guard": _hit(_CORE + "uv_environment_and_edge_compatibility[conflict]", "unknown",
                      "An incompatible client requirement leaves the selected transport disconnected."),
    },
    "poetry": {
        "positive": _hit(_CORE + "flat_lock_registry_boundary[index-poetry.lock]", "unknown",
                         "A Poetry lock records the affected version without root evidence."),
        "guard": _withheld(_CORE + "flat_lock_registry_boundary[local-poetry.lock]",
                           "A local Poetry directory has no public identity even with the same version."),
    },
    "pipenv": {
        "positive": _hit(_CORE + "flat_lock_registry_boundary[index-Pipfile.lock]", "unknown",
                         "A Pipenv pin matches a release without establishing a direct dependency."),
        "guard": _withheld(_CORE + "flat_lock_registry_boundary[local-Pipfile.lock]",
                           "A Pipenv path entry cannot authorize a PyPI lookup for its version."),
    },
    "pip-inspect": {
        "positive": _hit(_CORE + "inspect_parent_identity[requested]", "transitive",
                         "Requested installation metadata connects the parent to the affected distribution."),
        "guard": _hit(_CORE + "inspect_parent_identity[editable]", "unknown",
                      "An editable parent does not establish a versioned public path."),
    },
    "pnpm": {
        "positive": _hit(_CORE + "pnpm_peer_path_requires_an_edge[explicit]", "transitive",
                         "A plugin snapshot selects the affected host in its own peer context."),
        "guard": _hit(_CORE + "pnpm_peer_path_requires_an_edge[suffix]", "unknown",
                      "The peer suffix alone cannot establish the host edge."),
    },
    "yarn": {
        "positive": _hit(_CORE + "yarn_manifest_controls_root[present]", "transitive",
                         "The manifest connects the affected leaf through the right-hand branch."),
        "guard": _hit(_CORE + "yarn_manifest_controls_root[missing]", "unknown",
                      "Without the manifest, a Yarn Classic lock preserves both versions but lacks roots."),
    },
    "bun": {
        "positive": _hit(_BUN + "text_lock_matches_npm_advisories_and_keeps_paths_through_watch[True]",
                         "transitive", "The production Bun graph preserves the affected leaf across rechecks."),
        "guard": _hit(_BUN + "unbound_manifest_does_not_authorize_a_path_or_hide_a_finding[mismatch]", "unknown",
                      "A mismatched root requirement prevents a Bun path to the locked leaf."),
    },
    "gomod": {
        "positive": _hit(_CORE + "go_minimum_does_not_identify_a_parent[direct]", "direct",
                         "The direct Go requirement supplies a minimum version only.", version="declared"),
        "guard": _hit(_CORE + "go_minimum_does_not_identify_a_parent[indirect]", "unknown",
                      "An indirect Go requirement leaves the parent unknown.", version="declared"),
    },
    "maven": {
        "positive": _hit(_CORE + "maven_management_requires_a_concrete_version[managed]", "direct",
                         "The direct dependency takes the exact version from local Maven dependency management.",
                         version="declared"),
        "guard": _withheld(_CORE + "maven_management_requires_a_concrete_version[dynamic]",
                           "A managed Maven range cannot identify the release for an advisory check."),
    },
}
