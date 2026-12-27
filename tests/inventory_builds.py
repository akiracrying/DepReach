"""Exact inventory controls for build selections, declarations and SBOM imports."""

_CHECK = "tests/test_inventory_builds.py::test_"
_SELECTION = _CHECK + "selected_graph_binds_the_exact_transitive_version"
_NUGET = _CHECK + "nuget_child_needs_a_parent_in_the_same_target"
_XML = _CHECK + "only_exact_declarations_receive_advisories"
_CDX = _CHECK + "cyclonedx_containment_alone_cannot_connect_packages"
_SPDX = "tests/test_ci_spdx.py::test_export_preserves_two_real_paths_and_one_lookup_across_watch"
_REBAR = "tests/test_ci_rebar_build.py::test_approved_instances_do_not_infer_parentage_from_levels"
_JULIA = "tests/test_ci_julia_build.py::test_selected_general_uuid_and_rechecks"
_CABAL = "tests/test_ci_cabal_build.py::test_selected_hackage_units_and_rechecks"
_OPAM = "tests/test_ci_opam_build.py::test_selected_switch_and_rechecks"
_DENO = "tests/test_ci_deno_build.py::test_selected_deno_instances_and_rechecks"
_PURL = "tests/test_ci_purl_build.py::test_approved_packages_and_catalog"
_PODS = "tests/test_ci_cocoapods_build.py::test_public_subspec_paths"
_CARTON = "tests/test_ci_carton_build.py::test_approved_distribution_paths"
_ROCKS = "tests/test_ci_luarocks_build.py::test_approved_rock_paths"
_SHARDS = "tests/test_ci_shards_build.py::test_approved_shard_paths"
_ZIG = "tests/test_ci_zig_build.py::test_approved_zig_paths"
_WORDPRESS = "tests/test_ci_wordpress_build.py::test_approved_wordpress_installations"
_APK = "tests/test_ci_apk_build.py::test_approved_alpine_origins"
_DPKG = "tests/test_ci_dpkg_build.py::test_approved_debian_sources"
_GLEAM = "tests/test_ci_gleam_build.py::test_approved_hex_paths"


CASES = {
    "gradle": {
        "positive": (_SELECTION + "[gradle]", "recorded", "matched", "transitive", "unsupported",
                     "The approved runtime classpath includes the locked codec through a parent."),
        "guard": ("tests/test_ci_gradle.py::test_unresolved_component_preserves_finding_without_an_invented_path",
                  "recorded", "matched", "unknown", "not_checked",
                  "The lock retains the affected version when Gradle cannot resolve its runtime edge."),
    },
    "nuget": {
        "positive": (_NUGET + "[True]", "recorded", "matched", "transitive", "unsupported",
                     "The lock resolves both a direct package and its child for the same framework."),
        "guard": (_NUGET + "[False]", "recorded", "matched", "unknown", "unsupported",
                  "A parent in a different target cannot supply the missing path."),
    },
    "msbuild": {
        "positive": (_XML + "[True-app.fsproj]", "declared", "matched", "direct", "unsupported",
                     "An F# PackageReference declares an exact bracketed version."),
        "guard": (_XML + "[False-app.fsproj]", "withheld", "withheld", "not_checked", "not_checked",
                  "An unbracketed minimum version cannot establish an exact NuGet release."),
    },
    "packages-config": {
        "positive": (_XML + "[True-packages.config]", "declared", "matched", "unknown", "unsupported",
                     "The legacy NuGet declaration supplies a version but omits parentage."),
        "guard": (_XML + "[False-packages.config]", "withheld", "withheld", "not_checked", "not_checked",
                  "A range in the package version field cannot identify a single release."),
    },
    "conan": {
        "positive": ("tests/test_ci_conan_build.py::test_two_conan_contexts_one_affected_version",
                     "recorded", "matched", "transitive", "unsupported",
                     "The host dependency has its own transitive path beside a direct build dependency."),
        "guard": ("tests/test_ci_conan_build.py::test_conan_lock_alone_or_third_party_sbom_cannot_assert_public_origin",
                  "withheld", "withheld", "not_checked", "not_checked",
                  "A bare Conan lock lacks approval of its public origin."),
    },
    "vcpkg": {
        "positive": ("tests/test_ci_vcpkg_build.py::test_only_public_installations_are_matched_per_triplet",
                     "recorded", "matched", "transitive", "unsupported",
                     "The approved x64 installation retains its triplet, port revision and feature."),
        "guard": ("tests/test_ci_vcpkg_build.py::test_stale_or_conflicting_evidence_fails_before_lookup[triplet]",
                  "rejected", "withheld", "not_checked", "not_checked",
                  "A conflicting triplet in the approval blocks lookup before matching."),
    },
    "hex": {
        "positive": ("tests/test_ci_mix_build.py::test_mix_production_selection_follows_the_approved_application_alias",
                     "recorded", "matched", "transitive", "unsupported",
                     "An approved Mix production dependency leads to a public Hex package via its application alias."),
        "guard": (_CHECK + "private_hex_package_is_not_the_public_release",
                  "withheld", "withheld", "not_checked", "not_checked",
                  "A private Hex package shares a public name and version but has no public identity."),
    },
    "wordpress": {
        "positive": (_WORDPRESS + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "An inactive required plugin remains installed and distinct from a theme with the same slug."),
        "guard": (_WORDPRESS + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "An installation list without a separate approval cannot establish WordPress.org origin."),
    },
    "apk": {
        "positive": (_APK + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "A transitive Alpine subpackage matches its approved source origin and release branch."),
        "guard": (_APK + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "An installed database alone cannot establish the Alpine branch or archive provenance."),
    },
    "dpkg": {
        "positive": (_DPKG + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "An installed library inherits a source advisory through an approved Debian binary chain."),
        "guard": (_DPKG + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "A status export alone cannot establish the Debian release or public package provenance."),
    },
    "gleam": {
        "positive": (_GLEAM + "[shared]", "recorded", "matched", "transitive", "unsupported",
                     "One Hex release is shared by a main parent and a development parent."),
        "guard": (_GLEAM + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "A Gleam manifest alone cannot establish the public registry or any package paths."),
    },
    "rebar": {
        "positive": (_REBAR + "[True]", "recorded", "matched", "transitive", "unsupported",
                     "Approved Rebar3 application edges connect the selected Hex instance."),
        "guard": (_REBAR + "[False]", "recorded", "matched", "unknown", "unsupported",
                  "Rebar3 lock levels alone cannot identify the parent."),
    },
    "renv": {
        "positive": ("tests/test_ci_bioconductor.py::test_mixed_registry_path[software]",
                     "recorded", "matched", "transitive", "unsupported",
                     "A public CRAN root connects the approved Bioconductor version through a required edge."),
        "guard": ("tests/test_ci_renv_build.py::test_private_registry_with_public_name_cannot_be_queried[False]",
                  "withheld", "withheld", "not_checked", "not_checked",
                  "A private repository named CRAN cannot authorize a public lookup."),
    },
    "julia": {
        "positive": (_JULIA + "[approved]", "recorded", "matched", "transitive", "unsupported",
                     "The approved Julia environment preserves the affected build suffix and parent."),
        "guard": (_JULIA + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "The Julia manifest alone cannot establish General registry provenance."),
    },
    "cabal": {
        "positive": (_CABAL + "[approved]", "recorded", "matched", "transitive", "unsupported",
                     "Cabal keeps the application library path distinct from the build tool unit."),
        "guard": (_CABAL + "[patched]", "recorded", "matched", "unknown", "unsupported",
                  "The Cabal gateway selects a newer unit and leaves the older application unit unconnected."),
    },
    "shards": {
        "positive": (_SHARDS + "[diamond]", "recorded", "matched", "transitive", "unsupported",
                     "Two production manifests select the same approved Crystal shard commit."),
        "guard": (_SHARDS + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "A Shards lock alone cannot bind a release tag to a reviewed commit or parent."),
    },
    "zig": {
        "positive": (_ZIG + "[diamond]", "recorded", "matched", "transitive", "unsupported",
                     "Two parent manifests select the same approved commit and verified Zig content hash."),
        "guard": (_ZIG + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "A root manifest alone cannot establish the selected Zig dependency graph."),
    },
    "luarocks": {
        "positive": (_ROCKS + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "A reviewed runtime edge selects the approved LuaRocks namespace and rockspec revision."),
        "guard": (_ROCKS + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "A LuaRocks lock alone cannot establish registry origin, roots or parent links."),
    },
    "carton": {
        "positive": (_CARTON + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "A provided Perl module satisfies a requirement while its CPAN distribution matches the catalog."),
        "guard": (_CARTON + "[private]", "withheld", "withheld", "not_checked", "not_checked",
                  "A private distribution with the same version and module cannot inherit a public CPAN identity."),
    },
    "cocoapods": {
        "positive": (_PODS + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "An approved Swift or Objective-C dependency resolves to an affected public subspec."),
        "guard": (_PODS + "[local]", "withheld", "withheld", "not_checked", "not_checked",
                  "A local pod with the public subspec name stays outside the catalog."),
    },
    "purl": {
        "positive": (_PURL + "[transitive]", "recorded", "matched", "transitive", "unsupported",
                     "An approved CPAN distribution matches the exact author and version in a local catalog."),
        "guard": (_PURL + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "An unapproved CycloneDX export cannot identify the registries behind its package URLs."),
    },
    "deno": {
        "positive": (_DENO + "[conflicting]", "recorded", "matched", "transitive", "unsupported",
                     "A Deno alias resolves to the affected npm version despite a second parent's newer copy."),
        "guard": (_DENO + "[raw]", "withheld", "withheld", "not_checked", "not_checked",
                  "A Deno lock alone cannot establish which registry supplied the npm instances."),
    },
    "opam": {
        "positive": (_OPAM + "[approved]", "recorded", "matched", "transitive", "unsupported",
                     "The switch root depends on a specific prerelease of the approved OCaml package."),
        "guard": (_OPAM + "[stale]", "recorded", "matched", "unknown", "unsupported",
                  "A recorded opam parent cannot replace missing evidence of a switch root."),
    },
    "pub": {
        "positive": (_SELECTION + "[pub]", "recorded", "matched", "transitive", "unsupported",
                     "The approved Dart application graph connects the exact hosted codec."),
        "guard": ("tests/test_ci_pub_build.py::test_pub_rejects_stale_untrusted_or_ambiguous_evidence[conflict]",
                  "rejected", "not_checked", "not_checked", "not_checked",
                  "A version disagreement between the Pub export and lock invalidates the selection."),
    },
    "swift": {
        "positive": (_SELECTION + "[swift]", "recorded", "matched", "transitive", "unsupported",
                     "The approved SwiftPM selection connects an exact release through another package."),
        "guard": ("tests/test_ci_swift_build.py::test_swift_requires_bound_source_and_complete_checkout_map[revision]",
                  "rejected", "not_checked", "not_checked", "not_checked",
                  "A checkout revision mismatch invalidates the SwiftPM selection."),
    },
    "spdx": {
        "positive": (_SPDX + "[spdx.json-False]", "recorded", "matched", "transitive", "unsupported",
                     "Two affected SPDX installations keep their distinct versioned parents across a recheck."),
        "guard": (_CHECK + "spdx_containment_is_not_a_shortcut",
                  "recorded", "matched", "unknown", "unsupported",
                  "Containment cannot repair a missing dependency edge to the first of two copies."),
    },
    "cyclonedx": {
        "positive": (_CDX + "[True]", "recorded", "matched", "transitive", "unsupported",
                     "An explicit CycloneDX dependency links the nested library to the application."),
        "guard": (_CDX + "[False]", "recorded", "matched", "unknown", "unsupported",
                  "Nesting the same CycloneDX component without its edge leaves the path unknown."),
    },
    "sbom": {
        "positive": (_SPDX + "[sbom.json-True]", "recorded", "matched", "transitive", "unsupported",
                     "A generic filename preserves the two dependency paths in an SPDX wrapper."),
        "guard": ("tests/test_ci_spdx.py::test_ambiguous_or_mislabeled_sbom_is_an_input_error[sbom.json-data1]",
                  "rejected", "not_checked", "not_checked", "not_checked",
                  "Conflicting SPDX and CycloneDX markers prevent format selection."),
    },
}
