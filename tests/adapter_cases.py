"""Offline adapter controls selected by exact pytest node ID.

The case kind labels the input. The expected value describes the guarded
result for the named target, which may be one of several findings in a scan.
A negative input can still require an abstention.
"""

_PYTHON = "tests/test_ci_python_review.py::"
_PYTHON_GAP = _PYTHON + "test_unconfirmed_path_keeps_the_match_and_never_promotes_a_verdict"
_NPM = "tests/test_ci_node_evidence.py::"
_NPM_GAP = _NPM + "test_failed_capture_preserves_published_match_but_never_invents_a_path"
_GO = "tests/test_ci_go_calls.py::test_go_calls_do_not_reclassify_inventory_or_close_risks"
_JVM = "tests/test_ci_jvm_calls.py::"
_GRADLE = "tests/test_adapter_controls.py::test_gradle_runtime_review"
_DART = "tests/test_adapter_controls.py::test_dart_application_review"
_SWIFT = "tests/test_adapter_controls.py::test_swift_compiler_review"
_ERLANG = "tests/test_ci_erlang_calls.py::test_reviewed_application_path"
_ELIXIR = "tests/test_ci_elixir_calls.py::test_reviewed_mix_application_path"
_DENO = "tests/test_ci_deno_calls.py::test_reviewed_deno_path"
_LUA = "tests/test_ci_lua_calls.py::test_reviewed_lua_path"
_GLEAM = "tests/test_ci_gleam_calls.py::test_reviewed_gleam_application_path"
_R = "tests/test_ci_r_calls.py::test_reviewed_r_path"
_JULIA = "tests/test_ci_julia_calls.py::test_reviewed_julia_path"
_HASKELL = "tests/test_ci_haskell_calls.py::test_selected_haskell_calls"
_OCAML = "tests/test_ci_ocaml_calls.py::test_selected_ocaml_calls"
_CPP = "tests/test_ci_cpp_calls.py::test_selected_cpp_path"
_DOTNET = "tests/test_ci_dotnet_calls.py::"
_IL = _DOTNET + "test_review_does_not_override_open_risk_or_reachability"
_RUST = "tests/test_ci_rust_calls.py::"
_FEATURE = _RUST + "test_approved_feature_selects_the_right_version_even_with_identical_sources"
_PHP = "tests/test_ci_php_calls.py::"
_PSR4 = _PHP + "test_review_does_not_change_findings_or_policy"
_RUBY = "tests/test_ci_ruby_calls.py::"
_GEM = _RUBY + "test_reviewed_ruby_gem_path_keeps_lock_policy"


CASES = {
    "python": {
        "positive": (_PYTHON + "test_reviewed_application_path_through_two_wheels_preserves_policy[high-TEST-1]",
                     "reviewed_static_path", "The application calls a reviewed function through two pinned wheels."),
        "negative": (_PYTHON_GAP + "[unused_import]", "unknown",
                     "The entry imports a forwarding function without invoking it."),
        "uncertain": (_PYTHON_GAP + "[missing_wheel]", "unknown",
                      "The trusted cache lacks a wheel needed to verify the path."),
        "excluded": (_PYTHON_GAP + "[other_advisory]", "unsupported",
                     "The target belongs to a different advisory."),
    },
    "npm": {
        "positive": (_NPM + "test_fresh_archives_bind_static_evidence_without_changing_policy",
                     "reviewed_static_path", "A CommonJS entry calls the reviewed export from a verified archive."),
        "negative": (_NPM_GAP + "[uninvoked]", "unknown",
                     "Only an uncalled helper references the target function."),
        "uncertain": (_NPM_GAP + "[missing]", "unknown",
                      "The selected package archive is missing."),
        "excluded": (_NPM + "test_invalid_catalog_rejected_before_provider_or_project_execution", "rejected",
                     "An invalid target catalog prevents the review from starting."),
    },
    "go": {
        "positive": (_GO + "[transitive-reachable-1]", "reachable",
                     "The selected main calls a reviewed function through a helper package."),
        "negative": (_GO + "[blank-no_path_found-1]", "no_path_found",
                     "The package is imported without a modeled call from main."),
        "uncertain": (_GO + "[interface-unknown-3]", "unknown",
                      "An interface dispatch leaves the callee unresolved."),
        "excluded": (_GO + "[other-unsupported-3]", "unsupported",
                     "The review names an unrelated advisory."),
    },
    "rebar": {
        "positive": (_ERLANG + "[transitive-reachable]", "reachable",
                     "Two BEAM tail calls reach the reviewed function in a transitive Hex application."),
        "negative": (_ERLANG + "[unused-no_path_found]", "no_path_found",
                     "The same gateway is installed but its caller returns immediately."),
        "uncertain": (_ERLANG + "[dynamic-unknown]", "unknown",
                      "A dynamic apply leaves the module and function undetermined."),
        "excluded": (_ERLANG + "[other-unsupported]", "unsupported",
                     "A different advisory owns the function approval."),
    },
    "hex": {
        "positive": (_ELIXIR + "[direct-reachable]", "reachable",
                     "Two BEAM tail calls lead through the approved Mix graph to a transitive package."),
        "negative": (_ELIXIR + "[unused-no_path_found]", "no_path_found",
                     "The same application entry returns without calling the bridge."),
        "uncertain": (_ELIXIR + "[dynamic-unknown]", "unknown",
                      "The receiver and function of a dynamic apply are unknown."),
        "excluded": (_ELIXIR + "[other-unsupported]", "unsupported",
                     "The approved codec function belongs to a different advisory."),
    },
    "luarocks": {
        "positive": (_LUA + "[reachable-reachable]", "reachable",
                     "A named Lua export calls a transitive runtime module through a local alias."),
        "negative": (_LUA + "[unused-no_path_found]", "no_path_found",
                     "Importing a module alone does not invoke its exports."),
        "uncertain": (_LUA + "[dynamic-unknown]", "unknown",
                      "A computed require argument leaves module selection unresolved."),
        "excluded": (_LUA + "[other-unsupported]", "unsupported",
                     "The approved symbol was reviewed for another advisory."),
    },
    "deno": {
        "positive": (_DENO + "[reachable-reachable]", "reachable",
                     "A named ESM import calls a transitive npm function through an approved alias."),
        "negative": (_DENO + "[unused-no_path_found]", "no_path_found",
                     "The approved lock contains the package but the entry never imports or calls it."),
        "uncertain": (_DENO + "[dynamic-unknown]", "unknown",
                      "A dynamic import prevents a conclusion about the target."),
        "excluded": (_DENO + "[other-unsupported]", "unsupported",
                     "The approved target belongs to another advisory."),
    },
    "gleam": {
        "positive": (_GLEAM + "[reachable-reachable]", "reachable",
                     "A main root forwards to a reviewed function in a shared transitive Hex package."),
        "negative": (_GLEAM + "[unused-no_path_found]", "no_path_found",
                     "The approved main/0 returns without calling the gateway."),
        "uncertain": (_GLEAM + "[shortcut-unknown]", "unknown",
                      "A call bypasses the declared root to name a transitive package directly."),
        "excluded": (_GLEAM + "[other-unsupported]", "unsupported",
                     "The reviewed target belongs to another advisory."),
    },
    "renv": {
        "positive": (_R + "[transitive-reachable-None]", "reachable",
                     "A direct namespace call reaches an exported function in a transitive CRAN package."),
        "negative": (_R + "[unused-no_path_found-None]", "no_path_found",
                     "The same gateway returns its argument without calling the codec."),
        "uncertain": (_R + "[lazy-unknown-lazy_argument]", "unknown",
                      "An expression passed as a lazy argument might never be evaluated."),
        "excluded": (_R + "[unreviewed-unsupported-no_reviewed_r_target]", "unsupported",
                     "The approval belongs to a different advisory."),
    },
    "swift": {
        "positive": (_SWIFT + "[transitive-reachable]", "reachable",
                     "A helper in a direct dependency calls the reviewed Swift symbol."),
        "negative": (_SWIFT + "[unused-no_path_found]", "no_path_found",
                     "A different overload cannot establish a path to the reviewed declaration."),
        "uncertain": (_SWIFT + "[unresolved-unknown]", "unknown",
                      "A missing compiled function interrupts the Swift call path."),
        "excluded": (_SWIFT + "[other-unsupported]", "unsupported",
                     "The approved Swift symbol targets another advisory."),
    },
    "pub": {
        "positive": (_DART + "[transitive-reachable]", "reachable",
                     "A helper in a direct dependency calls a reviewed hosted function."),
        "negative": (_DART + "[unused-no_path_found]", "no_path_found",
                     "The approved main returns without calling the hosted dependency."),
        "uncertain": (_DART + "[unresolved-unknown]", "unknown",
                      "Unresolved dispatch interrupts the Dart path."),
        "excluded": (_DART + "[other-unsupported]", "unsupported",
                     "The approved function targets another advisory."),
    },
    "gradle": {
        "positive": (_GRADLE + "[transitive-reachable]", "reachable",
                     "A helper calls the selected runtime copy despite a second copy in tests."),
        "negative": (_GRADLE + "[unused-no_path_found]", "no_path_found",
                     "The approved main returns without calling the selected dependency."),
        "uncertain": (_GRADLE + "[unresolved-unknown]", "unknown",
                      "A missing method owner interrupts the static path."),
        "excluded": (_GRADLE + "[other-unsupported]", "unsupported",
                     "A reviewed target belongs to another advisory."),
    },
    "jvm": {
        "positive": (_JVM + "test_exact_static_call_and_fresh_watch", "reachable",
                     "A decoded static invocation matches the reviewed owner, method and descriptor."),
        "negative": ("tests/test_adapter_controls.py::test_jvm_same_name_different_descriptor", "no_path_found",
                     "The same class and method name resolve to the long overload instead of the reviewed int one."),
        "uncertain": (_JVM + "test_doubtful_dispatch_never_creates_a_witness[virtual-virtual_dispatch]", "unknown",
                      "A virtual invocation leaves the selected implementation unresolved."),
        "excluded": (_JVM + "test_unreviewed_advisory_remains_unsupported", "unsupported",
                     "The method review does not cover the matched advisory."),
    },
    "dotnet": {
        "positive": (
            _DOTNET + "test_witness_only_names_the_selected_target_with_the_same_version_across_frameworks[net8.0]",
            "reachable", "Only the selected .NET 8 target receives the managed call witness.",
        ),
        "negative": (_IL + "[disconnected-no_path_found]", "no_path_found",
                     "The entry has no outgoing calls and reflection occurs only in a disconnected method."),
        "uncertain": (_IL + "[indirect-unknown]", "unknown",
                      "An indirect IL call leaves the target undetermined."),
        "excluded": (_IL + "[unreviewed-unsupported]", "unsupported",
                     "The IL review names an unrelated advisory."),
    },
    "conan": {
        "positive": (_CPP + "[helper-conan]", "reachable",
                     "A local helper calls the host library while a build tool has the same release."),
        "negative": (_CPP + "[declaration-conan]", "no_path_found",
                     "A declaration in the compiler input does not establish a call."),
        "uncertain": (_CPP + "[indirect-conan]", "unknown",
                      "Loading a function pointer leaves its dynamic destination unverified."),
        "excluded": (_CPP + "[other-conan]", "unsupported",
                     "A different advisory has no approved host symbol."),
    },
    "vcpkg": {
        "positive": (_CPP + "[direct-vcpkg]", "reachable",
                     "A direct relocation matches a call to a reviewed x64-linux port."),
        "negative": (_CPP + "[alternate-vcpkg]", "no_path_found",
                     "The same object defines two different public functions."),
        "uncertain": (_CPP + "[skipped_parent-vcpkg]", "unknown",
                      "The application has no approved direct edge to the port."),
        "excluded": (_CPP + "[other-vcpkg]", "unsupported",
                     "A different advisory has no approved port symbol."),
    },
    "julia": {
        "positive": (_JULIA + "[direct]", "reachable",
                     "A helper in a direct dependency calls an exported method of a selected General package."),
        "negative": (_JULIA + "[alternate]", "no_path_found",
                     "The same function name takes a different number of arguments."),
        "uncertain": (_JULIA + "[typed]", "unknown",
                      "Two methods accept one argument and the call depends on runtime types."),
        "excluded": (_JULIA + "[other]", "unsupported",
                     "An unrelated advisory cannot borrow the reviewed method."),
    },
    "cabal": {
        "positive": (_HASKELL + "[transitive]", "reachable",
                     "A Haskell executable reaches the reviewed unit through a gateway library."),
        "negative": (_HASKELL + "[unused]", "no_path_found",
                     "The approved executable returns pure () without invoking the imported function."),
        "uncertain": (_HASKELL + "[higher]", "unknown",
                      "Passing a function as a value does not establish a direct call."),
        "excluded": (_HASKELL + "[unrelated]", "unsupported",
                     "The reviewed Haskell binding targets a different advisory."),
    },
    "opam": {
        "positive": (_OCAML + "[transitive]", "reachable",
                     "A typed application calls a reviewed opam library through a gateway module."),
        "negative": (_OCAML + "[unused]", "no_path_found",
                     "The approved entry expression returns unit without calling the library."),
        "uncertain": (_OCAML + "[higher]", "unknown",
                      "Passing the selected function to another function leaves its use unresolved."),
        "excluded": (_OCAML + "[unrelated]", "unsupported",
                     "An OCaml target approved for another advisory cannot supply this finding."),
    },
    "rust": {
        "positive": (_FEATURE + "[True]", "reachable",
                     "The enabled feature routes calls through a renamed dependency to codec 1.0.0."),
        "negative": (_FEATURE + "[False]", "no_path_found",
                     "With the feature disabled, only codec 2.0.0 receives the call despite identical source bytes."),
        "uncertain": (_RUST + "test_unresolved_macro_makes_a_negative_inconclusive", "unknown",
                      "A macro hides the call in the selected crate."),
        "excluded": (
            _RUST + "test_review_drift_rejects_the_scan_before_exporting_any_call_evidence[source]",
            "rejected", "The binary source bytes no longer match their approval.",
        ),
    },
    "php": {
        "positive": (_PSR4 + "[Decode::READ();-reachable]", "reachable",
                     "A PSR-4 alias and case-insensitive method lookup lead to a transitive package."),
        "negative": (_PSR4 + "[if (false) { Decode::read(); }-no_path_found]", "no_path_found",
                     "Only an inactive branch invokes the reviewed method."),
        "uncertain": (_PSR4 + "[include $location;-unknown]", "unknown",
                      "An include expression selects a file dynamically."),
        "excluded": (_PHP + "test_unknown_review_id_cannot_be_borrowed", "unsupported",
                     "A matching package cannot borrow a different advisory's method review."),
    },
    "ruby": {
        "positive": (_GEM + "[::Codec.decode-reachable]", "reachable",
                     "An absolute constant resolves to the reviewed singleton method in a transitive gem."),
        "negative": (_GEM + "[Codec.skip-no_path_found]", "no_path_found",
                     "The bridge calls another method on the same module."),
        "uncertain": (_GEM + "[Codec.send(:decode)-unknown]", "unknown",
                      "Dynamic dispatch through send leaves the receiver's call path uncertain."),
        "excluded": (_RUBY + "test_binding_failure_does_not_export_call_evidence[ambiguous]", "rejected",
                     "The lock declares more than one platform."),
    },
}
