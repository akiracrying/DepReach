# Reproduce inventory and call checks

The [capability matrix](CAPABILITIES.md) describes the development CLI.
It groups inputs by what DepReach can infer from them. One ecosystem
can have several rows. For example, `go.mod` can support an update,
while `go-deps.json` supplies build evidence for a call review.

## Inspect without scanning

```bash
depreach capabilities
depreach capabilities --calls
depreach capabilities ruby
depreach capabilities --format json -o capabilities.json
depreach capabilities --format html -o capabilities.html
```

The query reads a packaged catalog. It works offline and does not
inspect the current project or test which extras are installed. Open
the HTML locally to search inputs, compare features and inspect
requirements. The JSON object has schema 1 and an `adapters` array.
A null `calls` or `repair` means the feature is unavailable on that input.
Use a fresh output filename for each export.

## Run the inventory checks

Start at the root of a trusted development checkout with an isolated
Python environment. Install the extras before going offline.

```bash
python -m pip install -e '.[dev,node,rust,php,ruby]'
python -m tests.inventory_matrix --include-calls --output reports/inventory-run-01
```

Open `index.html` locally. Filter by transitive paths, unknown paths,
withheld matches, rejected inputs or failed checks. Expand an input to
see each test ID, the assertion it guards and the outcome. `summary.md`
is suitable for a CI job summary. `summary.json` separates the inventory
and call denominators, individual assertions and any native results.
Use a new directory each time. Omit `--include-calls` to check only
inventory with the `dev` extra.

The [core](../tests/inventory_core.py) and [build](../tests/inventory_builds.py)
catalogs each select a positive example and a counterexample per profile.
Each passing inventory test contributes one result to each axis. Counts
within a row sum to the passing inventory checks. A failed, missing,
skipped or incomplete test cannot earn credit for the expected behavior.

| Axis | Assertions in the 92 passing inventory controls |
| --- | --- |
| Version | 58 recorded in locks or exports, 8 declared, 22 withheld, 4 rejected inputs |
| Advisory | 66 matched, 23 withheld, 3 unchecked |
| Dependency path | 40 transitive, 4 direct, 22 unknown, 26 unchecked |
| Call status in inventory | 65 unsupported, 27 unchecked |

These are authored examples across 46 inputs. The [WordPress checks](WORDPRESS.md)
compare an approved inactive plugin with a theme of the same name and
an unapproved inventory. A separate set of 17 native tests checks release
ordering and advisory boundaries against PHP.
The [Crystal checks](SHARDS.md)
compare an approved production graph with a flat lock. The 26 native
checks use Shards 0.20.0 on authored local metadata.
The [Zig checks](ZIG.md)
compare a shared transitive commit with an unapproved manifest. A separate
suite runs 18 checks with Zig 0.15.2 on authored local archives.
The [Alpine checks](APK.md)
bind a transitive subpackage to its origin, withhold unapproved packages
and compare versions with apk-tools 3 in a separate Ubuntu job step.
The [Debian checks](DPKG.md)
compare a transitive binary rebuilt from an affected source with a status
export of unknown provenance. Ubuntu also uses an isolated dpkg database
and checks Debian ordering with the distribution tools.
The [Gleam checks](GLEAM.md)
compare a shared Hex dependency with an unapproved lock. The native
suite compares forward and reverse trees using synthetic Hex records
and lets Gleam generate two lockfiles from local packages.
The [LuaRocks checks](LUAROCKS.md)
require explicit public origins and reviewed runtime edges.
The [Carton checks](CARTON.md)
separate module requirements from CPAN distribution releases.
The [CocoaPods checks](COCOAPODS.md)
distinguish a public subspec from a local one with the same name.
The [local catalog](PURL_ADVISORIES.md)
checks require an approved CPAN author and an exact version.
The [Deno controls](DENO_LOCK.md)
separate an approved transitive npm alias from an unverified registry.
The [GitHub Actions](GITHUB_ACTIONS.md)
controls distinguish an approved commit from a mutable tag. A recorded version can be
absent at runtime. A declaration can be a minimum. An advisory withheld
for an unapproved registry is inconclusive. A path can come from the
dependency graph or a separately approved build selection. A missing edge
can leave that path unknown even when an advisory matches. A test marked
`not_checked` makes no assertion on that axis. A call status of
`unsupported` in ordinary inventory preserves `is_reachable: null`.
The [dedicated call controls](#run-the-call-controls) use additional
evidence in a separate set of tests.

## Measure build input verification

Run `python -m tests.benchmark_build_inputs` from the checkout. The
benchmark generates temporary files, captures each once and measures
repeated verification in the same process. It compares the median of
three metadata checks with the median of three complete verifications
including SHA-256. It covers one 4 KiB input, four 16 MiB artifacts and
500 files of 8 KiB each. Each JSON line records the platform, Python
version, file count, bytes per file and both timings in milliseconds.

The Ubuntu Python 3.11 job records these results after the general tests.
Timing varies with filesystem, path depth and cache state. The benchmark
uses warm reads and is informational. The rejection tests independently
require modified inputs to invalidate findings, even when reported file
metadata stays unchanged.

## Include native results

The portable checks never launch the native comparisons. To include one
suite, first provision the trusted tool for that suite. This example uses
an explicit Go binary and authored local module fixtures.

```bash
export DEPREACH_GO_SMOKE_BINARY="$(command -v go)"
test -x "$DEPREACH_GO_SMOKE_BINARY"
python -m pytest tests/test_go_calls_native.py -q -rs \
  -p tests.native_checks --native-output reports/native-run-01
python -m tests.inventory_matrix --output reports/inventory-run-02 \
  --native-results reports/native-run-01 --include-calls
```

Use one fresh, protected results directory per build and host. Additional
invocations can add distinct suites. The plugin checks the designated
test count and refuses duplicate files and partial selections. A result
records the host platform and test file digest. These checks cannot
authenticate the scanner revision or prove who ran the tests. Keep results
with their original job. A cross-compiled target can differ from the host.

The Ubuntu Python 3.11 [test job](../.github/workflows/tests.yml) requires
all suites designated in [the native registry](../tests/native_checks.py)
with `--require-native`. Other jobs, including the Node 24 TypeScript
comparison and distribution previews, have independent results.
The [Bundler repair checks](AUTOFIX.md#bundler-patch-updates) include
numeric RubyGems comparisons, native resolution and a Linux checker
that validates the two lock snapshots and simulates test outcomes.
The [Yarn Classic checks](AUTOFIX.md#yarn-classic-patch-updates) compare
anonymous frozen selections with Node and Yarn 1.22.22. The Linux image
checks the exact manifest and lock bytes, a failing baseline and a
regression in the patched snapshot. These repair checks do not count
as additional call-path decisions.
On pushes to the default branch and `codex/ci-*`, download the
`depreach-inventory-matrix-<attempt>` artifact within seven days.
The artifact contains only the three report files for authored fixtures.
Missing suites appear as `missing` and fail the required gate. A supplied
suite with a failed test, error or skip always blocks success. Omit native
results for a portable run. Unexecuted tests never count as passes.

## Run the call controls

Use a trusted development checkout, an isolated CPython environment
and the parser extras. Install dependencies before going offline.

```bash
python -m pip install -e '.[dev,node,rust,php,ruby]'
python -m tests.adapter_matrix --output reports/adapter-run-01
```

Choose a new directory. The command selects exact tests from the
[control catalog](../tests/adapter_cases.py) and writes `summary.md`
and `summary.json`. A missing test, unexpected skip, failed assertion,
setup error or failed pytest session fails the run. Ubuntu runs these
same checks through the combined inventory command.
These controls need no live provider, production source, package registry
or native compiler. The native comparison steps are separate.

## Authored baseline

The local run used CPython 3.11 on Windows. The table counts one
expectation per input class and adapter. Each row has a positive path, a
negative input, an uncertain case and an excluded case.

| Adapter | Cases | Decisions | Abstentions | Excluded | Failed checks | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 4 | 1 | 2 | 1 | 0 | 0 | 0 |
| npm | 4 | 1 | 2 | 1 | 0 | 0 | 0 |
| Go | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| JVM with Maven | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| JVM with Gradle | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| .NET | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Rust | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| PHP | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Ruby | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Dart with Pub | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| SwiftPM | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Erlang with Rebar3 | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Elixir with Mix | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Gleam with Hex | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Deno with npm | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Lua with LuaRocks | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| R with renv | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Julia with General | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Haskell with Cabal | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| OCaml with opam | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| C and C++ with Conan | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| C and C++ with vcpkg | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| **Total** | **88** | **42** | **24** | **22** | **0** | **0** | **0** |

- Decisions count passing assertions for `reachable`,
  `reviewed_static_path` or `no_path_found`. A modeled path does
  not establish exploitability.
- Abstentions count passing `unknown` assertions. The Python and npm
  unused-call controls both require uncertainty. The runner does not
  turn either into a negative conclusion.
- Exclusions cover intentionally unsupported or rejected inputs.
  They are executed checks. Skips are unexecuted or incomplete checks.
- Failed checks count assertion or test failures. Errors cover setup or
  teardown failures. Inspect pytest output and the exact test ID in the
  JSON to diagnose a mismatch. A failing assertion can also concern
  policy, provenance or an export.

These are selected regression controls. They cannot estimate production
precision, recall or runtime coverage. The Maven controls use synthetic
decoded classes. The Gradle controls use authored class files and an
approved runtime selection with a second copy in tests. The separate
[Groovy native suite](JVM_CALLS.md#compiled-groovy) checks a generated
overload against JDK disassembly, compares Maven and Gradle paths and
reads the pinned runtime archive. The Dart controls
use a captured call format and hashed UTF-8 fixtures with UTF-16 offsets.
The SwiftPM controls use authored raw SIL and separate checkout approvals.
The [Erlang controls](REBAR_LOCK.md#review-compiled-erlang-calls) and
[Elixir controls](HEX_LOCK.md#review-compiled-elixir-calls) use
authored BEAM bytes and a reviewed graph of application aliases.
The [Deno controls](DENO_LOCK.md#review-deno-esm-calls) compare a direct
ESM path through a transitive alias with an unused target, a dynamic
import and an unmatched advisory. Separate native checks use Deno 2.9.10
with authored registry metadata and a preloaded cache to check resolver
identities. The static review supplies the call path.
The [Lua controls](LUAROCKS.md#review-runtime-calls) compare a runtime
export, an unused import, a dynamic module name and an unrelated advisory.
Six native checks compare module paths and parse authored chunks without
invoking the compiled functions.
The [Gleam controls](GLEAM.md#review-compiled-gleam-calls) compare a
valid path through a main root with a shortcut to its transitive child.
The separate [native suite](../tests/test_gleam_calls_native.py) compiles
authored Gleam modules for OTP 27 and checks call targets and offsets
against the OTP disassembler and import table without running the modules.
The [R controls](RENV_LOCK.md#review-r-namespace-calls) compare namespace
calls with an unused target and a nested call passed as a lazy argument.
The [Julia controls](JULIA_BUILD.md#review-julia-module-calls) compare a
direct method call with a different arity and ambiguous type dispatch.
The [Haskell controls](CABAL_BUILD.md#review-haskell-io-calls) cover
transitive IO calls, an unused import and a function passed as a value.
The native suite reads GHC 9.10.3 interfaces for authored modules with
two distinct package versions and a synthetic Hackage plan.
The [OCaml controls](OPAM_BUILD.md#review-typed-ocaml-calls) follow
typed calls across switch roots and library edges. The native suite
compiles small implementations, checks interface consistency and
compares direct calls with local shadowing and partial applications.
The [C and C++ controls](CPP_CALLS.md) use synthetic ELF objects and
matching IR. The dedicated Clang suite compares real object metadata,
IR and assembly from offline authored fixtures without linking them.
Independent native checks compare real compiler output
or interpreter traces on authored fixtures. See the [roadmap](ROADMAP.md)
for independent application labels and release criteria.
