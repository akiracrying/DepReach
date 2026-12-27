# Haskell units in a Cabal install plan

Use a plan produced by a trusted build on the intended GHC version and
platform. Copy `dist-newstyle/cache/plan.json` to `inventory/cabal-plan.json`.
The dedicated filename avoids confusing other projects' `plan.json` files
with Cabal exports. DepReach never starts Cabal or GHC, evaluates Setup.hs
or fetches an archive.

## Prepare a review

Keep the exported plan outside untrusted changes. Review its flags, local
units, component edges, target platform and any Cabal file revisions. For
each public unit, check its name, exact version and source archive SHA-256
against the trusted Hackage index. Record each approved unit separately.
Multiple builds of one release must agree on its archive hash.

The approval below illustrates one local executable, an intermediate
library and a second package. Replace the sample IDs and digests, including
the SHA-256 of the entire exported plan. Store this file outside both the
inventory and output directories. Protect the approval step independently
of the branch being analyzed.

```json
{
  "schema": 1,
  "plan_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "roots": ["app-1-inplace-demo"],
  "packages": [
    {
      "unit_id": "gateway-lib",
      "name": "gateway",
      "version": "2.0",
      "sha256": "3333333333333333333333333333333333333333333333333333333333333333"
    },
    {
      "unit_id": "codec-app",
      "name": "Codec",
      "version": "1.2.3",
      "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
    }
  ]
}
```

Run an isolated scan with one approved plan. The OSV snapshot needs
Hackage records. Choose fresh output directories for each command.

```sh
depreach ci inventory --cabal-build approval.json --offline --advisories advisories.json --fail-on any -o reports/haskell
depreach watch reports/haskell --offline --advisories updated.json -o reports/haskell-recheck
```

Without the approval, only aggregate counts are available. The approved
report contains the selected local unit IDs, public components, archive
hashes and build platform. Project paths, program arguments and unapproved
sources stay out of public queries. Keep the entire report from a trusted
run. Rechecks compare the saved graph, project findings and aggregate
findings before contacting an advisory provider.

## Interpret repeated installations

A finding on `pkg:hackage/Codec@1.2.3` may refer to two different units.
Inspect each `dependency_paths` entry and its `cabal` details. A shortest
recorded path shows unit IDs and the component that required each edge.
The roles include alternate routes, even when the displayed path is
shorter. DepReach tracks the first non-library dependency on each route.

| Role | Meaning |
| --- | --- |
| `library` | Ordinary library dependency, including a library used by a local executable |
| `setup` | Dependency of a setup component |
| `tool` | Build executable required through `exe-depends` |
| `test` | Library needed by a test component |
| `bench` | Library needed by a benchmark component |

A local root selects all its recorded components. Public aggregate units
can include a library and its setup component. Other approved units use
a single named component. The scanner follows references by exact unit
ID. An unapproved intermediary cannot establish a path. Missing edges,
pre-existing compiler packages and other sources leave coverage gaps.

Matching uses the exact case-sensitive Hackage name. Cabal orders
`1.2.3` before `1.2.3.0`. Use explicit OSV versions or ECOSYSTEM events
for versions with more or fewer than three numeric parts. The selected
source must be a global secure repository archive at
`https://hackage.haskell.org`. The parser bounds an export to 10,000
units and 50,000 dependency mentions.

A build plan cannot establish installation or execution. Coverage stays
partial. Inventory reachability stays `unsupported` with `is_reachable: null`.
A policy on matched findings can pass with gaps. Use `--require-complete`
if partial coverage must block the pipeline.

Ubuntu controls compare versions against the Cabal library and create an
offline plan from three authored local packages. The public-origin control
keeps those unit IDs and edges and substitutes synthetic Hackage metadata.

## Review Haskell IO calls

Use this optional review for a single executable built by GHC 9.10.3.
It follows direct calls from `Main.main` through the selected Cabal library
units. For example, `Main.main` can call `Gateway.forward`, which in turn
calls `Codec.bad`. A second installation of `Codec` can have the same
source, module name and symbol. Each step must identify the exact unit
required by its caller. A setup, test, benchmark or build tool dependency
cannot supply that edge.

### Export Core from a trusted build

Keep the build and export outside the scanner. Use a protected build with
`-O0 -fwrite-if-simplified-core` on the executable and the selected libraries.
Preserve the exact unit IDs, including the executable's `-this-unit-id`.
Retain the original plan, GHC options, source revisions, interfaces and their
digests together. Use a native build on the intended platform. Only pass
interfaces and a GHC library directory from a trusted build to the helper.
The helper uses GHC's binary interface reader. Never run it on artifacts
provided by an untrusted pull request.

Compile the [capture tool](../tools/ghc_capture/Main.hs) from the matching
source distribution or a trusted checkout. Start with the executable's
`Main.hi`, followed by the other selected interfaces. Use fresh destinations.

```sh
mkdir -p build/capture
ghc -O0 -no-user-package-db -package ghc -outputdir build/capture \
  -o build/ghc-capture tools/ghc_capture/Main.hs
build/ghc-capture "$(ghc --print-libdir)" build/app/Main.hi \
  build/gateway/Gateway.hi build/codec/Codec.hi > calls.json
```

Require a successful exit before retaining the JSON. The helper reads
typed Core and checks the generated `runMainIO` wrapper against the selected
`Main.main`. It declines unsupported interfaces, including missing Core or
Template Haskell splices. It accepts up to 256 interfaces, 32 MiB each,
128 MiB combined and 20,000 recorded functions. The scanner accepts a
calls file up to 16 MiB. GHC source fingerprints identify the compiler's
inputs. Use SHA-256 for the separate approval of the exported bytes.

### Approve the entry and targets

Match the executable unit and component to the local root in the approved
Cabal plan. Review the exact public package version and affected binding
against the advisory. Supply the SHA-256 of `approval.json` from the
inventory example and the SHA-256 of `calls.json`. Replace the illustrative
hashes and identifiers below. Protect this review independently of the
branch under analysis. A consistent set of self-reported digests alone
cannot authenticate a build.

```json
{
  "format": "depreach.haskell.review",
  "schema_version": 1,
  "cabal_build_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "calls_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "entry": {
    "unit_id": "app-1-inplace-demo",
    "component": "exe:demo",
    "module": "Main",
    "name": "main",
    "arity": 0
  },
  "targets": [
    {
      "unit_id": "codec-app",
      "module": "Codec",
      "name": "bad",
      "arity": 1,
      "purl": "pkg:hackage/Codec@1.2.3",
      "advisory": "TEST-1"
    }
  ]
}
```

```sh
depreach ci inventory --cabal-build approval.json --haskell-calls calls.json \
  --haskell-reviewed-targets review.json --offline --advisories advisories.json \
  -o reports/haskell-calls
depreach rank reports/haskell-calls --dry-run --provider openai \
  --model offline-preview -o reports/haskell-priorities.json
```

Inspect `haskell_calls` in the project summary and `haskell_call_evidence`
in JSON or SARIF. The HTML shows each witnessed unit, component, name
and arity. Only witnessed paths are eligible for [anonymous ranking](AI_REVIEW.md).
The provider receives no package, function or module names. A saved
inventory recheck preserves dependency paths and evaluates fresh advisories
without inferring new call paths.

### Interpret the result

The supported entry has type `IO ()`. Reviewed functions accept 1 to 64
`Int` arguments and return `IO ()`. Each modeled call supplies all arguments
as parameters or boxed integer literals. The model follows one direct
application at the head of each body. A recognized `pure ()` ends the chain.
An unused import has no edge. Even at `-O0` the compiler may simplify a
binding or remove unused code. The result describes the emitted Core.

The scanner follows up to 64 edges and accepts up to 256 reviewed targets.
It displays at most eight paths per finding. A confirmed static path gives
`reachable`. An exhausted supported path gives `no_path_found`. A missing
target review gives `unsupported`. If no path is confirmed, missing modules,
unreviewed copies, deferred expressions, partial applications, branches or
higher-order dispatch can produce `unknown`. Both uncertain statuses have
`is_reachable: null`. The call review cannot establish runtime execution or
exploitability. It leaves inventory policy and original findings intact.
