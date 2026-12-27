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
partial, and call reachability stays `unsupported` with `is_reachable: null`.
A policy on matched findings can pass with gaps. Use `--require-complete`
if partial coverage must block the pipeline.

Ubuntu controls compare versions against the Cabal library and create an
offline plan from three authored local packages. The public-origin control
keeps those unit IDs and edges and substitutes synthetic Hackage metadata.
