# R snapshots and CRAN findings

Run an offline scan on a directory containing `renv.lock`. Supply an OSV
snapshot with CRAN entries. Use a fresh output directory for each run.

```sh
depreach ci inventory --offline --advisories advisories.json --fail-on any -o reports/r-snapshot
```

A finding for `pkg:cran/Codec@1.2-3` keeps that spelling. OSV version
`1.2.3` matches because R compares numeric segments separated by dots
or hyphens and ignores trailing zero segments. Names are case-sensitive.
The reader checks ECOSYSTEM events, explicit versions and unambiguous
SemVer intervals. An unsupported range leaves a lookup gap. A conflicting
advisory PURL cannot contribute aliases, fixes or matches.

## Which packages enter the inventory

- The snapshot needs one repository named `CRAN` pointing at
  `https://cloud.r-project.org` or `https://cran.r-project.org` with an
  optional trailing slash. Other mirrors and mixed registries leave gaps.
- Each public entry needs an exact package key and `Package`, a numeric
  `Version` with at least two parts, `Source` set to `Repository` and
  `Repository` set to `CRAN`. Conflicting case, remote overrides, path
  sources and Bioconductor entries are excluded from advisory queries.
  The report counts other entries without copying their private metadata.
- Recorded `Requirements` or required `Depends`, `Imports` and `LinkingTo`
  arrays supply package edges. Conflicting declarations and incompatible
  versions cannot establish a path. `Suggests` and `Enhances` do not add
  edges. The reader rejects cyclic package graphs and limits a snapshot
  to 10,000 package records and 50,000 dependency mentions.

## Show a path from the project

The lock alone cannot identify which packages the application uses
directly. A finding can list `locked_parents` while its project path
remains `unknown`. To assert direct packages, review the project separately
and store an approval outside the inventory and report directories.

```json
{
  "schema": 1,
  "lock_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "roots": ["Gateway"]
}
```

Replace the example digest with the SHA-256 of the exact approved lock
bytes. Protect both the approval and the step that produces it. Computing
a new digest from an unreviewed checkout does not establish trust.

```sh
depreach ci inventory --renv-build approval.json --offline --advisories advisories.json --fail-on any -o reports/r-approved
depreach watch reports/r-approved --offline --advisories updated.json -o reports/r-recheck
```

Use a single root-level lock for this mode. List distinct, accepted
package names. A stale digest or a private or missing root blocks analysis.
For a required edge from `Gateway` to `Codec` the path then shows both
packages. A second parent outside the approved graph cannot become an
alternate path. Rechecks use the saved graph and validate the recorded
versions and matches before advisory lookup. Keep the per-project findings
alongside the aggregate findings so both copies can be checked. These
consistency checks assume a trusted report directory.

The inventory remains partial even with approved roots. A snapshot cannot
verify installed files, separate development dependencies or establish
function calls. Reachability stays `unsupported` with `is_reachable: null`.
DepReach does not start R, restore the library, run hooks or modify the
snapshot. Ubuntu tests compare authored fixtures with R's `package_version`
and `tools::package_dependencies` separately.
