# R snapshots with CRAN and Bioconductor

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
  optional trailing slash. Additional R repositories and other mirrors leave gaps.
- Each public CRAN entry needs an exact package key and `Package`, a numeric
  `Version` with at least two parts, `Source` set to `Repository` and
  `Repository` set to `CRAN`. Conflicting case, remote overrides, path
  sources and unapproved Bioconductor entries are excluded from advisory queries.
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


## Approve a Bioconductor release

A project can import a CRAN package that depends on a Bioconductor
package. The two registries can have the same package name and version.
An advisory for one registry must never transfer to the other.

The [renv lock format](https://github.com/rstudio/renv/blob/main/R/lockfile.R)
can record a separate `Bioconductor.Version`. This profile needs a single
public CRAN repository under `R.Repositories` as above, an exact R patch
version and a top-level `Bioconductor` object containing `Version`.
The [package source](https://github.com/rstudio/renv/blob/main/R/bioconductor.R)
must be `Bioconductor`. If present, `Repository` must be `Bioconductor`
or `Bioconductor` followed by a space and the recorded release. A
`biocViews` field alone establishes no registry identity.

Use schema 2 to approve Bioconductor entries alongside the project roots.
In an independent job, confirm the selected R version is appropriate for
the release. Check every approved name and exact version spelling against
the protected `src/contrib/PACKAGES` index for its channel. Hash the
original index bytes. Pin one digest per channel with different digests
for different channels. The scanner compares your receipt with the lock.
It does not fetch or authenticate the indexes.

The following example uses illustrative package data and digests.

```json
{
  "schema": 2,
  "lock_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "roots": ["Gateway"],
  "bioconductor": {
    "release": "3.21",
    "r_version": "4.5.2",
    "packages": [
      {
        "name": "Codec",
        "version": "1.2-3",
        "repository": "https://bioconductor.org/packages/3.21/bioc",
        "index_sha256": "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
      }
    ]
  }
}
```

Use the exact base URL `https://bioconductor.org/packages/<release>/`
followed by one of these paths, without a trailing slash.

| Repository path | Recorded channel |
| --- | --- |
| `bioc` | `software` |
| `data/annotation` | `annotation` |
| `data/experiment` | `experiment` |
| `workflows` | `workflows` |
| `books` | `books` |

Run the same `--renv-build` command with the schema 2 approval and OSV
data. A lock alone and schema 1 keep their existing CRAN coverage.
Conflicting approvals stop the scan before lookup. Unapproved packages
stay outside public lookups and can leave an edge unresolved.

DepReach uses a [generic PURL](https://github.com/package-url/purl-spec/blob/main/types/generic-definition.json)
with a dedicated namespace and two qualifiers. In the example the exact
identity is `pkg:generic/bioconductor/Codec@1.2-3?bioconductor_release=3.21&channel=software`.
The [OSV ecosystem](https://ossf.github.io/osv-schema/) is `Bioconductor`
and the package name is `Codec`. The advisory version comparison uses R
numeric ordering. If the advisory supplies a PURL, the release and channel
must agree. An explicit network lookup sends the name and package version
in that ecosystem. The index hash stays local.

The JSON and SARIF dependency paths include the selected package's
release, channel and index SHA-256. A version constraint can invalidate
the route while preserving a matched advisory. To review a call into a
Bioconductor package, use its full qualified PURL as both the source owner
and the target in the procedure below.

## Review R namespace calls

A dependency path and a call path answer different questions. For example,
the project can depend on `Gateway` which imports `Codec`. The version of
`Codec` can match an advisory even if the application never calls its
reviewed function. To check a specific path, prepare a protected source
selection and an independently reviewed target catalog.

### Prepare a parser export

In an isolated, trusted job, verify the approved library versions, source
file ownership, application entry, namespace exports and dependency edges.
Use the exact R 4.5 patch version recorded in `renv.lock`. Required R version
constraints on each selected package must admit that version. Check the package
build and its namespace separately, including any generated code. Keep
the selected source files in a flat directory outside the inventory.
Use a trusted checkout or source distribution for the capture tool.

For example, consider these three files in `src`.

| File | Contents |
| --- | --- |
| `main.R` | `run <- function(x) Gateway::forward(x)` |
| `gateway.R` | `forward <- function(x) Codec::encode(x)` |
| `codec.R` | `encode <- function(x) x` |

Save the following selection as `selected.json`. Use a null package for
application files. List only the actual namespace exports defined in each
file, sorted by name. An empty list is appropriate for a private helper.

```json
{
  "schema": 1,
  "units": [
    {"file": "main.R", "purl": null, "exports": []},
    {"file": "gateway.R", "purl": "pkg:cran/Gateway@2.0", "exports": ["forward"]},
    {"file": "codec.R", "purl": "pkg:cran/Codec@1.2-3", "exports": ["encode"]}
  ]
}
```

Run the [capture tool](../tools/r_capture/capture.py) with a trusted
absolute path to Rscript. Use a fresh output file in an existing private
directory outside the sources. The tool uses a temporary working directory,
a clean environment, `--vanilla` and the base R parser. It reads the
selected files as text and never evaluates their expressions. It records
the parser version, SHA-256 of each file, ownership, exports, terminal
token classes and coordinates. Protect the export as sensitive metadata.

```sh
python -I tools/r_capture/capture.py --rscript /usr/bin/Rscript \
  --sources src --manifest selected.json --output calls.json
```

### Bind the reviewed target

Verify `approval.json` as described above, then approve the exact
`calls.json` and source files in a separate step. Replace the digest
placeholders below with lowercase SHA-256 hex of the indicated file bytes.
Use the exact package version spelling and the real advisory ID or one
of its aliases. A reviewed target must be an export. Keep the approved
files outside the project and output directories. A matching digest
detects drift but cannot authenticate a replacement approval.

```json
{
  "format": "depreach.r.review",
  "schema_version": 1,
  "renv_build_sha256": "<approval.json digest>",
  "calls_sha256": "<calls.json digest>",
  "entry": {"symbol": "run", "sha256": "<main.R digest>"},
  "targets": [
    {
      "purl": "pkg:cran/Codec@1.2-3",
      "advisory": "TEST-CRAN",
      "symbol": "encode",
      "sha256": "<codec.R digest>"
    }
  ]
}
```

Save this as `review.json`. Run the scanner without an R installation.
Compare the role of each function, file digest and call line in the HTML
report. The [optional priority preview](AI_REVIEW.md#rank-build-witnesses)
uses only witnessed paths. It makes no provider request in dry-run mode.

```sh
depreach ci inventory --offline --advisories advisories.json \
  --renv-build approval.json --r-sources src --r-calls calls.json \
  --r-reviewed-targets review.json --fail-on any -o reports/r-reviewed
depreach rank reports/r-reviewed --dry-run -o reports/r-rank.json --html reports/r-rank.html
```

### Interpret the result

- `r_call_evidence` in JSON and SARIF records a path from `run` through
  `forward` to `encode` for the matching example. The scanner follows
  direct positional calls to selected local functions and explicit
  `Package::functionName` calls to approved exports. Each crossing needs
  a direct recorded dependency or an approved root.
- A body that only returns `x` can yield `no_path_found` within this model.
  The expression `ignore(Codec::encode(x))` leaves `unknown` because
  `ignore` may never force the promise. Dispatch through `UseMethod`,
  unverified continuations, unsupported expressions and missing functions
  also leave gaps. An unrelated advisory stays `unsupported`.
- A static witness never establishes runtime use or exploitability.
  The inventory policy still applies to all matches. A recheck uses the
  snapshot and discards prior call evidence. Rerun a complete review
  after a source, parser, approval or namespace change.

Use 2 to 128 distinct UTF-8 files of up to 1 MiB each and 8 MiB together.
Use LF or CRLF and simple filenames such as `part_1.R`. Use unique top-level
`name <- function(x) ...` declarations with simple positional parameters.
The profile excludes default arguments, variadic declarations, arbitrary
top-level code and computed names. It does not model package initialization,
the search path, runtime rebinding or execution of native extensions.
Unsupported structure or inconsistent inputs stop the scan with exit 4.
Limits include 100,000 tokens, 20,000 functions, 256 reviewed targets,
64 calls per path and eight witnesses per finding.
