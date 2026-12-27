# Verify Zig source dependencies

DepReach reads a literal subset of Zig 0.15.2 `build.zig.zon` files.
A plain scan reports counts and gaps. To check a specific selection,
supply a protected build approval, the approved source archives and
an [exact local advisory catalog](PURL_ADVISORIES.md). The scanner
does not run Zig, load `build.zig` or contact package hosts.

## Run a dedicated job

Use a clean project directory with one root `build.zig.zon`. Put
approvals, archives, catalogs and reports outside the checkout. Use
local paths without symbolic links. Provide a separate directory for
archives and a fresh output directory for each run.

```sh
depreach ci /work/app --offline --purl-advisories /trusted/catalog.json \
  --zig-build /trusted/build.json --zig-archives /trusted/archives \
  --fail-on high -o /reports/zig
```

In `index.html` inspect the affected commit, the Zig package hash and
the archive SHA-256. A finding has one path per selected package with
alternate parents recorded separately. A direct alias and a transitive
alias to the same selected package share one identity. The graph in
`project-0001/sbom.json` stores a digest of each incoming alias and
whether it was lazy. Keep the report private. Short aliases may be
recognizable from their hashes.

## Prepare the approval

1. In a trusted build, record the exact root manifest bytes and the
   selected dependency closure. Review each public GitHub origin and
   full commit independently. Keep the original `.tar.gz` bytes. A
   newly packed archive can differ even with identical source files.
2. Use the selected package hashes from the build. Compare them with
   the parent declarations. Record each lazy dependency the build
   actually selected by parent and alias. The manifest alone cannot
   identify those selections.
3. Compute a SHA-256 of each approved archive. Save it as
   `<lowercase-sha256>.tar.gz` under `--zig-archives`. Keep the approval
   in a protected store independent of the scanned code.
4. Save the following shape as `build.json`. Replace the illustrative
   values. Include every selected public package once. For a nested lazy
   selection replace `root` with the immediate parent's native Zig package
   hash. For no selected lazy dependencies use `"lazy": []`.

```json
{
  "schema": 1,
  "zig_version": "0.15.2",
  "manifest_sha256": "<SHA-256 of the root build.zig.zon>",
  "packages": [
    {
      "purl": "pkg:github/acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "hash": "<Zig package hash from the parent declaration>",
      "archive_sha256": "<SHA-256 of the approved compressed archive>"
    }
  ],
  "lazy": [{"parent": "root", "alias": "codec"}]
}
```

In this example the root selects `.codec` with `.lazy = true`, the exact
`.hash` above and a literal `.url` of
`https://github.com/acme/demo/archive/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tar.gz`.
Use lowercase owner and repository names and a 40-character lowercase
commit ID. Matching follows the [GitHub package URL definition](https://raw.githubusercontent.com/package-url/purl-spec/main/types/github-definition.json)
with a narrower commit-only version policy. A repository tag, mutable
branch, URL mirror or Actions release cannot substitute for that commit.

An authored `catalog.json` for the selected commit could contain

```json
{
  "format": "depreach.purl.advisories",
  "schema_version": 1,
  "records": [
    {
      "registry": "https://github.com",
      "purl": "pkg:github/acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "id": "LOCAL-1",
      "severity": "HIGH",
      "summary": "Example review of the approved commit",
      "references": ["https://example.invalid/advisory"]
    }
  ]
}
```

## What is verified

DepReach checks the approved compressed bytes before reading the archive
in memory. It applies the package's [Zig path selection](https://raw.githubusercontent.com/ziglang/zig/0.15.2/lib/init/build.zig.zon)
and reproduces the [native regular-file hash](https://raw.githubusercontent.com/ziglang/zig/0.15.2/src/Package/Fetch.zig).
The package name and version belong to the Zig token. The advisory version
is the approved repository commit. An excluded file may change without
changing the Zig token. The independent archive digest covers it too.
Each selected archive must include `build.zig.zon` in its selected paths
and supply a valid package fingerprint.

DepReach checks parent URL and hash together, rejects unreachable approvals,
cycles and conflicting identities, and reports missing approvals separately.
Disabled lazy edges stay out of the selected graph even when another parent
selected the same package. It never follows local `.path` declarations.
Local references, unapproved sources and skipped lazy dependencies appear
as counts, without their original names or addresses.

## Boundaries and rechecks

- Use literal fields, ordinary line comments, plain package names, stable
  numeric `x.y.z` versions and simple dependency aliases. Quoted aliases
  can contain hyphens. Escaped strings, expressions, unknown fields and
  duplicate keys are unsupported. Each manifest is limited to 256 KiB,
  128 selected path entries and 512 dependency declarations.
- An approval covers up to 128 packages and 2,048 declarations. Keep
  `build.json` within 1 MiB. Use gzip-compressed USTAR with one wrapper
  directory and ordinary files and directories. A leading Git PAX commit
  comment must match the selected commit. Links and conflicting paths are
  refused. Per archive the limits are 4,096 entries, 16 MiB compressed and
  32 MiB expanded. Each aggregate size is limited to 128 MiB.
- The result is partial. It cannot establish installation, runtime
  execution or exploitability. Reachability stays `unsupported` with
  `is_reachable: null`. A missing catalog record leaves an assessment gap.
  `--require-complete` blocks a partial scan. No automatic patch applies.
- Recheck saved reports with the original protected catalog. A new
  advisory on another commit cannot close an existing finding. Re-scan
  after changing the build, approval or archive set.

```sh
depreach watch /reports/zig --previous-advisories /trusted/catalog.json \
  --offline --purl-advisories /trusted/next.json -o /reports/zig-recheck
```
