# Gleam packages from Hex

Use `depreach ci` in the development checkout to check a Gleam project.
DepReach reads the lower-case `manifest.toml` and `gleam.toml` without
downloading dependencies or running project code. Julia's `Manifest.toml`
uses an upper-case M. Preserve the spelling on Windows as well as Linux.

## Start with the lock

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json -o /reports/counts
```

Without approval the report contains aggregate counts. No package name
from this lock is sent to an advisory service. The scan is incomplete and
can exit 3. A repository with `gleam.toml` alone needs a lock from a
trusted build. Never run a dependency manager on an unreviewed checkout.

## Approve a selection

Use a protected job to identify the public releases from the intended
build. Record the SHA-256 of both input files as bytes. Independently
check each public Hex release and its outer package checksum. Compare
the dependency tree with the chosen project, including development
dependencies. Keep this approval outside the checkout and report tree.
An approval produced only by copying fields from the submitted lock
cannot establish public origin.

For a project with an approved `gateway` dependency on `codec`, a
receipt can look like this. Replace all placeholder digests with real
lowercase SHA-256 values.

```json
{
  "schema": 1,
  "registry": "https://hex.pm",
  "manifest_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "project_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
  "packages": [
    {
      "name": "gateway", "version": "1.2.3",
      "outer_sha256": "3333333333333333333333333333333333333333333333333333333333333333"
    },
    {
      "name": "codec", "version": "1.2.3",
      "outer_sha256": "4444444444444444444444444444444444444444444444444444444444444444"
    }
  ]
}
```

Run a dedicated job for one project at the scan root. Use the same
snapshot for all workers comparing this selection.

```sh
depreach ci /work/app --gleam-build /trusted/gleam.json \
  --offline --advisories /trusted/osv.json --fail-on any -o /reports/approved
```

For offline OSV data use `Hex` and the release name, for example
`codec`. The scanner records `pkg:hex/codec@1.2.3`. An OTP application
name can differ from the package name and never replaces it in a query.
If the approval disagrees with either file or an approved checksum,
the scan fails before querying packages. Unapproved packages and Git
or local sources remain outside the public inventory. DepReach never
opens a path from the manifest.

## Read the result

- `summary.json` records selected counts, missing roots, missing
  requirements, packages without a known root path and the hashes of
  the two inputs, the approval and the projected graph.
- Each affected component retains its checksum and scope in
  `dependency_paths[].gleam`. Main and development roots propagate
  separately over approved links. A shared package has scope `both`.
  The displayed path is a shortest known path. Inspect alternate parents
  and the SBOM to review additional routes.
- If an intermediate package is unapproved, the path can be `unknown`
  even when an immediate parent is known. A missing path does not clear
  a finding. JSON, HTML and SARIF keep the dependency path separate
  from call reachability, which is `unsupported` with a null Boolean.

The profile covers stable numeric Hex releases. It compares root
requirements from [Gleam project configuration](https://gleam.run/documentation/gleam-toml-reference/)
with the manifest. Use `[dependencies]` and `[dev_dependencies]`.
The older `[dev-dependencies]` spelling is accepted on its own.
Exact versions, numeric comparisons, `and` conjunctions, `~> 1.2` and
`~> 1.2.3` are supported for approved roots. The latter two forms
allow changes below 2.0.0 and 1.3.0 respectively. Package requirements
in the lock only list child names. The scanner cannot verify transitive
version ranges, the installed tree, the compiler version or source files.
Coverage therefore remains partial. The limits are 10,000 package
entries and 50,000 links including roots.

## Compare a later advisory snapshot

```sh
depreach watch /reports/approved --previous-advisories /trusted/osv.json \
  --offline --advisories /trusted/new-osv.json -o /reports/changed
```

Keep the previous report directory intact. The recheck validates the
saved projection and recomputes findings with the new advisory data.
Protect the original report separately. Internal hashes alone cannot
authenticate a fully rewritten report. Review the [offline controls](ADAPTER_CHECKS.md)
for the scope of the native comparisons with [Gleam 1.19.2](https://github.com/gleam-lang/gleam/releases/tag/v1.19.2).

## Review compiled Gleam calls

Use this profile for a protected Gleam 1.19.2 build targeting Erlang/OTP 27.
The review starts at an exported, first-party `main/0` and follows direct
calls to a function selected for a particular advisory and Hex version.
For example, `app.main/0` can call `gateway.pass/1` which in turn calls
`codec@decoder.read/1`. The module name uses the compiled spelling
of `codec/decoder`.

1. Approve the complete lock as above, including development packages.
   Every link and root must resolve. Only main and shared packages can
   own reviewed modules. An incomplete graph can still be scanned with
   `--gleam-build` alone.
2. In a separate trusted build, select the production modules and copy
   their exact `<module>.beam` bytes to a protected directory. Confirm
   the source, compiler, package ownership and enabled target outside
   DepReach. The compiler version must satisfy the project's `gleam`
   constraint if specified. Do not mix in test modules or JavaScript output.
3. Review the affected function and entry. Record `app` as the Hex
   package name or `null` for the project. Set `lock_sha256` to the hash
   of `manifest.toml` and `gleam_build_sha256` to the hash of the approval
   file itself. Replace all placeholder hashes and the advisory ID below.
   Protect this review separately from the project and reports.

```json
{
  "format": "depreach.gleam.review",
  "schema_version": 1,
  "otp": 27,
  "gleam_version": "1.19.2",
  "backend": "erlang",
  "lock_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "gleam_build_sha256": "5555555555555555555555555555555555555555555555555555555555555555",
  "entry": {"module": "app", "function": "main", "arity": 0},
  "modules": [
    {"module": "app", "app": null, "sha256": "6666666666666666666666666666666666666666666666666666666666666666"},
    {"module": "gateway", "app": "gateway", "sha256": "7777777777777777777777777777777777777777777777777777777777777777"},
    {"module": "codec@decoder", "app": "codec", "sha256": "8888888888888888888888888888888888888888888888888888888888888888"}
  ],
  "targets": [
    {"module": "codec@decoder", "function": "read", "arity": 1,
     "app": "codec", "purl": "pkg:hex/codec@1.2.3", "advisory": "TEST-1"}
  ]
}
```

```sh
depreach ci /work/app --gleam-build /trusted/gleam.json \
  --gleam-beams /trusted/modules --gleam-reviewed-targets /trusted/review.json \
  --offline --advisories /trusted/osv.json --fail-on any -o /reports/compiled
```

Open `index.html` or inspect `gleam_call_evidence` in JSON and SARIF.
Each witness identifies the owner, module, function, arity, artifact
digest and outgoing instruction offset. `summary.json` records the
entry, selection and traversal limits encountered in `gleam_calls`.

| Result | Meaning for the selected entry and target |
| --- | --- |
| `reachable` | A direct static path exists. Check recorded gaps and runtime conditions separately. |
| `no_path_found` | The modeled calls ended without a path or a recorded gap. |
| `unknown` | A missing module, dynamic call, unsupported helper, depth limit or undeclared dependency interrupted the search. |
| `unsupported` | No reviewed target matched this finding. |

A project may call an approved main dependency. A package may call
one of its declared children. A direct jump to a transitive package
in the lock alone cannot establish the call path. The scanner follows
calls within a single owner and requires exports across module boundaries.
An invalid selection or digest stops the scan with exit 4. Limits include
256 modules, 4 MiB per module, 64 MiB total, 256 targets and 64 calls
along a path.

This evidence leaves the inventory policy and `reachability` unchanged.
DepReach reads the bytecode without loading it into a VM. The review
does not prove source provenance, runtime execution or exploitability.
`watch` reuses the inventory and drops the call assessment. Use the
original report for [optional ranking](AI_REVIEW.md). Preview the
anonymous request offline before considering any provider.

```sh
depreach rank /reports/compiled --dry-run -o /reports/queue.json \
  --html /reports/queue.html
```
