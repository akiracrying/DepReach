# Review Swift compiler calls

Start at one approved compiled function and follow direct calls into
pinned SwiftPM packages. A library can export both `encode()` and
`encode(_ value: Int)`. Approval of one overload never authorizes its
namesake. A source alias such as `Codec` can name a different compiled
module, `CodecKit`.

The package path explains installation. The function chain uses a
separate compiler export. Each call step identifies its exact symbol,
module and file digest. Line numbers refer to the **SIL file**, not to
Swift source.

## Capture the build

1. Keep the [SwiftPM graph and approval](SWIFT_BUILD.md) for a single
   protected build. Record the observed revision for every checkout.
2. In that same trusted environment, collect raw
   [Swift Intermediate Language](https://github.com/swiftlang/swift/blob/main/docs/SIL/SIL.md)
   for each selected module. Preserve the compiler version, target, flags,
   module aliases, inputs and approval in protected build records.
3. Choose a root function, confirm its definition and review the exact
   affected declarations for each advisory. Use the compiled names
   following `@` in SIL. Do not copy the `@` or a demangled comment.
4. Save the original compiler output and record its SHA-256. Give each
   module a distinct portable filename ending in `.sil` in a new
   directory. Keep it outside both the inventory and the report.

For a trusted single-file module, this command illustrates the relevant
compiler options. Use the actual build's module search path and flags.
Prepare `EVIDENCE/sil` before running it.

```sh
swiftc -parse-as-library -Onone -emit-silgen -module-name Gateway \
  -I "${MODULES:?}" -module-alias Codec=CodecKit Gateway.swift \
  -o "${EVIDENCE:?}/sil/Gateway.sil"
```

A real build can run plugins, macros and manifest code. Use only a
protected producer. The scanner reads saved text and never launches
Swift, evaluates a manifest or opens paths named by SIL instructions.
Treat compiler output and reports as private. They may reveal internal
module and function names.

## Approve the module map

Store `review.json` independently of untrusted project changes. This
example follows `App.start` through `Gateway.forward` to the no-argument
`CodecKit.encode`. Replace placeholder hashes and illustrative revisions
with observed values. Each SHA-256 covers the exact bytes of one file.
Each dependency entry needs the package URL and 40-character revision of
the corresponding checkout. Use `null` for both fields of the root.

```json
{
  "format": "depreach.swift.review",
  "schema_version": 1,
  "swift_build_sha256": "<SHA-256 of build.json>",
  "entry": {"module": "App", "symbol": "$s3App5startyyF"},
  "modules": [
    {
      "module": "App", "file": "App.sil", "sha256": "<App SIL digest>",
      "purl": null, "revision": null
    },
    {
      "module": "Gateway", "file": "Gateway.sil", "sha256": "<Gateway SIL digest>",
      "purl": "pkg:swift/github.com/Team/Gateway@2.0.0",
      "revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
      "module": "CodecKit", "file": "CodecKit.sil", "sha256": "<CodecKit SIL digest>",
      "purl": "pkg:swift/github.com/Team/ExampleKit@1.2.3",
      "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "targets": [
    {
      "purl": "pkg:swift/github.com/Team/ExampleKit@1.2.3",
      "advisory": "TEST-SwiftURL",
      "module": "CodecKit", "symbol": "$s8CodecKit6encodeyyF"
    }
  ]
}
```

Use the complete [mangled symbol](https://github.com/swiftlang/swift/blob/main/docs/ABI/Mangling.rst).
The illustrative `$s8CodecKit6encodeyySiF` takes an integer and is a
different target. A display name, repository name or source alias is
insufficient to map a compiled module to a package. This mapping relies
on the protected review. A file hash alone cannot establish provenance.

## Check the selected entry

Stage `Package.swift` and `Package.resolved` in `inventory/`. Keep the
[offline advisory snapshot](CI.md), export, receipt, modules and catalog
outside it. Use a fresh output directory.

```sh
depreach ci inventory --offline --advisories "$EVIDENCE/osv.json" \
  --swift-deps "$EVIDENCE/deps.json" --swift-build "$EVIDENCE/build.json" \
  --swift-sil "$EVIDENCE/sil" --swift-reviewed-targets "$EVIDENCE/review.json" \
  --fail-on any -o reports/swift-calls
```

Compare `swift_build_evidence` and `swift_call_evidence` by component
reference and checkout revision in `findings.json` or SARIF. Expand the
reviewed path in `index.html`. `projects[].swift_calls` in `summary.json`
records the selected scope, digests and function counts. The lockfile
gate still covers every advisory. A reviewed call cannot establish execution
or exploitability.

| Result | Meaning for the approved entry |
| --- | --- |
| `reachable` | A modeled call chain reached an exact reviewed symbol. |
| `no_path_found` | The modeled search finished without that symbol. |
| `unknown` | Indirect dispatch, an omitted function or another limit prevented a conclusion. |
| `unsupported` | No review matched the package version and advisory. |

## Boundaries

- Only raw `sil_stage raw` text and directly resolved `function_ref`
  values used by `apply` can establish calls. Taking a reference alone
  does not invoke a function. Unsupported instructions, branches and
  closure conversions limit the search. Only simple synchronous signatures
  are modeled. The scanner compares compatible parameter and result types
  and checks a subset of plain top-level type encodings. It does not
  implement a full Swift demangler or verify arbitrary SIL. Use the
  original output from a trusted compiler.
- Use explicit ASCII module prefixes. The selected functions must have
  definitions. Multiple modules can belong to one package. Each modeled
  cross-package call requires an approved dependency edge. Inconsistent
  hashes, module identities, duplicate definitions and stale revisions
  invalidate the review.
- Use 2–128 modules, up to 16 MiB per file and 64 MiB total. The review
  accepts up to 50,000 definitions, 100,000 modeled calls and 256 target
  records. Up to eight witnesses per finding can be displayed. Save
  the original inputs for independent verification.
