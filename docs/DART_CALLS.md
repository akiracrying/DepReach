# Review Dart calls in an approved Pub build

Two packages in the same lock can define functions named `encode`.
Use the Dart review to distinguish a call to `gateway.encode` from a call
through `gateway.forward` to the reviewed `codec.encode`. A lock-only
scan still covers the same package versions and advisories.

## Capture in a protected build

Use one trusted Dart 3.14.5 application with public pub.dev dependencies.
Each package and the application must declare a lower SDK version bound.
Prepare the [Pub graph and receipt](PUB_BUILD.md) for the application.
Keep the same checkout, SDK, package configuration and isolated application
cache. Keep a separate trusted DepReach checkout for the capture tool.
Never run a producer from a pull request being scanned.

The tool uses the [Dart analyzer](https://pub.dev/packages/analyzer/versions/14.8.0).
Provision its locked dependencies separately. The following Linux commands
start in the DepReach checkout. Set `APP` to the application, `PUB_CACHE`
to its cache, `TOOL_CACHE` to an independent tool cache and `EVIDENCE` to
an existing protected directory outside both the application and caches.
Use absolute paths. The capture destination must be new.

```sh
tool="$PWD/tools/dart_capture"
PUB_CACHE="${TOOL_CACHE:?}" dart pub get --enforce-lockfile --no-example --directory="$tool"
PUB_CACHE="${PUB_CACHE:?}" dart --packages="$tool/.dart_tool/package_config.json" \
  "$tool/bin/capture.dart" "${APP:?}" "${EVIDENCE:?}/build.json" "$EVIDENCE/capture" \
  bin/main.dart package:gateway/gateway.dart package:codec/codec.dart
```

Pass the entry unit first. Include any relevant application `lib/` units
and hosted library URIs, including the reviewed target even if unused.
The analyzer resolves declarations and import prefixes. An omitted unit
on the selected path can make the result unknown.

Keep `capture/calls.json` and `capture/sources/` private. The latter
contains **actual source files** named by SHA-256. A digest over an input
does not authenticate the producer. Review the resolved sources, SDK,
package graph and capture in a protected environment before approval.
The scanner checks the approved bytes locally. It checks declaration
positions outside comments and strings, direct import prefixes, simple
`show` and `hide` directives and the captured sequence of calls. Symbol
resolution still depends on the protected analyzer run. Only the separate
producer requires Dart.

## Approve the entry and targets

Write `review.json` outside the application. This example uses illustrative
offsets. Read the actual offsets from `calls.json` and verify them in the
original sources. Each offset points to the first character of an identifier
and counts UTF-16 code units starting at zero. Preserve line endings.
Use lowercase SHA-256 over exact file bytes for every digest.

```json
{
  "format": "depreach.dart.review",
  "schema_version": 1,
  "pub_build_sha256": "<build.json digest>",
  "calls_sha256": "<capture/calls.json digest>",
  "entry": {"uri": "bin/main.dart", "offset": 77},
  "targets": [
    {
      "purl": "pkg:pub/codec@1.2.3",
      "advisory": "TEST-codec",
      "uri": "package:codec/codec.dart",
      "offset": 27,
      "symbol": "encode",
      "sha256": "<codec.dart digest>"
    }
  ]
}
```

A separate reviewer must associate the advisory with this exact function
in this release. Include at most 256 target records. Targets must belong
to a hosted package with a main path. A development-only finding stays
in the lockfile policy even when it has no reviewed target.

## Scan and interpret the report

Stage only the approved `pubspec.yaml` and `pubspec.lock` in `inventory/`.
Use the same [offline advisory snapshot](CI.md) for comparisons.

```sh
depreach ci inventory --offline --advisories "$EVIDENCE/osv.json" \
  --pub-deps "$EVIDENCE/deps.json" --pub-build "$EVIDENCE/build.json" \
  --dart-calls "$EVIDENCE/capture/calls.json" \
  --dart-sources "$EVIDENCE/capture/sources" \
  --dart-reviewed-targets "$EVIDENCE/review.json" \
  --fail-on any -o reports/dart-calls
```

Compare the installation path with the function chain in `index.html`.
In JSON and SARIF, `pub_build_evidence` records package paths and
`dart_call_evidence` records the separate call result. Match by
`component_ref`. Follow the source hashes, declaration lines and outgoing
call positions in each witness. `summary.json` records the approved
digests and coverage under `projects[].dart_calls`.

| Observed evidence | Call result |
| --- | --- |
| The entry calls a helper that calls the exact reviewed declaration | `reachable` |
| Only a different same-named function is called in a fully modeled path | `no_path_found` |
| A dynamic receiver or unavailable source prevents a conclusion | `unknown` |
| No matching review for this package and advisory | `unsupported` |

A changed source, conflicting version or stale approval fails the review.
A separate inventory scan can still check packages. Rechecking advisories
with `watch` requires a new call review to obtain fresh call evidence.
No status here confirms execution or exploitability, closes a finding
or changes the advisory failure policy.

## Scope

- One explicit `bin/` entry, synchronous zero-argument top-level functions,
  direct resolved calls and straight-line bodies. Cross-package calls require
  an approved direct dependency edge. Use direct imports with plain package
  or relative URIs. Conditional imports, parts and ambiguous bindings can
  prevent a review. Initialization, framework callbacks,
  async scheduling and instance dispatch are outside the model.
- No overrides, workspaces, path, Git or Flutter SDK dependencies for this
  call profile. Use the wider [inventory and path support](PUB_BUILD.md)
  when the call profile does not apply.
- At most 512 selected units, 2 MiB per file, 32 MiB of source in total,
  50,000 functions and 100,000 call sites. The lexical checks limit nesting
  to 256 levels, import directives to 4,096 tokens each and imported name
  checks to 200,000. Bounded traversal retains gaps.
  The report shows up to eight witnesses per finding.
