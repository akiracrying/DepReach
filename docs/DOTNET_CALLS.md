# Review managed calls for one NuGet target

The development CLI can trace calls from a managed executable to a reviewed
method on one selected target of a [NuGet restore](CI.md#maven-and-nuget-build-exports).
The example below follows `Demo.Program.Main` through `Sample.Bridge` to
`Lib.Codec.Encode` in the runtime DLL of `Sample.Codec`. The same
capture tool handles [F# and Visual Basic entries](#f-and-visual-basic-entries).
The selected method comes from the executable's CLI header.

## Prepare a capture in a trusted build

Use one successful restore and its corresponding DLLs. Preserve exact
`project.assets.json` bytes. Use private read-only snapshots, regular files
without links, an isolated job with memory and CPU limits and a trusted SDK.
Only the pinned capture tool is executed. Do not copy MSBuild configuration
from a scanned project into the tool build. Run the example with the .NET 8
SDK, an empty external `WORK` directory, a trusted DepReach checkout in
`DEPREACH` and an absolute `BUILD` path to the selected build artifacts.

```bash
set -eu
mkdir "$WORK/tool" "$WORK/inventory"
cp "$DEPREACH/scripts/il_capture.cs" "$WORK/tool/"
cp "$DEPREACH/scripts/il_capture.csproj.in" "$WORK/tool/il_capture.csproj"
cd "$WORK/tool"
printf '%s\n' '<configuration><packageSources><clear /></packageSources></configuration>' > NuGet.Config
dotnet build il_capture.csproj -c Release -o "$WORK/helper" \
  --configfile NuGet.Config --disable-build-servers
cp "$BUILD/obj/project.assets.json" "$WORK/inventory/"
dotnet "$WORK/helper/il_capture.dll" "$WORK/inventory/project.assets.json" net8.0 \
  "$BUILD/App.dll" "$BUILD/Sample.Bridge.dll" "$BUILD/Sample.Codec.dll" \
  > "$WORK/il.json"
sha256sum "$WORK/il.json" "$BUILD/App.dll" "$BUILD/Sample.Bridge.dll" "$BUILD/Sample.Codec.dll"
```

The Python distribution includes both source files in `scripts/`. The
first DLL must be the application. Provide dependency DLLs explicitly.
The helper reads PE metadata, method bodies, references and instruction
offsets. It never follows paths in the restore file or loads target code.
Use the exact `targets` key for a framework and optional runtime identifier,
for example `net8.0/linux-x64`. The helper checks the application's target
framework attribute. The runtime identifier is a build selection supplied
by the trusted job. It is not inferred from the IL.

## Review and scan

Approve the digest of the complete capture and each DLL independently
of the change under review. Verify the advisory applicability, version,
target, method signature and runtime asset mapping in the trusted build.
A party able to change both the capture and approval controls the evidence.
Keep that approval and the capture outside the inventory. Replace each
placeholder with a lowercase SHA-256 digest in `approved.json`.

```json
{
  "format": "depreach.dotnet.review",
  "schema_version": 1,
  "target": "net8.0",
  "il_sha256": "<il.json digest>",
  "entry_sha256": "<App.dll digest>",
  "libraries": [
    {
      "purl": "pkg:nuget/Sample.Bridge@2.0.0",
      "asset": "lib/net8.0/Sample.Bridge.dll",
      "sha256": "<Sample.Bridge.dll digest>"
    },
    {
      "purl": "pkg:nuget/Sample.Codec@1.2.3",
      "asset": "lib/net8.0/Sample.Codec.dll",
      "sha256": "<Sample.Codec.dll digest>"
    }
  ],
  "targets": [
    {
      "purl": "pkg:nuget/Sample.Codec@1.2.3",
      "advisory": "TEST-CLR",
      "sha256": "<Sample.Codec.dll digest>",
      "owner": "Lib.Codec",
      "name": "Encode",
      "signature": "static Void(Int32)"
    }
  ]
}
```

Run the scanner with only the restore file in the inventory directory.
This step requires neither an SDK nor the DLLs.

```bash
depreach ci "$WORK/inventory" --offline --advisories "$WORK/osv.json" \
  --dotnet-il "$WORK/il.json" --dotnet-reviewed-targets "$WORK/approved.json" \
  --fail-on high -o "$WORK/report"
```

Inspect **.NET static call review** in HTML, `dotnet_calls` in the project
summary and `dotnet_call_evidence` in JSON and SARIF. Each witness names one
component reference and target. It records method signatures, module version
IDs (MVID), declaration tokens, DLL digests and outgoing IL offsets. A method
token is local to one module. Protect these reports as internal build metadata.
The original restore and call capture can contain more private data.

| Status | Meaning |
| --- | --- |
| reachable | The modeled IL contains a path to an approved method on the selected target. |
| no_path_found | This traversal completed without a matching path. Check other targets and entry points separately. |
| unknown | Uncertainty prevented a conclusion, including dispatch, initialization or traversal limits. |
| unsupported | The affected package and advisory have no approved target in this review. |

The scanner keeps the affected version, original policy and open risk.
A static path cannot establish production execution or exploitability.
`--require-complete` also treats incomplete call review as a gap. Invalid
inputs cause scan error 4. A watch recheck does not replay method evidence.

### Scope of a negative result

The SCA brief applies `no_path_found` only to the component reference
for the reviewed framework and optional runtime identifier. For example,
when the same version appears under `net8.0`, `net9.0` and `net10.0`,
a disconnected path on `net8.0` leaves the other two installations
`unknown` with `is_reachable: null`. Their order in the restore file
does not matter. Entries for this finding carry `dotnet_review_target`.
Match each reference to the target in the finding's dependency paths.

An unresolved indirect call remains `unknown`. Without a matching reviewed
method the result is `unsupported`. A missing or inconsistent target in a
saved IL review prevents brief generation. Preserve the original scan
decision and regenerate the report with verified inputs. An older brief
without the selected target cannot rule out calls in sibling installations.

## F# and Visual Basic entries

Follow the same build and capture procedure. Keep the original casing
from the compiled metadata. For a method named exactly `Main`, the tool
emits schema 1 and the approval above still applies. For another supported
identifier it emits schema 2. Use a schema 2 approval with all the fields
shown above plus an `entry` object. For example, the following fields
describe the [F# fixture](../tests/test_fsharp_calls_native.py).

```json
{
  "schema_version": 2,
  "entry": {
    "owner": "Demo.Program",
    "name": "main",
    "signature": "static Int32(String[])",
    "token": 100663299
  }
}
```

Check these values independently against the application DLL for this
build. The decimal token is a MethodDef in that module. Rebuilding can
change it. Require the exact method, owner, signature and token, along with
the application and capture digests. A different entry, wrong case or
mismatched schema stops the scan. The HTML overview shows the selected
method even when no witness is available.

The F# fixture selects `main` with `[<EntryPoint>]`. It calls a helper
that forwards to the dependency and then to `Encode(Int32)`. Another method
named `Main` calls `Encode(String)` but has no path from the selected
entry. The [Visual Basic fixture](../tests/test_vb_calls_native.py) uses
`StartupObject` to select one module, with both `Main` and `mAiN` spellings
tested in separate builds. Both languages also have an interface call
whose runtime target remains unknown.

The evidence uses compiled names. It cannot infer source language,
reconstruct optimized-away helpers or establish that a method ran.
In particular, an SDK runtime dependency such as `FSharp.Core` can remain
in the inventory without being a reviewed DLL. Calls into unmodeled
assemblies may leave gaps. Update the capture after changing the build.

## Supported scope

- NuGet version 3 assets with a complete restore graph and explicit
  `net8.0`, `net9.0` or `net10.0` target, optionally with a runtime identifier.
  An approved library must match an exact `runtime` entry and the package
  file list. Reference assemblies and compile-only assets are ineligible.
  An explicit assembly version must match metadata independently of
  package and file versions. Conflicting runtime DLL names are rejected.
- One explicit managed entry returning `Void` or `Int32` with no parameters
  or a single `String[]`. The method must be static with an ordinary
  identifier. Marked compiler-generated and asynchronous entry wrappers
  are excluded. The initial method profile accepts primitive signatures
  and supported arrays. Generics and complex signatures have limited coverage.
- Ordinary IL successors, direct calls, constructors and supported concrete
  calls. Reflection, unresolved dispatch, indirect calls, unsupported
  references, module and static field initialization and exception handlers leave
  gaps. Full stack verification, loader behavior, transitive type
  initialization and native code are outside the model.
- Up to 64 dependency assemblies, 32 MiB per DLL and 128 MiB total.
  The restore and capture each have a 16 MiB limit. The catalog accepts
  up to 256 targets within 1 MiB. Search is bounded to 20,000 methods,
  100,000 calls and 64 calls per path, with up to eight witnesses per finding.
