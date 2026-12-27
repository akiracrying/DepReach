# Review C and C++ calls in a selected build

Given an application entry and an advisory-specific function, DepReach
can show a direct path through approved Clang objects. For example, an
application can call `gateway`, which calls a file-local helper, which
calls `_Z5codeci` in a transitive package. A call to `_Z5codecd` reaches
a different C++ overload. A declaration in a header supplies no call.

## Prepare the build evidence

Start with one [Conan selection](CONAN_BUILD.md) or one
[vcpkg installation](VCPKG_BUILD.md). Keep the inventory directory
separate from the evidence, review and output directories. Use a protected
build worker. Retain the exact version, compiler flags, source provenance,
object membership and link inputs for the reviewer. An untrusted checkout
must never issue its own approval.

- For Conan, identify host packages by the `conan:<node>` reference in the
  approved graph. Selected host packages must use Linux and `x86_64`.
  Reject conflicting consumer settings. A build tool with the same package
  URL cannot stand in for the host package.
- For vcpkg, inspect the approved inventory's `sbom.json`. Use the exact
  `bom-ref` and PURL, including the port version and `triplet=x64-linux`.
  Each selected port must have a recorded ABI. Confirm that these are target
  objects for the application. The ABI alone cannot authenticate a file.

Keep one matching LLVM IR file and ELF relocatable object per selected
translation unit in a flat, dedicated directory. File stems start with a
lowercase ASCII letter and contain at most 48 lowercase letters, digits
and underscores. Avoid reserved device names. The following **authored
fixture** illustrates a supported compiler profile. It never links or
executes a target.

```bash
mkdir -p evidence/objects
printf '%s\n' 'int gateway(int); int start(void) { return gateway(7); }' > app.c
printf '%s\n' 'int codec(int); int gateway(int n) { return codec(n); }' > gateway.c
printf '%s\n' 'int codec(int n) { return n; }' > codec.c
flags=(-target x86_64-unknown-linux-gnu -O0 -g0 -ffreestanding
       -fno-stack-protector -fno-pic -fno-unwind-tables
       -fno-asynchronous-unwind-tables -fno-exceptions -nostdinc)
for unit in app gateway codec; do
  base="evidence/objects/$unit"
  clang "${flags[@]}" -S -emit-llvm "$unit.c" -o "$base.ll"
  clang "${flags[@]}" -c "$base.ll" -o "$base.o"
done
sha256sum evidence/objects/*
```

For C++ use `.cpp` sources. Keep exact linker names, including mangling.
Use build artifacts that correspond to the actual selected configuration.
A separate diagnostic build only supports conclusions about that build.
The scanner never invokes Clang or a package manager.

## Bind the objects and advisory

Verify that each object came from the corresponding IR and belongs to the
identified installation. Independently review the entry, the target version
and the advisory mapping. Protect the approval and the input files against
replacement. Use SHA-256 of exact file bytes as lowercase hexadecimal.
`build_sha256` hashes the **inventory approval file** given to `--conan-build`
or `--vcpkg-build`. A null component reference denotes application code.

Example `evidence/review.json` for an authored Conan graph with nodes 1 and 2
and a synthetic OSV snapshot containing `TEST-ConanCenter` for codec 1.2.3.
Replace all placeholders with independently verified hashes.

```json
{
  "schema": 1,
  "provider": "conan",
  "build_sha256": "<build.json digest>",
  "objects": [
    {"name": "app", "component_ref": null, "ir_sha256": "<app.ll digest>", "object_sha256": "<app.o digest>"},
    {"name": "gateway", "component_ref": "conan:1", "ir_sha256": "<gateway.ll digest>", "object_sha256": "<gateway.o digest>"},
    {"name": "codec", "component_ref": "conan:2", "ir_sha256": "<codec.ll digest>", "object_sha256": "<codec.o digest>"}
  ],
  "entry": {"object": "app", "symbol": "start"},
  "targets": [
    {"object": "codec", "symbol": "codec", "purl": "pkg:conan/codec@1.2.3", "advisory": "TEST-ConanCenter"}
  ]
}
```

For vcpkg set `provider` to `vcpkg` and use the corresponding build approval,
references, advisory and port PURL such as
`pkg:vcpkg/codec@1.2.3?port_version=2&triplet=x64-linux`.
A review can include multiple approved symbols per advisory.

## Run one read-only scan

```bash
depreach ci inventory --offline --advisories evidence/osv.json \
  --conan-graph evidence/graph.json --conan-build evidence/build.json \
  --cpp-objects evidence/objects --cpp-reviewed-targets evidence/review.json \
  --fail-on high -o reports/conan-calls

depreach ci inventory --offline --advisories evidence/osv.json \
  --vcpkg-status evidence/status --vcpkg-build evidence/build.json \
  --cpp-objects evidence/objects --cpp-reviewed-targets evidence/review.json \
  --fail-on high -o reports/vcpkg-calls
```

Choose the command matching your input. Inspect `index.html` and
`summary.json` for the reviewed object set, fingerprint and visit count.
JSON and SARIF findings include `cpp_call_evidence`. A witness identifies
the package instance, object and IR hashes, exact linker symbol, definition
and call lines in the IR, and function offset and size in bytes within the
object. Lines are one-based. Offsets are zero-based. The inventory verdict
remains `unsupported` and `runtime_proven` stays false.

| Review status | Interpretation |
| --- | --- |
| `reachable` | A modeled static path reaches an approved symbol. Inspect any additional gaps. |
| `no_path_found` | The supported search completed without a path to the reviewed target. |
| `unknown` | A branch, indirect call, unsupported instruction, unresolved symbol, signature conflict, unverified return, missing dependency edge or search limit prevents a negative conclusion. |
| `unsupported` | No review covers this advisory and exact package version. |

A selected call must appear in the compiler IR. Direct global calls also
require named x86-64 call relocations in the same order and with the same
frequency up to the first gap in each caller. A local
helper can be resolved within the object without a named relocation.
Function names, binding and object ranges are checked. Cross-package calls
must follow approved direct installation edges. A later call needs each
earlier call to return under the supported model. The first unmodeled
instruction stops traversal of that function.

Use `depreach rank reports/conan-calls --dry-run -o reports/preview.json`
to preview anonymous ranking candidates from a trusted saved report.
Only locally validated witnesses qualify. A new advisory lookup with
`watch` checks the inventory. Rerun the original review to check new targets.

## Boundaries

Support covers a limited straight-line Clang IR profile with scalar arguments,
little-endian ELF64 relocatable objects and ordinary unambiguous definitions.
Inputs outside this profile can fail validation before lookup. Invalid
approvals, altered objects and conflicting global definitions fail with
code 4. Branches and indirect dispatch remain gaps. Initialization,
dynamic loading, shared libraries, archives, LTO, exceptions, linker
substitutions and the final linked executable are outside this model.
Object metadata cannot prove that arbitrary instructions implement the supplied
IR. Protected build provenance is essential. Static evidence cannot establish
runtime execution or exploitability. Inventory coverage remains partial.

Limits include a 1 MiB review, 2–128 object pairs, 8 MiB per file, 32 MiB
combined, 10,000 definitions, 50,000 modeled calls, 256 target entries,
64 path edges and eight witnesses per finding. Keep original build artifacts
and reports in trusted storage. To reproduce the native controls in a trusted
Linux checkout, set `DEPREACH_CPP_CLANG_BINARY` to an absolute Clang path and
run `python -m pytest tests/test_cpp_calls_native.py -q -rs`.
