# Review Rust calls for a Cargo selection

Use this development feature to answer whether a supported static call
path connects the binary's `main` to a reviewed free function in one
locked version. The scanner parses Rust source as data. It never runs
Cargo, rustc, a build script, a procedural macro or the application.

## Collect the inputs

Start with the exact lock, filtered export and approved receipt from
[Cargo selection](CARGO_BUILD.md). Keep that producer's successful build,
source revision and compiler configuration together. Use a single
Rust 2021 or 2024 binary root and one single-file library per selected
normal dependency. Inline modules are allowed. Collect only files from
that build, including the actual registry source for each version.

For every crate, record the **features enabled for that compiler unit**.
Cargo metadata can combine features across development, production and
platform-specific uses. For example, a test may enable `decode` even
when the production binary disables it. The review must supply the
production list explicitly. Do not copy the metadata union blindly.

A trusted producer can stage the approved files under content hashes.
This Bash example uses a new private directory outside the checkout.
Set `APP_RS` and `LIB_RS` to the reviewed source paths.

```bash
set -eu
sources="$(mktemp -d)"
for file in "$APP_RS" "$LIB_RS"; do
  digest="$(sha256sum < "$file" | cut -d' ' -f1)"
  cp -- "$file" "$sources/$digest.rs"
  printf '%s\n' "$digest"
done
sha256sum build.json
```

## Approve the functions

Keep the review outside the scanned project and report directory.
For this two-crate example the application imports `codec` under the
alias `legacy_codec`. Use the actual PURL of the affected crate, even
when two versions share identical source files. Replace the digest
placeholders with the lowercase SHA-256 values above. Record the review
in `rust-review.json`.

```json
{
  "schema": 1,
  "build_sha256": "<approved build.json digest>",
  "crates": [
    {"purl": "root", "sha256": "<binary source digest>", "features": []},
    {"purl": "pkg:cargo/codec@1.2.3", "sha256": "<library source digest>", "features": ["decode"]}
  ],
  "targets": [
    {"purl": "pkg:cargo/codec@1.2.3", "advisory": "TEST-OLD", "function": "decode"}
  ]
}
```

Use paths relative to the crate root, such as `text::decode`, for
functions in inline modules. Review every normal crate reachable from
the root, even if it has no advisory. Leave out crates used only for
tests or build scripts. A changed receipt, missing active declaration,
extra crate, ambiguous normal import, stale file or unsupported feature
selection invalidates the dedicated review. Hashes bind the reviewed
bytes. The producer is responsible for matching them to the real build.

## Run offline

Install the extra from a trusted development checkout before scanning.
The Python environment needs the Rust grammar. The CLI container includes
it. The npm launcher requests it when `--rust-reviewed-targets` is set.
Preinstall the same extra when providing a dedicated `DEPREACH_PYTHON`.

```bash
python -m pip install '.[rust]'
depreach ci "$evidence/inventory" --offline --advisories advisories.json \
  --cargo-metadata "$evidence/metadata.json" --cargo-build build.json \
  --rust-reviewed-targets rust-review.json --rust-sources "$sources" \
  --fail-on high -o reports/rust-linux
```

## Read the result

Open `index.html` or inspect `rust_call_evidence` in the finding and
the SARIF result properties. `summary.json` keeps `rust_calls` on the
project, including the approval digest, active feature lists, source
digests and visited function count.

| Status | Meaning |
| --- | --- |
| `reachable` | A modeled static path from `main` reaches an approved function. Steps name the crate, function, source digest, definition line and outgoing call line. |
| `no_path_found` | The bounded traversal finished without a path or a recognized gap in the visited functions. |
| `unknown` | A limit, unsupported call or unresolved expression prevents a negative conclusion. |
| `unsupported` | No review matched this version and advisory. |

The walker follows direct calls, selected aliases and simple
`#[cfg(feature = "decode")]` and `#[cfg(not(feature = "decode"))]`
forms. It cannot reconstruct arbitrary macro expansion, trait dispatch,
callbacks, compiler optimizations or platform predicates. Unsupported
configuration can reject the review. Unresolved expressions on a visited
path produce gaps. An unrelated unvisited helper cannot establish a call.
An earlier helper with no established return path can block a later
call. The analyzer also stops at a value with an unresolved destructor,
even when the real program might drop the value only at function exit.
Search stops at 64 call edges of depth, 20,000 visited functions or
100,000 inspected edges. Up to eight witnesses are retained per finding.

Keep the lockfile finding open until a repair is verified. Inventory
reachability stays `unsupported` and policy still covers locked versions
outside the selected graph. The review cannot establish runtime input,
exploitability or the absence of other entry points.
