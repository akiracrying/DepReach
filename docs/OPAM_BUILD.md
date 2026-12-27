# OCaml switch selections

An opam switch records installed packages, explicitly selected roots,
compiler packages and pin overrides. The selection alone cannot establish
the repository that supplied a package or which parent required it.
DepReach reads the exported text offline. It never opens the switch,
evaluates filters, runs package scripts or invokes opam during a scan.

## Choose a selection

Save a plain switch export as `inventory/opam-switch.export`. A copy of
the switch's `.opam-switch/switch-state` under that filename also works.
Use an isolated directory and keep secret inputs out of reports.

The reader accepts a flat `opam-version` header of `2.0` or `2.1`,
quoted `name.version` entries and the fields below.

```text
opam-version: "2.0"
compiler: [ "ocaml-base-compiler.5.2.0" ]
roots: [ "gateway.2.0" ]
installed: [ "ocaml-base-compiler.5.2.0" "gateway.2.0" "codec.1.2~rc2" ]
```

An export with embedded package definitions, overlay sections, extra
files or other unsupported syntax is rejected. For such a switch use
the plain state file, preserving the entire pin list. A pin excludes
that name from public matching even when its version differs from the
installed version. Each field accepts at most 10,000 entries.

## Approve public identities and paths

In a trusted step review the repository and metadata used to install each
release. Check the exact name and version against the public repository.
Compare the installed package definition with the reviewed `opam` file
in that repository. Record the SHA-256 of those metadata bytes. The
scanner does not download the repository or verify the local installation.

Keep the approval outside the inventory and report directories. Replace
the example digests with hashes of the exported selection and reviewed
metadata. Protect the approval independently of the scanned checkout.

```json
{
  "schema": 1,
  "selection_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "repository": "https://opam.ocaml.org",
  "packages": [
    {
      "name": "gateway",
      "version": "2.0",
      "opam_sha256": "1111111111111111111111111111111111111111111111111111111111111111"
    },
    {
      "name": "codec",
      "version": "1.2~rc2",
      "opam_sha256": "2222222222222222222222222222222222222222222222222222222222222222"
    }
  ],
  "edges": [
    { "from": "gateway.2.0", "to": "codec.1.2~rc2" }
  ]
}
```

Include only independently confirmed dependencies for that switch. A
package description can contain alternatives, optional dependencies and
conditional filters. Listing every declaration can create false paths.
Omit `edges` when no selected dependency graph is available. Both ends
of every supplied edge must match approved entries exactly. Cycles,
duplicate links and more than 50,000 edges are rejected.

```sh
depreach ci inventory --opam-build approval.json --offline --advisories advisories.json --fail-on any -o reports/opam
depreach watch reports/opam --offline --advisories updated.json -o reports/opam-recheck
```

Use fresh output directories. The OSV ecosystem is `opam` in lowercase.
The scanner preserves case and the selected version spelling. It uses
opam ordering for explicit versions and ECOSYSTEM events, including
tilde suffixes, numeric runs and the final hyphen revision. For example,
`1.2~rc2` precedes `1.2`.

## Read the result

- Without approval, the report contains counts only. Unapproved and
  pinned entries do not generate public advisory queries.
- The example follows `gateway` to `codec` from a switch root.
  Remove the edge and the same affected version has an unknown path.
  An approved compiler package is a direct root only when explicitly
  recorded as one. A stale root cannot authorize a different version.
- Switch paths say nothing about application call reachability. Coverage
  remains partial. Calls stay `unsupported` with `is_reachable: null`.
  Use `--require-complete` when partial evidence must block a pipeline.
- Keep the trusted report intact for rechecks. DepReach validates the
  graph, version evidence and both copies of the findings before lookup.
  A replacement of the entire directory cannot be authenticated internally.

Ubuntu tests use a separate opam 2.5.2 binary, an isolated local repository
and an authored switch state. They check version comparisons and export
behavior without installing the packages described by the fixture.

## Review typed OCaml calls

Which implementation of `Codec.bad` does the application call? Record a
typed projection from a trusted build, then bind each compilation unit to
its reviewed opam owner. For example, `open Gateway` followed by
`let () = forward 7` can resolve to `Main.@init → Gateway.forward → Codec.bad`.
A local definition named `bad` has its own compiler identity.

### Capture implementations

Use OCaml 5.4.0 or 5.4.1. In a separate protected build, keep the full
`.cmt` files emitted with `-bin-annot` for implementations without separate
`.mli` files. Match the exact compiler, switch, source hashes and build
before export. Only read **trusted** compiler artifacts here. Compiler
libraries deserialize native data. Never take `.cmt` files or the capture
helper from a pull request being scanned. The scanner reads JSON only.

Copy [capture.ml](../tools/ocaml_capture/capture.ml) from the reviewed
source distribution into a clean directory with the selected artifacts.
List `Main` first. Only the helper runs.

```sh
ocamlc -I +compiler-libs ocamlcommon.cma capture.ml -o capture.byte
ocamlrun capture.byte Main.cmt Gateway.cmt Codec.cmt > calls.json
```

The exporter accepts 2–256 unique modules with up to 20,000 bindings,
32 MiB per file and 128 MiB total. It checks compiler interface digests,
including imports of unused functions. These digests describe the compiler
inputs. Protect the exported bytes and review separately.

### Approve owners and targets

For this separate example, approve `gateway.2.0` as a root, its edge to
`codec.1.2.3` and the installed compiler `ocaml-base-compiler.5.4.1`.
Approve every compiler package in the switch, including exactly one of
`ocaml-base-compiler` or `ocaml-system` at the export's version. Map each
library module to one approved package reachable from a switch root
without going through a compiler package. Check these mappings against
the build. Multiple modules can share one package. Only `Main` belongs
to the application.

Replace the illustrative digests with SHA-256 over the exact bytes of
`approval.json` and `calls.json`. Record the advisory identifier and
function arity for each independently reviewed target in `review.json`.

```json
{
  "format": "depreach.ocaml.review",
  "schema_version": 1,
  "opam_build_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "calls_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "compiler": "pkg:opam/ocaml-base-compiler@5.4.1",
  "entry": "Main",
  "owners": [
    {"module": "Gateway", "purl": "pkg:opam/gateway@2.0"},
    {"module": "Codec", "purl": "pkg:opam/codec@1.2.3"}
  ],
  "targets": [
    {"purl": "pkg:opam/codec@1.2.3", "advisory": "TEST-1", "module": "Codec", "name": "bad", "arity": 1}
  ]
}
```

```sh
depreach ci inventory --opam-build approval.json \
  --ocaml-calls calls.json --ocaml-reviewed-targets review.json \
  --offline --advisories advisories.json --fail-on any -o reports/ocaml
```

Read `ocaml_calls` in the project summary and `ocaml_call_evidence` in
JSON or SARIF. Expand the HTML witness to inspect owners and source lines.
The original inventory verdict and policy remain independent. A recheck
refreshes installed versions and findings without carrying call results
forward. [Optional ranking](AI_REVIEW.md#rank-build-witnesses) considers
validated witnesses only.

### Interpret the result

- `reachable` records a direct chain from the terminal unit expression
  in `Main`. The model follows first-order calls with 1–64 positional
  `int` or `unit` parameters and simple arguments, within a package
  or across approved edges. It follows at most 64 edges and shows
  up to eight witnesses per finding. This does not prove execution,
  input control or exploitability.
- `no_path_found` applies only to the reviewed target under a complete
  traversal of this subset. An unused function can contain a call.
- `unknown` preserves gaps such as partial application, higher-order
  calls, conditional execution, missing units and missing dependency edges.
  A witnessed path can also carry a gap farther along the traversal.
- `unsupported` indicates that no reviewed target matched the advisory
  and package. A conflicting interface, stale digest, ambiguous owner
  or unsupported top-level initializer instead invalidates the input.
