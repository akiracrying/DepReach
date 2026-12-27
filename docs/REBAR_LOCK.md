# Erlang dependencies in Rebar3 locks

DepReach discovers `rebar.lock` alongside Mix projects. A plain scan counts
application pins, package entries, other sources and level-zero pins. It
keeps application aliases and package names out of public advisory queries.
It never evaluates `rebar.config`, `rebar.config.script` or Erlang terms.

The [Rebar3 package resource](https://github.com/erlang/rebar3/blob/main/apps/rebar/src/rebar_pkg_resource.erl)
drops the repository configuration when it creates a lock entry. The
[lock writer](https://github.com/erlang/rebar3/blob/main/apps/rebar/src/rebar_config.erl)
stores checksums under the **application alias**. A public package and
an internal one can share the same name. The lock cannot establish
which registry supplied the package.

## Check public Hex packages

Use an independently approved receipt from an isolated build. Confirm which
packages came from public hex.pm, the selected versions, application aliases
and archive checksums. Compare the observed **outer** SHA-256 with the
`pkg_hash_ext` entry for that alias. A matching `pkg_hash` value alone
is insufficient. Never approve a package solely because a lock names it.
Keep private aliases and the receipt in protected storage.

For example, the application directly selects `gateway` and the gateway
selects a codec. The build calls the applications `entry_alias` and
`codec_alias`. The following illustrates `evidence/build.json`. Replace
the placeholder digests with 64 lowercase hexadecimal digits. Hash the
exact `rebar.lock` bytes for `lock_sha256`.

```json
{
  "schema": 1,
  "lock_sha256": "<rebar.lock digest>",
  "public_packages": [
    {
      "app": "entry_alias",
      "name": "gateway",
      "version": "1.0.0",
      "outer_sha256": "<gateway archive digest>"
    },
    {
      "app": "codec_alias",
      "name": "public_codec",
      "version": "1.2.3",
      "outer_sha256": "<codec archive digest>"
    }
  ],
  "edges": [
    {"from": "entry_alias", "to": "codec_alias"}
  ]
}
```

List only public packages. The scanner can retain different applications
for the same release. Their component references stay distinct. The same
public name and version cannot have conflicting archive digests.

### When to include edges

The lock records a level, where zero identifies a direct selection.
Two packages can be one level apart and still have no dependency on
each other. Use `edges` only when a trusted build establishes the selected
relationships between applications. Include a complete graph over the
approved instances. Each path must start at a level-zero pin and each
shortest path must agree with the recorded level. Duplicate edges,
cycles, missing applications and unapproved endpoints fail validation.

If the graph is unavailable, **omit the edges field**. The scanner still
checks approved versions. It reports direct paths for level-zero pins
and an unknown path for each transitive pin. An empty list explicitly
declares that there are no edges between selected packages.

## Run and read the results

Stage a single `rebar.lock` in `inventory/`. Keep the receipt and an
[offline advisory snapshot](CI.md) outside it. Choose a new report directory.

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --rebar-build evidence/build.json --fail-on any -o reports/rebar
```

- `summary.json` records `rebar_counts` and, when approved, `rebar_build`
  with lock, receipt and selection digests. The selection digest checks
  consistency when [rechecking a saved report](CI.md#recheck-without-a-checkout). Retain the
  original protected build for provenance.
- `index.html` shows direct and transitive pins alongside the available
  paths. In `findings.json` and SARIF, inspect `dependency_paths` for
  `rebar_level`, `outer_sha256` and the component reference. A package
  path cannot establish which Erlang functions run. The inventory verdict
  stays `unsupported` with `is_reachable: null`. An optional BEAM review
  adds a separate result.
- With no approved public identities, a standalone scan exits with code 3.
  A valid selection retains partial coverage. `--require-complete` therefore
  blocks. Without it, the ordinary advisory gate applies. Contradictory inputs
  fail the scan with code 4.

## Review compiled Erlang calls

Use the ordinary, uncompressed `.beam` files selected by an isolated
Erlang/OTP 27 build. Check the observed module search path, selected
application aliases, package hashes and entry point in a trusted job.
Keep the approved catalog outside the scanned checkout. DepReach never
starts Erlang, evaluates terms or compiles project source. No Erlang
installation is needed to read the files.

1. Prepare the public package approval above, including the verified
   `edges` array. Keep the approved `rebar.lock` alone in `inventory/`.
2. Copy the selected modules into a flat `evidence/beams/` directory.
   The file for `gateway` must be `gateway.beam`. Keep exactly one
   selected definition per module. DepReach reads only the listed files.
3. Use `null` for the application that owns the entry. For dependencies
   use the exact Rebar aliases from the package approval. Verify which
   application each module came from before approving its digest.
4. Record the exported entry function and the exact advisory target.
   Arity is the number of arguments. A review of `encode/1` does not
   cover `encode/2`.

For example, save the following as `evidence/review.json`. Replace
the placeholders with the lowercase SHA-256 of each named file and the
test advisory with the ID from the trusted snapshot.

```json
{
  "format": "depreach.erlang.review",
  "schema_version": 1,
  "otp": 27,
  "lock_sha256": "<rebar.lock digest>",
  "rebar_build_sha256": "<build.json digest>",
  "entry": {"module": "main", "function": "run", "arity": 0},
  "modules": [
    {"module": "main", "app": null, "sha256": "<main.beam digest>"},
    {"module": "gateway", "app": "entry_alias", "sha256": "<gateway.beam digest>"},
    {"module": "codec", "app": "codec_alias", "sha256": "<codec.beam digest>"}
  ],
  "targets": [
    {
      "app": "codec_alias", "purl": "pkg:hex/public_codec@1.2.3",
      "advisory": "TEST-Hex", "module": "codec", "function": "encode", "arity": 1
    }
  ]
}
```

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --rebar-build evidence/build.json --erlang-beams evidence/beams \
  --erlang-reviewed-targets evidence/review.json --fail-on any -o reports/erlang
```

The [native fixture](../tests/test_erlang_calls_native.py) demonstrates
the following results for one installed codec. The first path goes through
a private helper within the gateway module.

| Entry or review | Result for the reviewed target |
|---|---|
| `main:run/0` calls `gateway:forward/1`, then `gateway:helper/1` calls `codec:encode/1` | `reachable` with the selected installation and three call sites |
| `main:other/0` calls only `codec:encode/2` | `no_path_found` for `encode/1` in the selected model |
| A dynamically selected module or function, a missing callee or a remote call to a private helper | `unknown` without a separate witnessed path |
| The approval names another advisory | `unsupported` |

Inspect `erlang_call_evidence` in the finding, HTML or SARIF. Each step
records a module, function, arity, file digest and installation reference.
Application functions have a null reference. Offsets count bytes from the
first instruction after the `Code` header. The last step has no outgoing
call site. `summary.json` records the module selection in `erlang_calls`.
Private application aliases are omitted. Treat reports as sensitive because
function names and module names remain visible.

If only one of several installations has a reviewed target, look for
`unreviewed_instances`. A witnessed path still identifies just one copy.
Without a path, unreviewed copies keep the result uncertain. All four
results preserve advisory policy. A static call does not prove execution,
argument values or exploitability. [Ranking](AI_REVIEW.md#rank-build-witnesses)
can prioritize recorded paths offline. Rechecking an inventory with
`watch` does not carry forward the old call proof.

### BEAM limits

The reader follows local and exported remote calls, including tail calls,
and ordinary branches in the supported instruction subset. A subsequent
call requires a possible normal return through the selected functions.
A remote call to a private function stops that branch. A recursive cycle
without a return cannot resume its caller. An unselected module or dynamic
call can return but leaves a gap. Branch conditions and actual argument
values are outside the model. The reader does not
simulate the VM, hot code replacement, implicit initialization, callbacks
or process scheduling. Missing targets, dynamic functions, dynamic apply
and selected built-ins can leave gaps. An unsupported module fails review
with exit 4. Examples include stripped modules missing `LocT`, unsupported
atom names, receive loops, exception handlers, closure construction and
native entry points. Single-file Mix or Elixir analysis is outside this profile.

Allow 2 to 256 modules, 4 MiB per module and 64 MiB total. The review
accepts up to 256 targets within 1 MiB. Modules are limited to 4,096
functions and 100,000 instructions each. The combined graph permits
20,000 functions, 100,000 calls and a combined 500,000 instructions and
branch targets. A path has at most 64 calls.
The report keeps up to eight paths per finding.

## Limits

The bounded reader handles literal package tuples in untagged lists and
Rebar3 lock formats 1.1.0 and 1.2.0. Legacy packages without outer checksums
cannot be approved. Supported Git, Git subdirectory and Mercurial entries
are counted as other sources. Unknown expressions and unsupported syntax
fail closed. The scanner does not fetch packages or authenticate archives.

Use at most 16 MiB per lock or approval, 10,000 pins, levels 0 through
63 and 50,000 edges including root links. Projects using `mix.lock` have
a [separate Hex reader](HEX_LOCK.md) for registry information and recorded
parents.
