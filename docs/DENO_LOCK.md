# Deno lock selections

Which npm package does a Deno project pull in through an alias? DepReach
reads `deno.lock` version `"5"` without invoking Deno or installing packages.
A lock records resolutions, including packages outside a particular build.
It cannot attest to the registry or identify all application roots.

## Scan a lock

A normal CI scan discovers each `deno.lock` and reports aggregate counts.
Names from these unapproved locks stay out of public advisory queries.
To check vulnerabilities, keep a separate, protected approval for one
selected build and use `--deno-build`. Supply exactly one root lock in
an isolated directory. Keep approvals and advisory snapshots outside it.

```sh
depreach ci inventory --deno-build approval.json \
  --offline --advisories advisories.json --fail-on any -o reports/deno
depreach watch reports/deno --previous-advisories advisories.json \
  --offline --advisories next.json -o reports/deno-recheck
```

Use fresh output directories. With `--fail-on any` a finding returns 1.
With no checked versions the scan returns 3. Once an approved package
has been checked, a partial scan without findings can return 0.
Use `--require-complete` to block incomplete coverage. See [CI policy](CI.md).

## Check the selected build

Before approving any entry, independently verify all of the following
in a trusted build.

1. Match the exact lock bytes, dependency graph, platform and project
   revision. Verify the resolved package identity and public registry
   origin for each selected instance. Check scopes and registry overrides.
2. Compare each archive's SHA-512 with the public npm integrity record
   and lock. Record the **full lock ID**, including any peer context.
   Exclude non-registry packages and private names. Review public alias
   labels too, since the report can include them.
3. Identify the actual direct npm specifiers from the selected application.
   Use exact keys from `specifiers`. Keep `roots` empty if root evidence
   is unavailable. A lock specifier alone cannot substantiate an import.
   Deno can normalize equivalent requests such as `1.x` and `^1`. If
   two selections for the same name both fit both requests, DepReach
   rejects the ambiguous root even if only one spelling was approved.
4. Save the SHA-256 of `deno.lock`, the exact approved IDs and integrity
   values, the registry and the roots. Protect approvals from changes by
   untrusted pull requests. DepReach checks consistency with the lock.
   It does not retrieve archives or verify the build independently.

The files below are synthetic. They show a single `gateway` root and its
dependency on `codec` under the name `alias`. The example uses UTF-8,
LF line endings and a final newline in `inventory/deno.lock`.

```json
{
  "version": "5",
  "specifiers": {
    "npm:gateway@^2": "2.0.0"
  },
  "npm": {
    "gateway@2.0.0": {
      "integrity": "sha512-Pv/09o/G5nx1gLGnEO9Puu0FhPchPPXNXqFgose9sU88td/OdqD5+cTX1n9iJlNcbIC5Loonm9TgygjpdjTzNw==",
      "dependencies": [
        "alias@npm:codec@1.2.3"
      ]
    },
    "codec@1.2.3": {
      "integrity": "sha512-g+UHAHN+2VAu59Qlqee5PvNkg+AMW8k8uvFDc634ZSvgs6UkNsSdARn4M93N0RYXTT2Ar+2WbFi2CZ1Q/XNzvg=="
    }
  }
}
```

The corresponding `approval.json` binds both package instances.

```json
{
  "schema": 1,
  "lock_sha256": "dc4dfc1864c9f1ff3090feaf768ff6e00d9df1def311615369ce5681f829edd4",
  "registry": "https://registry.npmjs.org",
  "packages": [
    {
      "id": "gateway@2.0.0",
      "integrity": "sha512-Pv/09o/G5nx1gLGnEO9Puu0FhPchPPXNXqFgose9sU88td/OdqD5+cTX1n9iJlNcbIC5Loonm9TgygjpdjTzNw=="
    },
    {
      "id": "codec@1.2.3",
      "integrity": "sha512-g+UHAHN+2VAu59Qlqee5PvNkg+AMW8k8uvFDc634ZSvgs6UkNsSdARn4M93N0RYXTT2Ar+2WbFi2CZ1Q/XNzvg=="
    }
  ],
  "roots": [
    "npm:gateway@^2"
  ]
}
```

For an offline check, save this test record as `advisories.json`.
It refers to the package name in the registry. A second parent selecting
`codec@1.2.4` would have a distinct component and would not match.

```json
[
  {
    "id": "TEST-DENO",
    "affected": [
      {"package": {"ecosystem": "npm", "name": "codec"}, "versions": ["1.2.3"]}
    ]
  }
]
```

## Read the evidence

- The path in HTML, SARIF and JSON follows `gateway@2.0.0` to
  `codec@1.2.3`. The step carries `deno_aliases`. The same package and
  version in two peer contexts yields two component identities and one
  advisory lookup. Use `deno_id`, the SHA-256 of the full lock ID, to
  compare them. Peer suffixes do not supply edges.
- Required dependencies resolve by exact ID. A bare name needs a single
  possible resolution across the **entire** lock. An ambiguous reference,
  unapproved child or absent root leaves a gap. A selected affected
  version with no recorded path remains a finding.
- `deno_counts` separates npm instances, reviewed roots and projected links
  from JSR, remote modules, redirects, workspace members, optional links and
  platform restrictions. Optional dependencies and optional peers do not
  add required paths. Approved scans reject workspace links, patches,
  overrides, cycles, conflicting integrities and selected custom tarballs.
- A recorded dependency path cannot prove installation or use. Inventory
  reachability stays `unsupported` with `is_reachable: null`. Supply
  [reviewed source evidence](#review-deno-esm-calls) to check calls.
- Local VDB or [OSV](CI.md) can check public npm versions. Network OSV
  can retain a server match when local ranges are inconclusive. The report
  discloses the gap. A recheck validates the saved inventory and reproduces
  its paths. Protect the original report separately from any replacement.

Use the [Deno lockfile implementation](https://github.com/denoland/deno_lockfile)
and [Deno CLI graph](https://docs.deno.com/runtime/reference/cli/info/)
to compare a trusted build with its lock. Native checks use authored fixtures
and a separate [Deno 2.9.10](https://github.com/denoland/deno/releases/tag/v2.9.10)
binary. The scanner itself requires no Deno runtime.

## Review Deno ESM calls

Use this profile to check a direct named call from one reviewed application
entry to an exported function of an approved npm instance. Install the
`depreach[node]` extra. The scanner parses JS and TS without running either
Deno or Node. It never evaluates captured source.

### Establish the build identity

In a protected Deno 2.9.10 build, capture the entry and the exact ESM
module selected for each reviewed npm package. Check each full lock ID,
registry integrity, package entry point, export conditions and source
against trusted artifacts. Confirm the application revision, default
resolution and the absence of import maps, loader overrides and transforms.
Use [Deno's module graph](https://docs.deno.com/runtime/reference/cli/info/)
to verify package selections. It cannot certify function calls or the bytes
of an internal npm module.

Store the exact UTF-8 module text including line endings as JSON strings.
Use only reviewed, relative file names. Protect the independent review
outside the checkout. The review binds the hashes of both documents
and identifies a target by advisory ID, package URL, full lock ID,
file, source hash, exported name and one-based declaration line.
For peer copies, approve each applicable instance separately.
DepReach relies on this external source-to-package review. It does not
fetch the npm archive or reconstruct its contents from the lock.

### Reproduce a transitive path

Reuse `inventory/deno.lock`, `approval.json` and `advisories.json` above.
Save all examples as UTF-8 with LF endings and a single final newline.
The synthetic source bundle in `sources.json` uses the local import
name `relay` in the application and the approved package alias `alias`
inside the gateway.

```json
{
  "schema": 1,
  "deno_version": "2.9.10",
  "entry": {
    "file": "main.ts",
    "source": "import { send as relay } from \"npm:gateway@^2\";\nrelay();\n"
  },
  "packages": [
    {
      "id": "gateway@2.0.0",
      "file": "index.js",
      "source": "import { decode } from \"alias\";\nexport function send() { return decode(); }\n"
    },
    {
      "id": "codec@1.2.3",
      "file": "index.js",
      "source": "export function decode() { return 1; }\n"
    }
  ]
}
```

Save the following independent target mapping as `review.json`.

```json
{
  "schema": 1,
  "deno_build_sha256": "7d9d3478965f9cdfae14f656aba4cec11c82b2154fa487cfbc62297c8a80359d",
  "sources_sha256": "1f46f80c23cc59d3e4e5a75d1761308a5ebe0c73b94e5fc6c1fd7fafa173ce10",
  "targets": [
    {
      "advisory": "TEST-DENO",
      "purl": "pkg:npm/codec@1.2.3",
      "id": "codec@1.2.3",
      "file": "index.js",
      "source_sha256": "4a9567bea6f23e7f25e331938f5d9ea19883066df10bcdc74393a2d4ce21791f",
      "name": "decode",
      "line": 1
    }
  ]
}
```

Run the scan and the optional offline preview separately. Expect code
`1` from the finding policy and `0` from the preview.

```sh
depreach ci inventory --offline --advisories advisories.json \
  --deno-build approval.json --deno-sources sources.json \
  --deno-reviewed-targets review.json --fail-on any -o reports/deno-calls
depreach rank reports/deno-calls -o reports/deno-queue.json \
  --html reports/deno-queue.html
```

Inspect `deno_call_evidence` in JSON or SARIF. In the HTML report the
path runs from `main.ts` line 2 through `send` to `decode`. Compare
each step's file, call site, source SHA-256 and lock ID digest.
The inventory status stays `unsupported`. Call evidence is a separate
static observation and never changes the advisory gate or establishes
runtime execution. Keep local reports private because paths and symbol
names can identify source. Protect their provenance independently.

### Interpretation and limits

- Only direct, synchronous, named ESM function calls are followed.
  Use one application file (`.js`, `.mjs`, `.ts` or `.mts`) and one
  public entry module (`.js` or `.mjs`) per captured package instance.
  The model handles simple parameters, literal arguments and selected
  primitive type annotations. It can stop at an uncertain continuation.
  Unsupported package initializers and detected syntax errors are rejected.
  Check module validity separately in the trusted build. The parser does
  not run the Deno type checker or establish that a program compiles.
- Entry imports need an approved `npm:` specifier. For positive major
  versions a shortened key such as `2` can also bind `2.x`, `2.X`,
  `2.*`, `^2`, `^2.0` or `^2.0.0`. A key such as `2.0` can bind
  `2.0.x`. A separately locked spelling requires its own approval.
  Package imports use only required labels of the exact parent. A bare
  alias cannot authorize an import under another name.
- A witnessed path is `reachable`. An unused target with a conclusive
  traversal is `no_path_found`. Dynamic imports, missing bindings, control
  flow or unreviewed peers can leave `unknown`. With no matching target,
  the result is `unsupported`. Inspect reasons even on a witnessed path.
- Allow up to 255 package modules plus the entry, 256 KiB per module,
  16 MiB per source document and 256 targets in a 1 MiB review. The
  traversal stops at depth 64. Each finding shows up to eight witnesses.
- [Rank](AI_REVIEW.md) can prioritize witnessed paths or queue unresolved
  calls with `--unresolved`. The default preview is offline. An advisory
  refresh keeps the inventory and drops the original call evidence.
  Run a fresh review after changing a module, lock, mapping or advisory.
