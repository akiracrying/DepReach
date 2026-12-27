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
- This is a read-only inventory. A recorded dependency path cannot prove
  installation or use. Call analysis stays `unsupported` with
  `is_reachable: null`. Do not interpret an excluded package as safe.
- Local VDB or [OSV](CI.md) can check public npm versions. Network OSV
  can retain a server match when local ranges are inconclusive. The report
  discloses the gap. A recheck validates the saved inventory and reproduces
  its paths. Protect the original report separately from any replacement.

Use the [Deno lockfile implementation](https://github.com/denoland/deno_lockfile)
and [Deno CLI graph](https://docs.deno.com/runtime/reference/cli/info/)
to compare a trusted build with its lock. Native checks use authored fixtures
and a separate [Deno 2.9.10](https://github.com/denoland/deno/releases/tag/v2.9.10)
binary. The scanner itself requires no Deno runtime.
