# C and C++ installations with vcpkg

Use this profile after an isolated vcpkg build. It answers which installed
copy matches an advisory and which approved ports led to it. A `vcpkg.json`
manifest by itself produces the `vcpkg_approved_status_required` discovery
gap. No vcpkg executable or compiler is required for scanning.

## Capture one completed installation

1. Place the exact `vcpkg.json` that the build used in an otherwise empty
   `inventory/` directory. Keep exported evidence in a separate protected
   directory outside the input and report directories.
2. After vcpkg finishes, ensure there are no pending updates in the
   installation's `vcpkg/updates` directory and no concurrent writers. Copy
   `vcpkg_installed/vcpkg/status` (or the equivalent path for a custom
   installation root) to `evidence/status`. A standalone file cannot
   establish whether a newer journal exists.
3. Independently confirm each selected installation came from the
   Microsoft vcpkg registry. Check the registry, overlays, target and host
   triplets, features and direct dependencies of this build. Exclude private
   and unverified ports. The status file cannot establish their provenance.
4. Save the approved subset as `evidence/build.json`. Use lowercase SHA-256
   digests of the exact input bytes. Keep this receipt under separate control
   from the project. Anyone who can replace it can change what is approved.

For example, the manifest declares `gateway`. The installed gateway depends
on `codec`, which has the optional `fast` feature installed. Replace the
digest placeholders before running the command.

```json
{
  "schema": 1,
  "manifest_sha256": "<sha256 of vcpkg.json>",
  "status_sha256": "<sha256 of status>",
  "public_ports": [
    {
      "name": "gateway",
      "triplet": "x64-linux",
      "version": "1.0.0",
      "port_version": 0,
      "features": [],
      "abi": null,
      "direct": true
    },
    {
      "name": "codec",
      "triplet": "x64-linux",
      "version": "1.2.3",
      "port_version": 2,
      "features": ["fast"],
      "abi": "<64 lowercase hex characters from Abi>",
      "direct": false
    }
  ]
}
```

Use one entry per approved name and triplet. Use `null` only if the
status file lacks an ABI. List installed features in sorted order without
the implicit core. The scanner compares these fields with the status file.
`direct: true` also requires a matching name in the top-level manifest
dependencies. A build may disable a declared port or select it for only
one triplet. DepReach does not evaluate platform expressions.

## Scan and recheck

Use an [OSV snapshot](CI.md) with the `vcpkg` ecosystem and new output
directories. Alternatively, explicitly choose `--source osv` in place of
`--offline --advisories evidence/osv.json` to query the public service.
The local VDB profile does not match vcpkg ports.

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --vcpkg-status evidence/status --vcpkg-build evidence/build.json \
  --fail-on any -o reports/vcpkg
depreach watch reports/vcpkg --offline --advisories evidence/updated.json \
  -o reports/recheck
```

Only approved port names and upstream versions enter public OSV queries.
The scanner checks the returned records locally against each installation.
See the [OSV schema](https://ossf.github.io/osv-schema/) and the
[vcpkg Package URL definition](https://github.com/package-url/purl-spec/blob/main/types/vcpkg-definition.json).

- An affected version without a package URL applies across matching
  installations of that port. An explicit package URL can restrict the
  version, triplet and packaging revision. An omitted `port_version`
  in an explicit URL means zero. Unsupported qualifiers leave a gap.
- Exact versions and explicit SemVer ranges are supported. An unresolved
  ecosystem ordering remains a gap. There is no name fallback to Conan,
  system packages or other registries.
- `summary.json` records selected, direct and installed counts, missing
  links and evidence digests under `vcpkg_build`. Each finding includes
  a qualified Package URL. For example, the vulnerable installation above
  would use `pkg:vcpkg/codec@1.2.3?port_version=2&triplet=x64-linux`.
  Inspect `dependency_paths[].vcpkg` in JSON and SARIF for the ABI and
  installed features. The HTML report shows the same details.
- A missing root leaves the path unknown. An approved version still counts
  toward the policy. Coverage remains partial. `--require-complete` blocks
  and a conflicting approval fails with exit code 4. Calls are
  `unsupported` with `is_reachable: null`. Installed features alone do
  not prove code is linked or executed.
- Add [approved C and C++ objects](CPP_CALLS.md) to review static calls
  for selected `x64-linux` ports with a recorded ABI. Confirm target
  membership independently before approving a package object.

## Supported inputs

The reader follows the native [binary paragraph format](https://github.com/microsoft/vcpkg-tool/blob/main/src/vcpkg/binaryparagraph.cpp)
and [installed dependency view](https://github.com/microsoft/vcpkg-tool/blob/main/src/vcpkg/statusparagraph.cpp).
It unions the dependencies of each installed core and its feature paragraphs.
An unqualified dependency uses the parent's triplet. A qualified dependency
can cross triplets. Default features do not prove installation.

Use canonical `install ok installed` paragraphs with `Multi-Arch: same`.
Duplicate cores, orphan features, mixed installation states and unsupported
fields fail validation. Inputs are limited to 16 MiB each, 10,000
installations, 50,000 paragraphs, 50,000 dependency mentions, 128 features
per installation and 64 path steps. `watch` rechecks the approved inventory
and validates its consistency. Retain the protected inputs to verify origin.
