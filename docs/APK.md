# Alpine Linux packages in an image

Use a text export of `/lib/apk/db/installed` from a trusted image build.
The scanner reads installed records, checks an independent selection and
groups advisories by source origin. The checkout needs neither Docker nor
apk-tools. No root filesystem, package archive or running image is required.

## Inspect without sharing package names

Copy the final image's database bytes into an otherwise empty directory as
`/work/app/apk-installed`. Keep the export private. It can contain internal
package names, file lists, repository URLs and contact details.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json -o /reports/raw
```

The raw scan keeps counts and a digest. It sends no package queries. In
this example there are no approved coordinates and the scan exits with 3.
An imported CycloneDX or SPDX `pkg:apk` entry cannot authorize matching.
Older saved reports containing such coordinates may need a fresh scan.

## Confirm the release and origins

Keep the receipt in a protected directory outside both the input and the
report. Check the image digest, Alpine release and archive provenance with
your build system. List each reviewed installed binary and its source
`origin` with the exact installed version and architecture. Confirm that
this version belongs to the source build. Assign roots from explicit
installation choices. Do not copy untrusted metadata into an approval
without verifying it against independent records.

The example uses a synthetic package chain. Replace the placeholder digest
with the SHA-256 of the exact export. Bind the release as a numeric branch,
for example `3.24`. The receipt is invalid if an entry disagrees with the
database. Omitted entries remain private.

```json
{
  "schema": 1,
  "distribution": "alpine",
  "release": "3.24",
  "installed_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "packages": [
    {"binary": "viewer", "architecture": "x86_64", "version": "1.0-r0",
     "origin": "viewer", "root": true},
    {"binary": "renderer", "architecture": "x86_64", "version": "1.0-r0",
     "origin": "renderer", "root": false},
    {"binary": "codec-libs", "architecture": "x86_64", "version": "1.2.3_rc1-r2",
     "origin": "codec", "root": false}
  ]
}
```

```sh
depreach ci /work/app --apk-build /trusted/approval.json \
  --offline --advisories /trusted/osv.json --fail-on any -o /reports/approved
```

For a `viewer` dependency on `renderer` and a direct requirement on
`codec-libs` from `renderer`, the report shows a three-step path. An
[OSV record](https://ossf.github.io/osv-schema/) for `Alpine:v3.24`,
`codec` and a fix at `1.2.3-r0` includes this prerelease. The example
gate then exits with 1. An advisory for `Alpine:v3.23` alone cannot
trigger this match. In network mode OSV can receive approved source
names, versions and release branches.

## Recheck without the image

```sh
depreach watch /reports/approved --previous-advisories /trusted/osv.json \
  --offline --advisories /trusted/new-osv.json -o /reports/changed
```

Protect the original report and advisory snapshots. Check the new events
and each path in `findings.json` or the HTML report. Several installed
subpackages can share a single source [package URL](https://github.com/package-url/purl-spec/blob/main/types/apk-definition.json),
such as `pkg:apk/alpine/codec@1.2.3_rc1-r2?arch=source&distro=alpine-3.24`.
The source advisory appears once with independent paths and binary
properties. One sibling may be an approved root while another lacks a
known path. Rebuild and verify the image independently before deploying
an update. A fixed source version alone cannot determine a binary upgrade.

## What the evidence supports

- The parser reads the installed text format, including package name
  `P`, version `V`, architecture `A`, source origin `o`, dependencies
  `D` and provisions `p`. Package and file metadata are separate.
  It accepts one machine architecture alongside `noarch`. Public
  selections require an explicit lowercase origin, a unique binary name
  and an intact record. It never interprets Android APKs or install hooks.
- Direct concrete dependencies may use `<`, `<=`, `=`, `>=` or `>`.
  Only an approved, compatible target yields a link. Missing packages,
  incompatible versions, fuzzy constraints, virtual names, shared library
  providers and self-links leave gaps. An unapproved provider can make a
  name ambiguous. Cycles are allowed. Conflicts and conditional installation
  rules cannot establish paths. No solver selects a preferred provider.
- The [apk-tools version grammar](https://man.archlinux.org/man/apk-package.5.en)
  supports numeric components, a lowercase letter, ordered suffixes, a
  lowercase hexadecimal commit identifier and a build revision. Versions
  are limited to 256 ASCII characters and decimal components to 18 digits.
  Compare explicit versions and `ECOSYSTEM` intervals using apk-tools 3
  ordering. Select only `3.x` branches with a one- or two-digit minor
  number and no leading zeros. An advisory PURL must agree on source
  name, `arch=source`, optional version and optional `distro=alpine-3.x`.
- The UTF-8 export and receipt are each bounded to 16 MiB. The database
  allows 10,000 records, 50,000 dependency tokens and 50,000 provisions.
  Paths over 64 steps stay unknown. Expanded finding paths share a 16 MiB
  compact JSON budget per project.
- Coverage stays partial. The parser cannot verify files or determine
  whether a subpackage contains affected code. Static calls remain
  `unsupported` with `is_reachable: null`. AI call ranking and
  automated repairs are unavailable for this input.

The [portable checks](ADAPTER_CHECKS.md) compare approved and raw exports.
The [Ubuntu oracle](../tests/test_apk_native.py) sends synthetic version
strings to [apk version](https://man.archlinux.org/man/apk-version.8.en)
in a read-only container with networking disabled. CI provisions the
[official Alpine image](https://github.com/docker-library/repo-info/blob/master/repos/alpine/remote/3.24.md)
by digest before testing. The oracle receives no checkout or image database.
