# Debian source advisories for installed binaries

Use a status export from an immutable Debian image to ask which installed
packages came from an affected source release. The scan reads one exported
file. It never mounts an image, reads the runner's dpkg database, executes
package scripts or invokes dpkg. Windows can review a Linux export.

## Collect and approve the export

In a trusted build, preserve the bytes of `/var/lib/dpkg/status` from the
final image as `/work/app/dpkg-status`. Keep this dedicated directory
separate from the checkout, approvals and output. Protect the export as
private metadata. A copied status database can contain internal names,
descriptions and contact details.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json -o /reports/raw
```

Without approval this reports anonymous counts and a digest. There are no
OSV package queries. A standalone export with no verified coordinates exits
with code 3. An imported CycloneDX or SPDX `pkg:deb` entry cannot authorize
a source lookup either. Rescan older SBOM runs containing such coordinates
if saved-report validation rejects them.

Review the Debian release, archive provenance, installed binary versions,
architectures and corresponding sources against independently trusted build
records. Identify roots explicitly, for example application packages selected
by the image build. Keep the receipt outside both the input directory and
the report. Restrict changes to trusted maintainers. A checksum alone cannot
authenticate an image or establish the archive of origin.

The following synthetic receipt uses a placeholder digest. Replace it with
the lowercase SHA-256 of the exact status bytes and list only the approved
packages. The `libcodec1` binary was rebuilt from `codec` without changing
the source version.

```json
{
  "schema": 1,
  "distribution": "debian",
  "release": "13",
  "status_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "packages": [
    {"binary": "viewer", "architecture": "amd64", "version": "1.0-1",
     "source": "viewer", "source_version": "1.0-1", "root": true},
    {"binary": "renderer", "architecture": "amd64", "version": "1.0-1",
     "source": "renderer", "source_version": "1.0-1", "root": false},
    {"binary": "libcodec1", "architecture": "amd64", "version": "1:1.2.3~rc1-1+b1",
     "source": "codec", "source_version": "1:1.2.3~rc1-1", "root": false}
  ]
}
```

## Scan and recheck

```sh
depreach ci /work/app --dpkg-build /trusted/approval.json \
  --offline --advisories /trusted/osv.json --fail-on any -o /reports/approved
```

Use a trusted [OSV snapshot](CI.md) with release-specific Debian records.
A match fails the example gate with code 1. Without offline mode, OSV
queries can disclose approved source names, source versions and release
numbers. No private binary names, dependency fields or status bytes are
required by the provider. Keep the saved report and both advisory snapshots
protected when rechecking the same image.

```sh
depreach watch /reports/approved --previous-advisories /trusted/osv.json \
  --offline --advisories /trusted/new-osv.json -o /reports/changed
```

For a record affecting `Debian:13` package `codec` before `1:1.2.3-1`,
the example matches `pkg:deb/debian/codec@1:1.2.3~rc1-1?arch=source&distro=13`.
Each installed binary retains its own component reference, binary version,
architecture, root flag and dependency path in the JSON and SARIF evidence.
A sibling `i386` build from the same source can have an unknown path even
when the `amd64` build has a path through `renderer`. Count the source
advisory once. Check binary contents and runtime use separately. A fixed
source version is a review hint. Rebuild and validate the image through the
distribution's package manager before deploying a change.

## Interpretation and limits

- Only records in the `ok installed` state are eligible, including held
  packages. Missing source names or versions inherit their binary fields
  according to the [Debian fields](https://www.debian.org/doc/debian-policy/ch-controlfields.html).
  An explicit source version must match exactly, even if another spelling
  compares equal. Missing or contradictory approval entries are distinct.
  Unlisted binaries remain anonymous. Contradictions invalidate the receipt.
- Only a uniquely identified, approved `Depends` or `Pre-Depends` target
  can establish an edge. Compare constraints with the binary version.
  Accept the same architecture or `all` and exact explicit architectures.
  Preserve cycles. Missing or conflicting targets, alternatives, self-links,
  virtual providers and uncertain architecture choices leave gaps. No
  recommendations, build dependencies or package-manager resolution are inferred.
- Use numeric [OSV release scopes](https://ossf.github.io/osv-schema/) and
  [Debian source PURLs](https://github.com/package-url/purl-spec/blob/main/types/deb-definition.json).
  An advisory PURL must agree on source identity and `arch=source`.
  Its optional distro may be the number or the corresponding fixed
  [Debian codename](https://www.debian.org/releases/) for releases 4 through 15.
  Unscoped records, other releases, moving aliases and `sid` cannot
  establish a match. Verify coverage of the scoped feed independently.
- Explicit versions and `ECOSYSTEM` ranges use a bounded subset of
  [Debian ordering](https://manpages.debian.org/trixie/dpkg-dev/deb-version.7.en.html)
  including epochs up to 2147483647, tildes, numeric runs and revisions.
  Versions must begin with a digit, use at most 256 ASCII characters and
  contain at most one epoch separator. The release is a positive one- or
  two-digit string without a leading zero.
- Limit the UTF-8 status export and receipt to 16 MiB each, with up to
  10,000 status records, 256 fields per record, 50,000 dependency groups
  and 50,000 provisions. Encoded source PURLs must fit in 1,024 characters.
  Dependency paths share a 16 MiB compact JSON budget per project.
  A path over 64 steps remains unknown.
- The report remains partial even with a fully approved package list.
  Call reachability is `unsupported` with `is_reachable: null`. Neither
  a package path nor a source advisory proves code inclusion or exploitability.
  Automated repairs and AI call ranking are unavailable for this input.

The Ubuntu [native controls](../tests/test_dpkg_native.py) use
[dpkg-query](https://manpages.debian.org/trixie/dpkg/dpkg-query.1.en.html)
with an isolated synthetic database. They also compare version ordering and
constraint boundaries with dpkg. The [portable matrix](ADAPTER_CHECKS.md)
checks an approved transitive library and an export without approval.
