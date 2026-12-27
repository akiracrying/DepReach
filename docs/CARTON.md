# Inspect Perl dependencies with Carton

Read `cpanfile.snapshot` on a Linux runner or developer machine. The scanner uses a static parser for the [Carton](https://metacpan.org/pod/Carton) 1.0 snapshot format. It never evaluates `cpanfile`, loads modules from the project or runs an installer. Ordinary discovery reports counts. A protected selection supplies public archive identities and the direct module requirements for one build.

## Reproduce a transitive match

Save this authored `inventory/cpanfile.snapshot` with UTF-8, LF line endings and a final newline. The Example-Gateway distribution requires the Example::Codec **module** at version 2.001 or higher, excluding 2.004. Module 2.003 satisfies that constraint. Its **distribution** is Example-Codec 1.02 from author DEMO. Only the exact distribution identity matches the bulletin below.

```text
# carton snapshot format: version 1.0
DISTRIBUTIONS
  Example-Codec-1.02
    pathname: D/DE/DEMO/Example-Codec-1.02.tar.gz
    provides:
      Example::Codec 2.003
    requirements:
  Example-Gateway-0.12
    pathname: D/DE/DEMO/Example-Gateway-0.12.tar.gz
    provides:
      Example::Gateway 0.12
    requirements:
      Example::Codec >= 2.001, != 2.004
```

Create `approval.json` outside the scan and report directories. In a real build, confirm the archive source, author and distribution release against trusted installation evidence. Derive the application roots from an independent review of the target build. The snapshot alone cannot establish either fact. Its SHA-256 binds the exact input bytes.

```json
{
  "schema": 1,
  "snapshot_sha256": "6ec8106ba0575d49b00ed77f405f781a017edb6fec8f1e74c6dfb39729055a2c",
  "registry": "https://www.cpan.org/",
  "packages": [
    {"purl":"pkg:cpan/Example-Codec@1.02?author=DEMO","pathname":"D/DE/DEMO/Example-Codec-1.02.tar.gz"},
    {"purl":"pkg:cpan/Example-Gateway@0.12?author=DEMO","pathname":"D/DE/DEMO/Example-Gateway-0.12.tar.gz"}
  ],
  "roots": [{"module":"Example::Gateway","requirement":"0.12"}]
}
```

Save this fictional [local advisory catalog](PURL_ADVISORIES.md) as `catalog.json`. Save a copy as `next.json` with severity changed to `CRITICAL`.

```json
{
  "format": "depreach.purl.advisories",
  "schema_version": 1,
  "records": [
    {
      "registry": "https://www.cpan.org/",
      "purl": "pkg:cpan/Example-Codec@1.02?author=DEMO",
      "id": "LOCAL-1",
      "severity": "HIGH",
      "summary": "Example advisory for the selected distribution",
      "references": ["https://example.invalid/advisory"]
    }
  ]
}
```

Run each command separately. The finding policy exits `1`. The recheck reports `severity_changed` and exits `3` because Example-Gateway has no catalog entry.

```sh
depreach ci inventory --carton-build approval.json --offline \
  --purl-advisories catalog.json --fail-on any -o reports/carton
depreach watch reports/carton --previous-advisories catalog.json \
  --offline --purl-advisories next.json -o reports/rechecked
```

Open `reports/carton/index.html`. The path names the requested modules at each step. JSON and SARIF preserve the first eight module names per step and the omitted count. The SBOM retains the approved module metadata. The archive path digest identifies the pathname string only. Protect all reports and approvals independently.

## Scope and gaps

- Supply one root snapshot. A public selection requires the exact CPAN author path, distribution name and release in the snapshot and approval. Private paths are ineligible. A different author, a similarly named module or an equivalent numeric spelling cannot substitute in an advisory.
- Roots may be empty. Without approved roots, reports retain known parents and an unknown path. Every declared root must have a unique approved provider satisfying the requested version. Conflicting providers, including an excluded distribution offering the same requested module, block selection.
- Each approved dependency edge comes from a module requirement satisfied by another approved distribution. Requirements within a distribution never add self-edges. A missing provider stays a gap. This includes requirements for the interpreter and core modules without an approved owner. No target Perl installation is assumed.
- The [native controls](../tests/test_carton_native.py) compare authored fixtures with the Carton v1.0.35 parser and [CPAN::Meta::Requirements](https://metacpan.org/pod/CPAN::Meta::Requirements). Decimal and dotted module versions use Perl ordering. Bare versions set a minimum. An undefined version can only satisfy the literal requirement `0` in this profile.
- The strict parser bounds snapshots at 16 MiB, 10,000 distributions, 50,000 provided modules and 50,000 requirements. Contradictions, unsupported syntax and cyclic selected graphs fail validation. The snapshot can combine different dependency phases. Coverage stays partial, calls remain `unsupported` with `is_reachable: null` and no automatic repair is proposed.
