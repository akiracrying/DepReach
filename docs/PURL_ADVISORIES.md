# Check an approved package URL inventory

Use a protected local catalog when your organization has reviewed a specific release and your regular provider cannot identify it. A match needs an approved public registry and an exact [package URL](https://github.com/package-url/purl-spec/tree/main/types). Keep the inventory, approval and advisory catalog in separate trust domains. DepReach never downloads the referenced packages or opens advisory links.

## Run an offline check

Use a [CocoaPods selection](COCOAPODS.md), [Carton snapshot](CARTON.md)
[Zig selection](ZIG.md), [Crystal production graph](SHARDS.md) or
[LuaRocks lock](LUAROCKS.md) with the same catalog format.
The following example starts
from an independent CycloneDX export.

Save this authored example as `inventory/purl-inventory.json` using UTF-8, one line and a final LF. The digest below covers those exact bytes.

```json
{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"component":{"type":"application","name":"app","bom-ref":"app"}},"components":[{"type":"library","bom-ref":"kit","name":"ExampleKit","version":"1.2.3","purl":"pkg:cocoapods/ExampleKit@1.2.3#Core"},{"type":"library","bom-ref":"codec","name":"Example-Codec","version":"1.02","purl":"pkg:cpan/Example-Codec@1.02?author=DEMO"}],"dependencies":[{"ref":"app","dependsOn":["kit"]},{"ref":"codec","dependsOn":[]},{"ref":"kit","dependsOn":["codec"]}]}
```

Outside the scan directory, save `approval.json`. In a real build, verify registry and component identity against trusted installation evidence before approving each reference. Computing the export hash alone cannot establish its origin.

```json
{
  "schema": 1,
  "inventory_sha256": "c067cf806de771c1cbf7d57547859972f1f813ed7a70f30af69e1110b9b0ef53",
  "packages": [
    {"ref":"kit","purl":"pkg:cocoapods/ExampleKit@1.2.3#Core","registry":"https://cdn.cocoapods.org/"},
    {"ref":"codec","purl":"pkg:cpan/Example-Codec@1.02?author=DEMO","registry":"https://www.cpan.org/"}
  ]
}
```

Save this fictional bulletin as `catalog.json`. Use the same content in `next.json` for an unchanged recheck, or increase the severity to `CRITICAL` to test event detection.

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
      "summary": "Example advisory for the selected release",
      "references": ["https://example.invalid/advisory"]
    }
  ]
}
```

Run the commands separately. Expect exit code `1` from the finding policy and `3` from the recheck because ExampleKit has no record.

```sh
depreach ci inventory --purl-build approval.json --offline \
  --purl-advisories catalog.json --fail-on any -o reports/purl
depreach watch reports/purl --previous-advisories catalog.json \
  --offline --purl-advisories next.json -o reports/rechecked
```

Open `reports/purl/index.html`. The path goes from ExampleKit/Core to Example-Codec. The report shows a hash of each selected component reference, registry identity and the SHA-256 of the matching normalized record. The summary binds the separate file hashes. Review the saved inventory and observations together. Protect both the report directory and the original catalog against replacement.

## Match rules

| Profile | Example | Exact identity |
| --- | --- | --- |
| CocoaPods | `pkg:cocoapods/ExampleKit@1.2.3#Core` | Public CDN, case-sensitive name and subspec path. A parent record does not cover its subspecs. |
| CPAN | `pkg:cpan/Example-Codec@1.02?author=DEMO` | `https://www.cpan.org/`, distribution, uppercase author ID and exact release spelling. A module or another author cannot substitute. |
| GitHub | `pkg:github/acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | `https://github.com`, lowercase owner and repository, full lowercase 40-digit hexadecimal commit. Tags and branches are unsupported. |
| LuaRocks | `pkg:luarocks/example@1.0-1` | `https://luarocks.org`, lowercase name and optional namespace, including the numeric rockspec revision. |

A GitHub component in an approved CycloneDX inventory relies on the
exporter's commit evidence. Only a dedicated Zig scan checks the package
hash and archive. GitHub Actions release advisories use a separate profile.

Only the fields shown are accepted. Supply at most 10,000 records. Each release and advisory ID pair must be unique. Use one of `UNKNOWN`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`, a summary of up to 1,500 characters and up to 16 HTTPS references without credentials. A record describes one affected release. Version ranges, aliases and remediation hints are outside this format.

## Interpret incomplete coverage

- The dedicated filename accepts a flat CycloneDX 1.5 or 1.6 projection with a single application, up to 10,000 components and 50,000 links. Provide `group` only for a namespace. Use distinct references for separate installations. Missing rows, omitted approvals and missing dependency links leave gaps. Cycles and duplicate identifiers fail validation.
- Without approval only counts are available. An ordinary `bom.json` scan cannot select this catalog. OSV and VDB report unsupported lookups for these coordinates. Use one selected input, one external approval and one external catalog in a dedicated read-only job.
- Each advisory keeps a path per approved instance. The combined size of those path objects is limited to 16 MiB of compact ASCII JSON across findings. Split larger inventories at independent application boundaries.
- `purl_no_record` means no assessment for the release. Removing an advisory leaves an unconfirmed risk. Replaying a previous catalog verifies its digest and observations before refreshing. A severity change on an exact match is visible even if another release lacks a record.
- Coverage stays partial. `--require-complete` blocks a partial scan. An inventory path cannot establish runtime calls or exploitability. Findings carry `unsupported` and `is_reachable: null`. There is no automatic patch or model request in this mode.
