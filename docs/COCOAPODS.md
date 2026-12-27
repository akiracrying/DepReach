# Inspect CocoaPods dependencies

Scan a Swift or Objective-C [CocoaPods lock](https://guides.cocoapods.org/using/using-cocoapods.html) on Linux, Windows or macOS with the same CLI. The scanner reads `Podfile.lock` without running `pod install`, evaluating Ruby declarations or requiring Xcode. Ordinary discovery reports counts. A protected build selection enables exact registry observations and paths.

## Try a transitive example

Use a dedicated directory containing this authored `inventory/Podfile.lock` in UTF-8 with LF line endings and a final newline.

```yaml
PODS:
  - ExampleGateway (2.0.0):
    - ExampleKit/Core (~> 1.2)
  - ExampleKit/Core (1.2.3)

DEPENDENCIES:
  - ExampleGateway (~> 2.0)

SPEC REPOS:
  trunk:
    - ExampleGateway
    - ExampleKit

SPEC CHECKSUMS:
  ExampleGateway: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  ExampleKit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

PODFILE CHECKSUM: cccccccccccccccccccccccccccccccccccccccc

COCOAPODS: 1.17.0
```

Keep `approval.json` outside the scan and report directories. Review the public specs against trusted build evidence before issuing this file. The lock digest binds the original bytes. The SHA-1 fields reproduce the lock's spec metadata. They cannot attest the source archive, installation or registry on their own.

```json
{
  "schema": 1,
  "lock_sha256": "b24fa9512b6cf46c1d21fdee136d096ba6a6f800c4ee46018cfed5c2ee2d6fa6",
  "registry": "https://cdn.cocoapods.org/",
  "packages": [
    {"purl":"pkg:cocoapods/ExampleGateway@2.0.0","spec_sha1":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    {"purl":"pkg:cocoapods/ExampleKit@1.2.3#Core","spec_sha1":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
  ]
}
```

Save this independent [local catalog](PURL_ADVISORIES.md) as `catalog.json`. The example bulletin is fictional. Duplicate the catalog as `next.json` and change `HIGH` to `CRITICAL` to exercise a severity change.

```json
{
  "format": "depreach.purl.advisories",
  "schema_version": 1,
  "records": [
    {
      "registry": "https://cdn.cocoapods.org/",
      "purl": "pkg:cocoapods/ExampleKit@1.2.3#Core",
      "id": "LOCAL-1",
      "severity": "HIGH",
      "summary": "Example advisory for the Core subspec",
      "references": ["https://example.invalid/advisory"]
    }
  ]
}
```

Run the commands separately. Expect exit code `1` from the finding policy. The watch command reports `severity_changed` and exits `3` because ExampleGateway has no record.

```sh
depreach ci inventory --cocoapods-build approval.json --offline \
  --purl-advisories catalog.json --fail-on any -o reports/pods
depreach watch reports/pods --previous-advisories catalog.json \
  --offline --purl-advisories next.json -o reports/rechecked
```

Open `reports/pods/index.html` to follow the declared dependency from ExampleGateway to ExampleKit/Core. JSON and SARIF preserve the steps, root flag, podspec checksum and separate advisory evidence. Use the original protected report and catalog to reproduce the first observation without another checkout.

## Selection rules

- Supply one root `Podfile.lock`. A scan can select public specs listed in `SPEC REPOS` under `trunk` or `https://cdn.cocoapods.org/` with matching `SPEC CHECKSUMS`. Local paths, Git checkouts, private repositories and missing registry evidence cannot establish public identity. Contradictory sources fail validation.
- Approve each exact name, locked version and subspec separately. All subspecs share the same family version and spec checksum. `Kit`, `Kit/Core` and `Kit/Extra` remain distinct. A parent record alone cannot cover the children. A plus sign in a subspec is encoded as `%2B` in the canonical package URL.
- `DEPENDENCIES` supplies application roots. `PODS` supplies exact locked versions and links. Unapproved components never connect two approved nodes. Omitted links and missing roots stay visible. A known parent without a root path remains context for an unknown path.
- The parser checks numeric and supported prerelease constraints, including `=`, `!=`, `<`, `<=`, `>`, `>=` and `~>`, against locked versions. It rejects contradictory constraints and versions, unsupported syntax, duplicate keys, YAML aliases and cycles. Limits are 16 MiB, 10,000 specs, 50,000 declarations including roots, and 32 terms per requirement.
- A lock can combine multiple targets and configurations. Coverage stays partial. Missing records carry `purl_no_record`. Call reachability stays `unsupported` with `is_reachable: null`. The adapter neither executes the app nor proposes an automatic repair.

The [native checks](../tests/test_cocoapods_native.py) use selected [CocoaPods Core 1.17.0](https://rubygems.org/gems/cocoapods-core/versions/1.17.0) Ruby models on authored fixtures. Only the test job needs these tools.
