# Dart and Flutter dependency paths

Use this mode to explain **why a hosted package appears** in a single Dart application's lock. A selected dependency may have both a main path and a development path. Neither proves that an application calls into the package.

## Capture and review

Use an isolated, trusted build of one application. Preserve the exact `pubspec.yaml` and `pubspec.lock` used to resolve it. Run [dart pub deps](https://dart.dev/tools/pub/cmd/pub-deps) in that build and keep development dependencies enabled.

```sh
dart pub deps --json > "${EVIDENCE:?set an existing external evidence directory}/deps.json"
```

Do not run the producer against untrusted pull requests. The [JSON export](https://github.com/dart-lang/pub/blob/master/lib/src/command/deps.dart) can contain private package names and SDK details. Keep it outside both the inventory and the report. Check that the selected sources, constraints and edges are correct for the revision and SDK under review. DepReach never executes Dart or follows source locations.

Approve three exact byte digests independently of the checkout. The following example illustrates `evidence/build.json`. Replace each placeholder with 64 lowercase hexadecimal digits. `sha256sum` on Linux can compute them.

```json
{
  "schema": 1,
  "manifest_sha256": "<pubspec.yaml digest>",
  "lock_sha256": "<pubspec.lock digest>",
  "deps_sha256": "<deps.json digest>"
}
```

Publish this small receipt from a protected job. A receipt supplied by the same untrusted author as the export cannot establish provenance.

## Scan

Stage only the two project files in `inventory/`. Keep the export, receipt and approved [offline advisories](CI.md) outside it. Use a fresh output directory.

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --pub-deps evidence/deps.json --pub-build evidence/build.json \
  --fail-on any -o reports/dart
```

A finding for a shared codec could have two shortest paths.

| Scope | From the root |
| --- | --- |
| `main` | `gateway` → `codec` |
| `dev` | `path:1` → `codec` |

Open `index.html` for the paths. The project in `summary.json` retains `pub_build` with SDK versions, digests, packages and edges. Findings and SARIF result properties carry `pub_build_evidence`. Each path starts at a direct dependency and ends at the affected component. Opaque references such as `path:1` apply only to this snapshot. Only public hosted packages have package URLs. Git, local path and Flutter SDK dependencies connect edges without disclosing their names, versions or locations.

The SBOM, advisory queries, completeness gate and failure policy still cover the lock inventory. A development path never suppresses a finding. Lock-only parent gaps remain visible. Without a separate [Dart call review](DART_CALLS.md), call analysis stays `unsupported` with `is_reachable: null`.

## Supported inputs and limits

- A graph with only local packages has no public inventory to check. The CLI reports incomplete coverage and exits with code 3.
- One root with matching name, version, direct scopes and sources. The export must include each locked package once, all immediate edges, and a route to every package. The default pub.dev registry and its legacy hostname are recognized.
- No workspaces, overrides, private registries or incomplete graphs. Missing inputs or conflicting evidence fail the scan. Use a separate lock-only scan if the build evidence is unavailable.
- The scanner checks selected versions and dependency names. It does not evaluate version ranges, reproduce resolution, authenticate a publisher or verify package contents.
- At most 10,000 dependencies, 50,000 edges, 64 steps per shortest path and 100,000 rendered path steps. The manifest is limited to 1 MiB, each lock or export to 16 MiB and the receipt to 4 KiB.
