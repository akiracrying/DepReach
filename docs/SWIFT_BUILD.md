# SwiftPM package paths

Use this option to connect a pinned GitHub dependency in `Package.resolved` to the root through other Swift packages. For instance, an application can depend on two libraries that both select the same codec. The graph records both parents. A finding shows one deterministic shortest path and the approved checkout revision at each step.

## Capture in a trusted build

Use a project with one root `Package.swift`. Version-specific alternatives such as `Package@swift-6.swift` are unsupported. Verify that none were used in the original build before staging the files.

A Swift manifest can execute code. Use only a trusted, isolated producer for this step. DepReach never invokes SwiftPM, opens checkout paths from the export or evaluates `Package.swift`.

```sh
swift package show-dependencies --format json > "${EVIDENCE:?set an existing external evidence directory}/deps.json"
```

SwiftPM's [JSON serializer](https://github.com/swiftlang/swift-package-manager/blob/899df27cf122f654fb6114632d8b48500afcb72c/Sources/Commands/Utilities/DependenciesSerializer.swift) records package identities, locations and versions. Capture each selected checkout's actual commit separately in the same build. For a known checkout, `git -C "$CHECKOUT" rev-parse --verify HEAD` returns its current revision. Verify the origin and a clean, unmodified tree. Never fill the observed revision map from the lock alone.

Check that the manifest, dependency tree and checkouts correspond to the same revision and configuration. Store the export and an approval document outside the inventory and the report. Protect these inputs in CI. Hashing alone cannot authenticate them.

Example `evidence/build.json` for one dependency. Replace the illustrative commit with the observed one and the three placeholders with lowercase SHA-256 digests of the exact input bytes.

```json
{
  "schema": 1,
  "manifest_sha256": "<Package.swift digest>",
  "lock_sha256": "<Package.resolved digest>",
  "deps_sha256": "<deps.json digest>",
  "revisions": {
    "examplekit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }
}
```

## Run the scanner

Stage a single `Package.swift` and `Package.resolved` pair in `inventory/`. Provide [offline advisories](CI.md) using the SwiftURL ecosystem. Keep the output directory fresh.

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --swift-deps evidence/deps.json --swift-build evidence/build.json \
  --fail-on any -o reports/swift
```

Open `index.html` for the selected revisions. The project in `summary.json` contains `swift_build` with digests, pinned packages and edges. Affected rows and SARIF properties include `swift_build_evidence.steps` in root-to-package order, excluding the application itself. Public GitHub coordinates and Git revisions are visible. Local checkout paths, display names, root identity and trait names stay out of the selected graph.

## Interpretation and boundaries

- A package identity is independent of its display name, library product or Swift module. This evidence establishes neither module imports nor code execution. Without a separate [Swift compiler review](SWIFT_CALLS.md), call status remains `unsupported` with `is_reachable: null`. The ordinary lock SBOM, parent gaps and CI policy are unchanged.
- Supported inputs use SwiftPM lock formats 1–3, exact GitHub HTTPS releases and a matching full revision per lowercase repository identity. Every pin must be present in the tree. Repeated occurrences must describe the same checkout and children. Missing or inconsistent evidence fails the scan.
- Branches, local dependencies, registries, unrecognized sources and incomplete selections require a separate inventory-only scan. The scanner does not reproduce resolution, authenticate a tag or validate compiler settings.
- Limits are 10,000 pins, 50,000 dependency occurrences, 64 edges per route and 100,000 rendered path steps. Maximum input sizes are 1 MiB for the manifest, 4 MiB for the approval and 16 MiB each for the tree and lock.
