# Trace a Gradle runtime dependency

Use the development build with a single root `gradle.lockfile`. A normal
`depreach ci` scan checks locked Maven coordinates across configurations.
To see why a particular JAR is present, attach a protected export from the
build that resolved `runtimeClasspath`. This preserves the original
lockfile findings, fingerprints and policy.

Consider a library that asks for `codec:1.0` while a second library asks
for `codec:2.0`. If Gradle selects `2.0`, the runtime path through the first
library records `version_changed`. A separate `codec:3.0` locked only for
`testRuntimeClasspath` remains in the scan with `other_configuration`.
A dependency constraint added by locking never creates a direct path.

## Prepare a protected export

Run this only in a **trusted build**. Gradle evaluates build scripts and
plugins even during offline resolution. Never use an untrusted PR, its
wrapper, its init scripts or an unapproved cache as the producer. Keep the
separate scanner job read-only. The scanner never invokes Gradle.

Use a trusted Gradle 9.3.1 distribution, JDK 21, the existing reviewed lock,
an isolated Gradle user home with the required modules already cached or
a local Maven repository, and the same reviewed DepReach version in both
jobs. Compare the distribution with the [Gradle release checksums](https://gradle.org/release-checksums/).
The [capture script](../scripts/gradle_capture.gradle) is included in the wheel.
Use a fresh private output directory outside the checkout.

```bash
set -eu
export REVIEW="$(mktemp -d)"
INIT="$(python -I -c 'from importlib.resources import files; print(files("scripts") / "gradle_capture.gradle")')"
gradle --offline --no-daemon --no-scan --no-configuration-cache \
  --init-script "$INIT" -PdepreachOutput="$REVIEW/graph.json" depreachRuntimeGraph
```

The producer records resolved dependencies for the selected variants,
constraints, requested coordinates, module substitutions, gaps and ordered
artifact hashes. Inspect this private file before approval. It can contain
internal module names. Confirm that the checkout, settings, plugins, cache,
repositories and Gradle options match the intended build.

Create the following receipt **after reviewing the export**. Run from the
project root in the trusted environment. The helper below reads the default
root declarations, including optional settings, project properties and the
default version catalog. Keep both generated files outside the scan root.
Protect the receipt independently of any untrusted inputs.

```bash
python -I - <<'PY'
import hashlib, json, os
from pathlib import Path

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

review = Path(os.environ["REVIEW"])
names = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
         "gradle.properties", "gradle/libs.versions.toml")
receipt = {
    "schema": 1,
    "lock_sha256": digest(Path("gradle.lockfile")),
    "graph_sha256": digest(review / "graph.json"),
    "inputs": {name: digest(Path(name)) for name in names if Path(name).is_file()},
}
with (review / "build.json").open("x", encoding="utf-8") as stream:
    json.dump(receipt, stream, sort_keys=True)
PY
```

The receipt checks input consistency. It cannot authenticate a producer or
bind every environmental value, custom catalog, plugin, Gradle init script
or external build input. Approve these separately and keep the files
immutable during the scan. Use one root build script in Groovy or Kotlin
and at most one settings file. Do not mix multiple builds or projects.

## Scan on a separate runner

Restore the approved files and the same checkout. Set `REVIEW` to their
absolute directory and `ADVISORIES` to a trusted OSV JSON snapshot. Use a
fresh directory for the report.

```bash
depreach ci . --offline --advisories "$ADVISORIES" \
  --gradle-graph "$REVIEW/graph.json" --gradle-build "$REVIEW/build.json" \
  -o reports/gradle
```

Open `index.html` and expand a finding. For automation, use
`projects[0].gradle_build` in `summary.json` for the full selection and
`gradle_build_evidence.instances` in `findings.json` or the corresponding
SARIF properties for each locked copy. Follow `steps` from the first
direct module to the affected version. Each step retains the BOM reference,
the selected PURL and the kinds of requests on that edge. Multiple shortest
paths are possible. The report chooses one deterministic shortest path per
copy and keeps the remaining edges in the project summary.

| Observation | Interpretation |
| --- | --- |
| `selected` | A non-constraint path in the approved runtime graph selects the locked copy. A unique JAR digest is shown when available. |
| `other_configuration` | This lock entry has no `runtimeClasspath` configuration. Policy still covers it. |
| `unknown` | A runtime entry is missing from an incomplete export. Check the recorded gaps. |
| `exact` or `version_changed` | The selected group and artifact match the requested module. The exact requested version matched or differed. |
| `substituted` | The selected module has a different group or name. |
| `unspecified` | An exact requested version could not be compared. |

The lock does not establish a complete graph for every configuration.
`--require-complete` can still fail. Inconsistent coordinates, a stale
receipt, conflicting declarations and disconnected selected modules fail
the scan. Unresolved dependencies and unsupported selectors, variants or
artifacts leave explicit gaps. A missing JAR digest cannot establish binary
identity. A selected package alone gives no call or runtime verdict.
Use a fresh export after any change. An inventory-only recheck drops this
build evidence.

## Review a method in a selected JAR

For a complete runtime export with a unique digest per JAR, add
`--jvm-jars` and `--jvm-reviewed-targets` together. Follow the
[Gradle method review](JVM_CALLS.md#use-a-gradle-runtime-classpath) to
bind the classpath order and the full method descriptor. The runtime
component reference must agree in both the package path and the call path.
A test-only copy cannot supply the call target.
