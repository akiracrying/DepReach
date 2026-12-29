# Review JVM bytecode calls from Maven or Gradle

Use the development CLI to check whether a static call chain from a
selected JVM main reaches a reviewed overload in an affected JAR.
The scanner reads class files in memory. It never loads a class, launches
Java or resolves dependencies.

Use the Maven procedure below for a dependency tree export. For
`gradle.lockfile`, use [the Gradle procedure](#use-a-gradle-runtime-classpath).

## Collect trusted inputs

1. Save a successful [Maven dependency tree](CI.md#maven-and-nuget-build-exports)
   as the only root input in `inventory/maven-deps.json`. Use the same
   revision and build profile as the application.
2. Stage the application JAR and selected dependency JARs in a separate
   directory. Use ordinary unshaded classpath JARs and simple unique
   filenames. List the complete selected classpath in the approval.
   Unlisted files are ignored. A Gradle lockfile alone cannot bind a
   runtime classpath to these Maven occurrences.
3. Review the export, package identities, classpath, hashes and advisory
   mapping independently. Keep the approval outside the inventory and
   under trusted control. An untrusted change to both the approval and
   artifacts defeats the identity check. The scanner cannot infer which
   archives a production launcher actually chose.

Use `sha256sum inventory/maven-deps.json jars/*.jar` on Linux. Record
lowercase hex digests of the exact files. Replace the illustrative fields
below with approved values in `approved/jvm.json`. Use JVM internal class
names and full method descriptors including return types. `(I)V` takes
one integer and returns void. `(Ljava/lang/String;)V` is a different
overload even if it has the same method name.

```json
{
  "format": "depreach.jvm.review",
  "schema_version": 1,
  "input_sha256": "<Maven export SHA-256>",
  "java": 17,
  "entry": {
    "file": "app.jar",
    "sha256": "<application JAR SHA-256>",
    "owner": "sample/Transit",
    "name": "main",
    "descriptor": "([Ljava/lang/String;)V"
  },
  "classpath": [
    {
      "purl": "pkg:maven/org.example/gateway@2.0.0",
      "file": "gateway.jar",
      "sha256": "<gateway JAR SHA-256>"
    },
    {
      "purl": "pkg:maven/org.example/codec@1.2.3",
      "file": "codec.jar",
      "sha256": "<codec JAR SHA-256>"
    }
  ],
  "targets": [
    {
      "purl": "pkg:maven/org.example/codec@1.2.3",
      "advisory": "TEST-JAVA",
      "owner": "sample/Codec",
      "name": "encode",
      "descriptor": "(I)V"
    }
  ]
}
```

## Use a Gradle runtime classpath

Start with a [protected runtimeClasspath export and build receipt](GRADLE_BUILD.md).
Stage the application JAR and exact selected dependency JARs outside the
project. Use the same entry, target and classpath fields as in the catalog
above. Change the following top-level fields for the Gradle catalog.

| Field | Value |
| --- | --- |
| `schema_version` | Integer `2` |
| `input_sha256` | SHA-256 of the original `gradle.lockfile` |
| `gradle_build_sha256` | SHA-256 of the approved `build.json` bytes |
| `classpath` | One entry per selected dependency in the order of `graph.json` artifacts, with the exact selected Maven PURL, staged filename and JAR SHA-256 |

Use lowercase hexadecimal digests. The entry JAR stays separate from
`classpath`. Approve its bytes independently, along with the exact
application revision, Java target and method mapping.

```bash
depreach ci source --offline --advisories approved/osv.json \
  --gradle-graph approved/graph.json --gradle-build approved/build.json \
  --jvm-jars jars --jvm-reviewed-targets approved/gradle-jvm.json \
  --fail-on high -o reports/gradle-jvm
```

The scanner rejects missing, additional, reordered or changed classpath
entries and incomplete runtime selections, even if the snapshot has no
matching advisory. A schema 1 Maven review cannot authorize a Gradle scan.
Use the two Gradle flags alone to inspect incomplete package evidence.

For a matched method, follow `jvm_call_evidence.witnesses[].component_ref`
to the corresponding `gradle_build_evidence.instances[]` entry. A test
copy with the same PURL can have a different reference. A different
version used only in tests remains in the advisory gate. The static review
does not establish the absence of calls in that test configuration.

In the SCA brief, `gradle_review_ref` identifies the one selected
runtime installation for an evaluated JVM finding. Match it against
`component_ref`. Only this copy can receive `reachable` or
`no_path_found`. A copy in another configuration stays `unknown`
with `is_reachable: null`, even when the version and PURL match.
Missing or conflicting runtime selection invalidates the saved review.
The inventory remains partial and the original policy still applies.

Dependency advice uses anonymous counts from the inventory. It receives
no classpath selection, configuration names, package identifiers or
bytecode. A locked path can remain unknown even with a separate JVM
witness. The reachability explanation skips this JVM review. Inspect
the local brief and the selected classpath evidence directly.

`projects[0].jvm_calls` records the scope `gradle_main_static_v1`, the
approved build digest and separate hashes of the ordered classpath and
saved JVM findings. [Offline ranking](AI_REVIEW.md#rank-build-witnesses)
rechecks the recorded paths and hashes. The trusted build and original
inputs remain necessary to independently verify the analysis.

## Run the Maven review

```bash
depreach ci inventory --offline --advisories approved/osv.json \
  --jvm-jars jars --jvm-reviewed-targets approved/jvm.json \
  --fail-on high -o reports/jvm
```

Open **JVM static call review** in `index.html`. The same finding in
JSON and SARIF includes `jvm_call_evidence`. Inspect each method, the
outgoing opcode, its zero-based bytecode offset in the method and the
owning JAR digest. The final step names the reviewed declaration. No
source line is inferred from a bytecode offset. The report can disclose
internal class names, descriptors and hashes. Store it privately.

| Status | What the review established |
| --- | --- |
| reachable | The modeled bytecode contains a path to at least one approved method. Check remaining gaps. |
| no_path_found | No path was found in the selected graph and no encountered gap prevented the search. |
| unknown | No path was established and a call, initializer, handler or search limit left uncertainty. |
| unsupported | This finding has no reviewed target on the selected classpath. |

The Maven inventory remains partial because export filters are unverified.
`--require-complete` therefore still returns 3. Static paths never change
the inventory verdict, close an open risk or establish runtime conditions.
`watch` checks saved versions. Run a fresh review for bytecode changes.

## Kotlin and Scala

Use the same CLI flags and approval format for Java, Kotlin and Scala.
Select the actual public static `main([Ljava/lang/String;)V`. In the
[compiled fixtures](../tests/test_jvm_languages_native.py), a top-level
Kotlin `main()` in `Transit.kt` has an array entry on `sample/TransitKt`.
A Scala object exposes a forwarder on `sample/Transit` that calls
`sample/Transit$`. Copy the owner, method and full descriptor from the
trusted build. Keep the dollar sign, any supported mangled suffix and
the exact return type. Do not infer the JVM name from the source spelling.

Look for `method_flags` on witness steps in JSON and SARIF. The project
summary counts distinct visited methods under `jvm_calls.method_flag_counts`.
One method can have several labels. Empty fields are omitted.

| Label | Interpretation |
|---|---|
| `bridge` | The class file marks a bridge. A getter returning `Object` can call a separate getter returning `String`. The path preserves both descriptors. |
| `synthetic` | The class file marks a generated method. A synthetic entry still needs the required signature. |
| `default_argument_helper` | The method matches a helper pattern such as `forward$default`, `forward$default$1` or a synthetic constructor delegating to a shorter overload with the mask removed. |
| `static_invoke_helper` | A public static `invokeStatic` method belongs to a class whose simple name contains `$`. See [compiled Clojure](#compiled-clojure). |
| `groovy_generated` | The method carries a direct runtime-visible `@groovy.transform.Generated` marker. Inspect the instruction sequence to identify any delegated call. |

These labels describe bytecode shapes. They cannot authenticate the compiler
or prove which arguments a caller supplied. A static path through a Kotlin
default helper may visit a branch disabled by the caller's argument mask.
The scanner does not evaluate those masks. Inlining can remove a call
altogether. A negative result for a descriptor cannot rule out inlined code.

Native tests use Kotlin 2.2.21 and Scala 2.13.17 targeting JVM 17.
They cover complete standard-library JARs, interface dispatch, an unrelated
overload, generated helpers and a bridge. Other compiler versions, Scala 3,
Gradle build selection, arbitrary mangled names, coroutine scheduling and
source-level inference are outside this test set.

## Compiled Clojure

Use the existing Maven or Gradle review with the exact ahead-of-time
compiled application. Include the Clojure runtime JARs selected by that
build. Approve the actual launcher and method descriptors, including every
dollar sign. Recompiling with a different linking mode changes the JAR
digest and requires a fresh approval. The scanner never loads namespaces,
compiles source or evaluates Clojure forms.

The [Clojure 1.12.2 fixture](../tests/test_jvm_clojure_native.py) starts in
a Java launcher that calls a compiled function directly. With direct linking
enabled, the reviewed path contains four methods.

```text
sample/Transit.main([Ljava/lang/String;)V
  sample/entry$run.invokeStatic()Ljava/lang/Object;
    client/gateway$forward.invokeStatic()Ljava/lang/Object;
      sample/Codec.encode(I)I
```

The witness in `jvm_call_evidence` records three `invokestatic` calls at
byte offsets 0, 0 and 6. The `String` overload is a different target.
The same package path can lead to different call results.

| Observed evidence | Interpretation |
|---|---|
| An exact path through both helpers | `reachable` for the reviewed integer overload. Runtime conditions remain unverified. |
| Direct linking disabled or a generated `:gen-class` main using `IFn.applyTo` | `clojure_var_dispatch`. Without another path the result is `unknown`. |
| A launcher that only calls `clojure.lang.RT.load` | `clojure_namespace_loading`. Loading does not identify a call to a particular function. |
| A dependency containing only Clojure sources and metadata | `clojure_source_unanalyzed`. A separate direct witness still counts. Without a witness the review stays `unknown`. |

`jvm_calls.clojure_source_jars` lists the SHA-256 digests of dependency
archives accepted without classes. Each must contain a nonempty UTF-8
`.clj` or `.cljc` resource on a namespace path. Such an archive cannot
provide an entry, a reviewed method or an intermediate call. Mixed JARs
contribute only their bytecode. The scanner does not model source loading,
macros, Var rebinding or the full behavior of class initializers.

## Compiled Groovy

Use the Maven or Gradle instructions above with approved, compiled JVM
artifacts. Keep the actual Groovy runtime in the selection when the
application uses it. No Groovy installation is needed for scanning.
DepReach does not read build scripts as application entry points.

For example, consider a statically compiled gateway with an optional
integer argument and a separate string overload. In the
[Groovy 4.0.29 example](../tests/test_jvm_groovy_native.py), a call to
`Gateway.forward()` can produce this path.

| Bytecode method | What to check |
| --- | --- |
| `sample/Transit.main([Ljava/lang/String;)V` | The selected public static entry calls the no-argument overload. |
| `client/Gateway.forward()I` | A generated overload supplies the default argument. Its bytecode invokes the integer version. |
| `client/Gateway.forward(I)I` | The selected parent calls the transitive dependency. |
| `sample/Codec.encode(I)I` | This exact owner, name and descriptor match the reviewed advisory target. |

Calling the string overload alone does not establish a path to the integer
target. The generated marker can occur on other methods and can also be
written by hand. It never adds an edge. A dynamic call to the same name
can leave the result `unknown`. Look for `groovy_dynamic_dispatch` in
`jvm_call_evidence.reasons`. DepReach recognizes selected Groovy runtime
dispatch APIs and the supported `IndyInterface.bootstrap` signature at
visited `invokedynamic` sites. Other dynamic sites keep the generic gap.
An unrelated dynamic method outside the traversal adds no gap.

Gradle reviews and Maven reviews with these Groovy markers or gaps record
`witness_sha256`. [Optional ranking](AI_REVIEW.md) checks the saved
witnesses against that digest. Protect the original report separately.
Marker annotations and consistent hashes cannot authenticate the compiler
or establish runtime behavior.

## Reproduce the compiler checks

On Ubuntu, use an isolated development environment and a trusted JDK 17 or 21.
The first Python command downloads pinned compiler JARs from Maven Central.
The offline tests compile only repository-authored fixtures. Clojure
compilation evaluates namespace forms, so never use the test compiler
helper with a scanned project. Tests never launch the resulting application.

```bash
export DEPREACH_JAVAC_BINARY="$(realpath "$(command -v javac)")"
export DEPREACH_JVM_TOOLCHAIN="$(mktemp -d)/jvm-tools"
python -m tests.jvm_toolchain "$DEPREACH_JVM_TOOLCHAIN"
python -m pytest tests/test_jvm_calls_native.py tests/test_jvm_languages_native.py \
  tests/test_jvm_clojure_native.py -q -rs
```

For Groovy, start with a trusted JDK 21, a verified Gradle 9.3.1 binary
distribution under `GRADLE_HOME` and a fresh Gradle cache. The test
checks the compiler JAR digest, compiles only repository fixtures, compares
`javap` output and resolves a local Gradle repository offline. Do not
point these compiler tests at an application.

```bash
export DEPREACH_JAVAC_BINARY="$JAVA_HOME/bin/javac"
export DEPREACH_GRADLE_BINARY="$GRADLE_HOME/bin/gradle"
export DEPREACH_GROOVY_JAR="$GRADLE_HOME/lib/groovy-4.0.29.jar"
export GRADLE_USER_HOME="$(mktemp -d)"
python -m pytest tests/test_jvm_groovy_native.py -q -rs
```

## Supported scope

- Target Java 8–21. Start from a declared public static main. Bind each
  selected dependency to one resolved PURL and its complete chain of
  selected compile or runtime ancestors. Reject conflicting versions,
  ambiguous occurrences, classifiers, unapproved artifacts, duplicate
  class owners, stale exports and invalid descriptors with scan error 4.
- Follow exact static calls, constructors and supported special calls.
  Virtual calls require a final method, final declaring class or an
  eligible private method. Check the owner kind, signature and supported
  access rules. Follow ordinary instruction successors, including both
  branches where applicable. A path is a static possibility.
- Reflection, interface dispatch, unresolved virtual methods, dynamic
  calls, native bodies, exception handlers and missing call targets
  can leave gaps. An entered class with an initializer and a static field
  access both flag potential initialization. Implicit calls from initializers,
  superclass initialization, general
  inheritance, framework entry points, module resolution, stack verification
  and custom class loading remain outside the model.
- Use ordinary ZIP storage or DEFLATE. A multi-release JAR is accepted
  only when its sole versioned file is `META-INF/versions/9/module-info.class`.
  Classpath analysis ignores the module descriptor. Versioned overrides,
  nested JARs, ZIP64 archives and manifest classpath overrides are unsupported.
  The Groovy runtime repeats ordinary sizes in a local ZIP64 extra field.
  Both values must match the ordinary headers exactly. They cannot change
  the data read. Each JAR is limited to 16 MiB, 64 MiB expanded, 8,192
  entries and 5,120 classes. A class is limited to 2 MiB. Method descriptors
  accept up to 4,608 characters and 255 argument slots including any receiver.
  The selected set has a 64 MiB input cap,
  up to 128 dependencies, 8,192 classes, 100,000 methods and 400,000 calls.
  The review catalog accepts 256 targets within 1 MiB. Traversal stops at
  20,000 visited methods, 100,000 edges or 64 calls per path. The report
  retains up to eight witnesses per finding.
