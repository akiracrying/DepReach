# Conditional JVM method review

Use an approved application method to ask whether a modeled bytecode path
leads to one reviewed target **if that method runs**. This does not prove
registration, external access, runtime reachability or exploitability.
The existing main analysis stays separate.

Start from a trusted offline Maven CI scan with `--jvm-jars` and
`--jvm-reviewed-targets`. Select one original finding by its fingerprint.
Prepare a UTF-8 JSON file on the trusted host outside the inventory and
report directories. Use the exact internal class name and JVM descriptor.
Hash the uncompressed class bytes, the original inventory and the approved
catalog separately. For example, with the approved values exported:

~~~bash
cat > "$WORK/entry.json" <<EOF
{
  "schema_version": 1,
  "entry": {
    "owner": "client/Handler", "name": "handle", "descriptor": "()V",
    "class_sha256": "$CLASS_SHA256", "input_sha256": "$INPUT_SHA256",
    "review_sha256": "$REVIEW_SHA256", "fingerprint": "$FINGERPRINT"
  }
}
EOF
sha256sum "$WORK/entry.json"
~~~

Provide the approved lowercase digest independently as `ENTRY_SHA256`.
From the pinned DepReach checkout run the following command.

~~~bash
python -m scripts.jvm_entry_review "$WORK/maven/maven-deps.json" \
  --report "$WORK/report" --jvm-jars "$WORK/jars" \
  --jvm-reviewed-targets "$WORK/review.json" \
  --jvm-entry "$WORK/entry.json" "$ENTRY_SHA256"
~~~

The offline command reads up to 16 KiB of selection data and 16 MiB each
of summary and findings. It checks the original findings digest, inventory,
application archive, dependency classpath and reproduced main evidence.
Keep the original report trusted. Hashes alone cannot authenticate its author.
It never loads classes into a JVM. Exit 0 emits JSON, exit 4 rejects invalid
evidence and exit 2 indicates incorrect usage. Keep class and method names private.

A `path_found` witness may coexist with gaps. Without a witness, gaps give
`unknown`, otherwise the result is `no_path_found` within this model.
`is_reachable` stays null. The Python API is
`scripts.jvm_entry_review.review(path, jars, catalog, output, project=project, findings=findings, pin=pin)`.
Supply four Python paths, the single CI project, all original findings and
the inner entry object.

## Gradle runtime classpath

For Gradle use the same selection schema, with the original lock digest
and version 2 JVM catalog digest. Supply the approved graph and receipt.

~~~bash
python -m scripts.jvm_entry_review "$WORK/source/gradle.lockfile" \
  --gradle-graph "$WORK/graph.json" --gradle-build "$WORK/build.json" \
  --report "$WORK/report" --jvm-jars "$WORK/jars" \
  --jvm-reviewed-targets "$WORK/review.json" \
  --jvm-entry "$WORK/entry.json" "$ENTRY_SHA256"
~~~

The API accepts the corresponding `gradle_graph` and `gradle_build` paths.
The approved order and artifact digests must match `runtimeClasspath`.
A test configuration containing the same package version cannot supply
the runtime witness. Ambiguous reviewed targets invalidate the selection.

## Offline regression corpus

Run `python -m scripts.evaluate_jvm_entries` from the checkout. Version 1
replays synthetic Maven and Gradle JARs and one unresolved call without
starting a JVM. The JSON denominator includes every case. The command
returns 1 on errors, unexpected abstentions or skips. Expected uncertainty
is counted separately. These three cases test evidence binding and do not
estimate coverage across applications.

## Include a single method in offline CI

Use the approved entry file and digest from the same build. Choose a new
report directory. For example, replay the Maven scan with one selection.

~~~bash
depreach ci "$WORK/maven" --offline --advisories "$WORK/osv.json" \
  --jvm-jars "$WORK/jars" --jvm-reviewed-targets "$WORK/review.json" \
  --jvm-entry "$WORK/entry.json" "$ENTRY_SHA256" --fail-on any -o "$WORK/selected"
~~~

For Gradle replace the inventory directory with the one containing
`gradle.lockfile` and add the same graph and build options as above.
The optional `jvm_entry_review` in `summary.json` is separate from main.
A mismatched pin gives `unknown` with `jvm_entry_review_unavailable` and
no witness. The entry cannot change findings, policy or exit code.
Without the option the summary has no such field.
