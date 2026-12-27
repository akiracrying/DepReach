# sbt runtime classpaths

SBT-01 is in development. There is no sbt scanner option yet.

## Selection contract

The first profile targets a single JVM application built with sbt 1.x.
A trusted build exports a runtime selection. DepReach must never launch
sbt or load a project plugin while scanning an untrusted repository.

The producer needs two views of the same build.

- Read the runtime configuration of the [update report](https://www.scala-sbt.org/1.x/docs/Update-Report.html)
  for resolved modules, artifacts and the caller relationship. Keep
  evidence of evictions separately, including the losing revision.
- Read the ordered [runtime classpath](https://www.scala-sbt.org/1.x/docs/Classpaths.html)
  to identify what the application loads. Bind each dependency JAR to
  one resolved module and a SHA-256 digest. Reject unexplained entries,
  unmanaged libraries and duplicate mappings in this profile.

Keep the application entry separate. A protected approval outside the
scan and report directories must bind the export bytes, build inputs,
sbt and Scala versions and the application artifact. Confirm bytes again
before publishing. A digest supplied by the scanned project alone cannot
authenticate an export.

## Acceptance fixture

Use an offline repository with two authored parents. Have one request
`example:codec_2.13:1.0` and the other request `example:codec_2.13:1.1`.
Select `1.1` for both. Compare the producer's selection with the ordered
runtime files and the existing [JVM analysis](JVM_CALLS.md).

| Case | Expected observation |
| --- | --- |
| Advisory covers only 1.0 | No finding for the evicted revision. Keep both selection reasons. |
| Advisory covers only 1.1 | One selected installation with two parent edges. |
| Replace one name with `codec_3` | Preserve distinct module identities across Scala binary suffixes. |
| Swap two approved JARs or change one byte | Reject the mismatch before generating call evidence. |
| Remove a caller or add an unrelated selected module | Do not fabricate a path from the application. |
| Compile a direct invocation and an unused export | Confirm the reviewed call and compare with the unused control. Keep dynamic dispatch uncertain. |
| Add a test-only JAR | Keep it outside the approved runtime selection. |

Before enabling call reports, run the real fixture on Ubuntu, verify the
offline counterexamples on Windows and check saved evidence after advisory
refresh. Keep model ranking disabled until its reader validates this profile.
