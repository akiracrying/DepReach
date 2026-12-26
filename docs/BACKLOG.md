# DepReach engineering backlog

[Product roadmap](ROADMAP.md) · [First run](START.md) · [Delivery gates](DELIVERY.md) · [Sprint 1 archive](SPRINT_01.md)

Use this queue for current scheduling. The archive retains all 137 earlier tickets, their owners and status at `ab47e11`. Review means locally verified and pending integration. Done requires merge evidence. A successful CI run does not mean that a release is available.

## Integration and release

| ID | Status | Owner | Acceptance |
| --- | --- | --- | --- |
| REL-02 | Active | Coordinator + dep_release + dep_qa | 0.3.0 release notes merged. Offline trial build and clean Windows installation passed. Publication and registry verification remain pending. |

## Combined sprint 2–3

Merged via [PR #5](https://github.com/akiracrying/DepReach/pull/5) at `eef557c`. All 16 [main jobs](https://github.com/akiracrying/DepReach/actions/runs/51936982935) passed including the Linux tamper check, V8 artifact restore and Windows preview. The Linux Python 3.11 suite passed 12,323 tests with 138 skips. [Acceptance cases](ROADMAP.md#combined-sprint-23).

| ID | Status | Owner | Acceptance and evidence |
| --- | --- | --- | --- |
| EN-02 | Done | Coordinator + dep_integrations | English quick start, roadmap, backlog, delivery and pilot guidance. Retain the prior queue, Unicode input cases and working documentation links. |
| LINUX-02 | Done | dep_release + dep_qa | Save a Linux x86-64 offline kit for a qualifying push. Retrieve the exact artifact, reject a changed ZIP, install the original on a clean runner and exercise its CLI. See [preview checks](../tests/test_preview_workflow.py). |
| REACH-03 | Done | dep_reach + coordinator + dep_qa | Infer one entry for a pinned Python or npm root, consume approved sources in a read-only job and preview reachability evidence. Require equivalent results for explicit entries. Preserve unknowns on stale captures and keep duplicate installations separate. See [acceptance tests](../tests/test_auto_reachability.py) and [workflow tests](../tests/test_reach_workflow.py). |

### Verification record

- `c249b0f` contains the implementation and regression tests. The focused Windows run passed 705 checks and skipped 24 filesystem link or Linux Bash cases. Independent QA reviewed the CLI, Action, workflow permissions and reporting.
- Offline structural corpus, 20 authored examples, 7 positive and 10 negative conclusions, 3 expected indeterminate results, 0 incorrect conclusions. Ten external cases excluded. These labels have no independent real-world validation.
- Offline CI matrix, 14 projects, 0 incorrect and 0 skipped. Inventory 14/14, advisory matches 12/14 with 2 abstentions, dependency paths 6/10 with 4 abstentions. All 10 inventory-only call checks abstained. This matrix measures the limits of inventory scans.
- The authored Node fixture produced identical findings for explicit and inferred entries with real V8 counts. Relocation left coverage unknown. No live model or external application was used.
- Review found a short-circuited Python comparison that could yield a false path. The correction retains an uncertainty gap for chains and preserves a witness for an ordinary comparison.

## Next implementation order

| ID | Status | Owner | First acceptance case |
| --- | --- | --- | --- |
| REACH-05 | Done | dep_graph + dep_reach + dep_release | [Seal and verify](CI.md#seal-a-review-artifact) a reviewed build with independent approval. Local suite passed 549 and skipped 16 platform cases. QA confirmed stale revision, transient changes and extensionless Node shadows fail closed. [Cross-run restore](https://github.com/akiracrying/DepReach/actions/runs/51988134607) passed. [PR #6](https://github.com/akiracrying/DepReach/pull/6) merged at `65c988d`. [Main](https://github.com/akiracrying/DepReach/actions/runs/51988483735) passed all 17 jobs. |
| AI-07 | Done | dep_reach + dep_integrations + dep_qa | `codex/ai-07-shadow` · [Compare priorities](AI_REVIEW.md#compare-review-priorities) in separate JSON and HTML. QA reproduced and verified rejection of policy drift. Offline mocked responses cover wrong copies, fabricated IDs, timeouts and abstention. Local checks passed 436 with one Ubuntu-only skip. [PR #7](https://github.com/akiracrying/DepReach/pull/7) merged at `91a559b`. [Main](https://github.com/akiracrying/DepReach/actions/runs/51990390566) passed 17 jobs including V8 restoration. Live benefit remains unmeasured. |
| GO-04 | Done | dep_graph + dep_reach + dep_qa | `codex/go-04-calls` · [Typed Go call paths](GO_CALLS.md) from a selected main, including concrete methods. Native checks caught and verified fixes for dead calls and invalid arguments. Passed 165 focused checks including 14 native cases targeting Linux, plus a separate 319 checks with 4 skips. [PR #8](https://github.com/akiracrying/DepReach/pull/8) merged at `3ae6949`. [Ubuntu](https://github.com/akiracrying/DepReach/actions/runs/51991378346) passed all 16 Go checks. [Main](https://github.com/akiracrying/DepReach/actions/runs/51992418062) passed all 17 jobs. |
| JVM-02 | Done | dep_reach + dep_qa | `codex/jvm-02-bytecode` · [JVM review](JVM_CALLS.md) binds Maven occurrences to exact JARs and method descriptors. Passed 190 focused tests including 16 javac cases. QA verified rejection of incompatible owner kinds and inaccessible methods. [PR #9](https://github.com/akiracrying/DepReach/pull/9) merged at `ce22f2b`. [Ubuntu](https://github.com/akiracrying/DepReach/actions/runs/51992625441) passed all 16 native cases. [Main](https://github.com/akiracrying/DepReach/actions/runs/51993439303) passed all 17 jobs. |
| DOTNET-02 | Done | dep_graph + dep_reach + dep_qa | `codex/dotnet-02-il` · [IL paths](DOTNET_CALLS.md) for a selected NuGet target. Local Go, JVM and IL checks passed 234. A separate delivery and .NET run passed 337 with three platform skips. QA verified assembly version rejection and static field gaps. [PR #10](https://github.com/akiracrying/DepReach/pull/10) merged at `21d5411` after [17 passing jobs](https://github.com/akiracrying/DepReach/actions/runs/51994451547). [Main](https://github.com/akiracrying/DepReach/actions/runs/51995342218) passed all 17 jobs. |

## Next language adapters

| ID | Status | Owner | First acceptance case |
| --- | --- | --- | --- |
| RUST-01 | Done | dep_graph + dep_qa | `codex/rust-01-metadata` · [Cargo selection](CARGO_BUILD.md) links filtered metadata to locked versions, renamed dependencies and distinct scopes. QA reproduced conditional Windows declarations in Linux dev routes. The reader preserves the uncertainty and labels metadata feature unions. Passed 412 focused checks including 8 native cases, DOM and the offline evaluations. [PR #11](https://github.com/akiracrying/DepReach/pull/11) merged at `8d17093` after [17 passing jobs](https://github.com/akiracrying/DepReach/actions/runs/51995677372). [Main](https://github.com/akiracrying/DepReach/actions/runs/51996449746) passed all 17 jobs.
| RUST-02 | Done | dep_reach + dep_qa | `codex/rust-02-calls` · [Rust call review](RUST_CALLS.md) uses approved per-crate compiler features and content-addressed single-file sources. QA checked trait shadowing and implicit destruction against rustc. Passed 538 integration checks with four platform skips and 123 final checks with one skip including six passing compiler cases. Additional checks cover non-returning helpers and implicit destruction. [PR #12](https://github.com/akiracrying/DepReach/pull/12) merged at `ac233e9` after [17 passing jobs](https://github.com/akiracrying/DepReach/actions/runs/51998282842). [Main](https://github.com/akiracrying/DepReach/actions/runs/51999051451) passed all 17 jobs.
| PHP-01 | Done | dep_graph + dep_reach | `codex/php-01-composer-calls` · [Composer call paths](PHP_CALLS.md) bind PSR-4 classes and revisions. QA verified typed argument and return failures, exceptions, dynamic includes and unresolved autoloading. Passed 172 focused checks including 13 native PHP cases, plus 793 integration checks with four platform skips. All [17 branch jobs](https://github.com/akiracrying/DepReach/actions/runs/51998397954) passed. [PR #13](https://github.com/akiracrying/DepReach/pull/13) merged at `dc26d62`. [Main](https://github.com/akiracrying/DepReach/actions/runs/51999925970) passed all 17 jobs.
| RUBY-01 | Done | dep_graph + dep_reach | `codex/ruby-01-bundler-calls` · [Ruby singleton methods](RUBY_CALLS.md) bind reviewed source to one pure Ruby selection. The RubyGems comparison matched 2,592 numeric requirements. QA checked dynamic dispatch, reopened core classes and conflicting platforms. Passed 247 focused checks including 13 TracePoint cases and 1,051 integration checks with four platform skips. All [17 branch jobs](https://github.com/akiracrying/DepReach/actions/runs/51999735051) passed. [PR #14](https://github.com/akiracrying/DepReach/pull/14) merged at `5fd374b`. All [17 main jobs](https://github.com/akiracrying/DepReach/actions/runs/52000789259) passed.
| MATRIX-01 | Done | dep_integrations + dep_qa | `codex/matrix-01-capabilities` · [Capability catalog](CAPABILITIES.md) for 26 input groups. The [eight adapter checks](ADAPTER_CHECKS.md) produced 14 decisions, 10 abstentions and 8 exclusions in 32 controls, with no failures or skips. Passed 291 focused tests, independent catalog and UTF-8 review, and DOM checks. All [17 branch jobs](https://github.com/akiracrying/DepReach/actions/runs/52000887129) passed. [PR #15](https://github.com/akiracrying/DepReach/pull/15) merged at `59ac7d7`. All [17 main jobs](https://github.com/akiracrying/DepReach/actions/runs/52001748972) passed.

## Next delivery and language work

| ID | Status | Owner | First acceptance case |
| --- | --- | --- | --- |
| DIST-02 | Done | dep_release + dep_integrations | `codex/dist-02-parser-kit` · [Offline kits](OFFLINE.md) preserve base and Node profiles and add `--all-parsers`. Passed 551 checks with 9 Linux skips and independent review of 128 manifest variants. A disposable Windows install verified six grammars in a 74-wheel ZIP with three reconstructed local wheels. All [17 branch jobs](https://github.com/akiracrying/DepReach/actions/runs/52001846592) passed with index wheels on Ubuntu. [PR #16](https://github.com/akiracrying/DepReach/pull/16) merged at `4547fff`. All [17 main jobs](https://github.com/akiracrying/DepReach/actions/runs/52002552726) passed. |
| DIST-03 | Done | dep_release + dep_qa | `codex/dist-03-arm64-preview` · [Linux ARM64 preview](PREVIEW.md#linux-offline-installation) reinstalls a separately resolved archive on native Ubuntu. The builder also checks rejection of the x86-64 ZIP before installation. Windows passed 581 checks with 20 Linux-only skips. Independent review replayed 27 guard combinations. All [19 branch jobs](https://github.com/akiracrying/DepReach/actions/runs/52002614818) passed including both native ARM64 jobs. [PR #17](https://github.com/akiracrying/DepReach/pull/17) merged at `f2d990a`. All [19 main jobs](https://github.com/akiracrying/DepReach/actions/runs/52003525047) passed. |
| JVM-03 | Done | dep_reach + dep_qa | `codex/jvm-03-kotlin-scala` · [Kotlin and Scala](JVM_CALLS.md#kotlin-and-scala) bytecode checks preserve exact descriptors, generated bridges and helper methods. Confirmed complete Kotlin 2.2.21 and Scala 2.13.17 standard libraries. QA identified a private constructor lookalike, now covered. Passed 540 checks including 14 native language cases with 21 platform skips. Offline controls and DOM checks passed. All [19 jobs](https://github.com/akiracrying/DepReach/actions/runs/52003736536) passed, including 31 JVM checks. [PR #18](https://github.com/akiracrying/DepReach/pull/18) merged at `2c0735a`. All [19 main jobs](https://github.com/akiracrying/DepReach/actions/runs/52004479873) passed. |
| AI-08 | Done | dep_integrations + dep_qa | `codex/ai-08-build-ranking` · [Compare recorded paths](AI_REVIEW.md#rank-build-witnesses) on Go, JVM, .NET, Rust, PHP and Ruby before an optional anonymous ranking request. Passed 635 local checks, including six adapters, provider doubles and required distribution files. QA replayed 22 reports and rejected 17 inconsistent copies. No live model or measured benefit. All [19 jobs](https://github.com/akiracrying/DepReach/actions/runs/52005386662) passed. [PR #19](https://github.com/akiracrying/DepReach/pull/19) merged at `6deedcc`. [Main](https://github.com/akiracrying/DepReach/actions/runs/52006240704) pending. |
| DART-01 | Review | dep_graph + dep_reach | `codex/dart-01-pub-selection` · [Dart selection](PUB_BUILD.md) records main and development paths through opaque connectors. Passed 600 local checks including ten native Dart 3.14.5 cases. QA verified rejection of mixed ranking evidence and checked redaction. Matrix and offline suites unchanged. Awaiting Ubuntu and integration. |
| SWIFT-01 | Planned | dep_graph + dep_reach | Bind SwiftPM selections to Package.resolved revisions and distinguish modules from package identities. |
| ELIXIR-01 | Planned | dep_graph + dep_qa | Read a bounded subset of Hex locks without evaluating Elixir. Retain unsupported sources and unresolved paths. |
| CPP-01 | Planned | dep_graph + dep_qa | Compare a selected Conan graph with its exact references, binary configurations and build versus host edges. |

## Continuing work and external gates

| ID | Status | Owner | Remaining gate |
| --- | --- | --- | --- |
| DIST-01 | Active | dep_release | Verify distribution readiness and installation by channel. PyPI readiness and approval precede OCI publication. Public npm and registry installation checks remain separate from the verified Linux previews. |
| PILOT-02 | Blocked | Coordinator + dep_integrations | Choose a dedicated authorized repository for real drafts. Test deduplication, stale bases, failed checks and permissions on forks. |
| PILOT-03 | Blocked | dep_graph + dep_reach + dep_qa | Agree on 3–5 projects, independent labels and performance measurements. Evaluate the held-out set before claiming production accuracy. |

Keep reports, downloaded databases, private projects and credentials out of commits. Record branch checks, merge and each publication separately.
