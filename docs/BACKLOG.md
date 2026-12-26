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
| GO-04 | Review | dep_graph + dep_reach + dep_qa | `codex/go-04-calls` · [Typed Go call paths](GO_CALLS.md) from a selected main, including concrete methods. Native checks caught and verified fixes for dead calls and invalid arguments. Passed 165 focused checks including 14 native cases targeting Linux, plus a separate 319 checks with 4 skips. [PR #8](https://github.com/akiracrying/DepReach/pull/8) merged at `3ae6949`. [Ubuntu](https://github.com/akiracrying/DepReach/actions/runs/51991378346) passed all 16 Go checks. Confirm main. |
| JVM-02 | Review | dep_reach + dep_qa | `codex/jvm-02-bytecode` · [JVM review](JVM_CALLS.md) binds Maven occurrences to exact JARs and method descriptors. Passed 190 focused tests including 16 javac cases. QA verified rejection of incompatible owner kinds and inaccessible methods. Awaiting hosted verification and integration. |
| DOTNET-02 | Planned | dep_reach + dep_qa | Resolve supported IL calls against the selected NuGet target framework. Reject a mismatched assembly. |

## Continuing work and external gates

| ID | Status | Owner | Remaining gate |
| --- | --- | --- | --- |
| DIST-01 | Active | dep_release | Verify distribution readiness and installation by channel. PyPI readiness and approval precede OCI publication. npm and Linux ARM64 need separate verification. |
| PILOT-02 | Blocked | Coordinator + dep_integrations | Choose a dedicated authorized repository for real drafts. Test deduplication, stale bases, failed checks and permissions on forks. |
| PILOT-03 | Blocked | dep_graph + dep_reach + dep_qa | Agree on 3–5 projects, independent labels and performance measurements. Evaluate the held-out set before claiming production accuracy. |

Keep reports, downloaded databases, private projects and credentials out of commits. Record branch checks, merge and each publication separately.
