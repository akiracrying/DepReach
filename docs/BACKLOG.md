# DepReach engineering backlog

[Product roadmap](ROADMAP.md) · [First run](START.md) · [Delivery gates](DELIVERY.md) · [Sprint 1 archive](SPRINT_01.md)

Use this queue for current scheduling. The archive retains all 137 earlier tickets, their owners and status at `ab47e11`. Review means locally verified and pending integration. Done requires merge evidence. A successful CI run does not mean that a release is available.

## Integration and release

| ID | Status | Owner | Acceptance |
| --- | --- | --- | --- |
| REL-02 | Active | Coordinator + dep_release + dep_qa | Review the combined changes on `codex/product-roadmap` for v0.3.0. Require green PR and main checks, release notes, clean installation and an unused version. Verify registry digests independently after authorized publication. |

## Combined sprint 2–3

Implementation branch `codex/product-roadmap` builds on the unmerged Sprint 1 work. Test branch `codex/ci-sprint-02-03` is reserved for hosted checks. The coordinator owns integration and the final decision. See the [acceptance cases](ROADMAP.md#combined-sprint-23).

| ID | Status | Owner | Acceptance and evidence |
| --- | --- | --- | --- |
| EN-02 | Review | Coordinator + dep_integrations | English quick start, roadmap, backlog, delivery and pilot guidance. Retain the prior queue, Unicode input cases and working documentation links. |
| LINUX-02 | Review | dep_release + dep_qa | Save a Linux x86-64 offline kit for a qualifying push. Retrieve the exact artifact, reject a changed ZIP, install the original on a clean runner and exercise its CLI. See [preview checks](../tests/test_preview_workflow.py). |
| REACH-03 | Review | dep_reach + coordinator + dep_qa | Infer one entry for a pinned Python or npm root, consume approved sources in a read-only job and preview reachability evidence. Require equivalent results for explicit entries. Preserve unknowns on stale captures and keep duplicate installations separate. See [acceptance tests](../tests/test_auto_reachability.py) and [workflow tests](../tests/test_reach_workflow.py). |

### Verification record

- `c249b0f` contains the implementation and regression tests. The focused Windows run passed 705 checks and skipped 24 filesystem link or Linux Bash cases. Independent QA reviewed the CLI, Action, workflow permissions and reporting.
- Offline structural corpus, 20 authored examples, 7 positive and 10 negative conclusions, 3 expected indeterminate results, 0 incorrect conclusions. Ten external cases excluded. These labels have no independent real-world validation.
- Offline CI matrix, 14 projects, 0 incorrect and 0 skipped. Inventory 14/14, advisory matches 12/14 with 2 abstentions, dependency paths 6/10 with 4 abstentions. All 10 inventory-only call checks abstained. This matrix measures the limits of inventory scans.
- The authored Node fixture produced identical findings for explicit and inferred entries with real V8 counts. Relocation left coverage unknown. No live model or external application was used.
- Before integration, inspect [hosted checks on the test branch](https://github.com/akiracrying/DepReach/actions?query=branch%3Acodex%2Fci-sprint-02-03) for the exact revision. Require full Python suites, Linux installation and tamper rejection, V8 artifact restore, report rendering, package checks and Windows compatibility. Verify cross-run provenance in REACH-05.

## Next implementation order

| ID | Status | Owner | First acceptance case |
| --- | --- | --- | --- |
| REACH-05 | Ready | dep_graph + dep_reach + dep_release | Produce a review artifact with explicit revision and build provenance. Reject a stale revision and preserve a matching V8 capture across jobs. |
| AI-07 | Planned | dep_reach + dep_integrations + dep_qa | Rank bounded candidate IDs in an opt-in comparison. Reject a fabricated target, wrong installation, invalid output and timeouts with an unchanged baseline. |
| GO-04 | Planned | dep_graph + dep_reach | Establish build-specific function paths. An unused import and unresolved interface call must remain distinct. |
| JVM-02 | Planned | dep_reach + dep_qa | Resolve supported bytecode calls from selected build artifacts. Preserve overload and unresolved reflection cases. |
| DOTNET-02 | Planned | dep_reach + dep_qa | Resolve supported IL calls against the selected NuGet target framework. Reject a mismatched assembly. |

## Continuing work and external gates

| ID | Status | Owner | Remaining gate |
| --- | --- | --- | --- |
| DIST-01 | Active | dep_release | Verify distribution readiness and installation by channel. PyPI readiness and approval precede OCI publication. npm and Linux ARM64 need separate verification. |
| PILOT-02 | Blocked | Coordinator + dep_integrations | Choose a dedicated authorized repository for real drafts. Test deduplication, stale bases, failed checks and permissions on forks. |
| PILOT-03 | Blocked | dep_graph + dep_reach + dep_qa | Agree on 3–5 projects, independent labels and performance measurements. Evaluate the held-out set before claiming production accuracy. |

Keep reports, downloaded databases, private projects and credentials out of commits. Record branch checks, merge and each publication separately.
