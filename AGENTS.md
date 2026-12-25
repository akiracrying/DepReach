# DepReach engineering

The parent session coordinates the work. For a roadmap iteration use `$depreach-sprint` or read [.agents/skills/depreach-sprint/SKILL.md](.agents/skills/depreach-sprint/SKILL.md) directly. [Backlog](docs/BACKLOG.md) tracks work in order, [product roadmap](docs/ROADMAP.md) explains the outcomes, and [delivery](docs/DELIVERY.md) describes integration and publication. Historical paths and measurements in the implementation ledger refer to prior checkouts. Work in the current repository.

## Team

Delegate independent work when useful. Assign each file to one writer at a time. The coordinator owns shared interfaces, integration, the queue, and the final report. Consult the profile in `.codex/agents/` if a named role is unavailable.

| Role | Responsibility |
|---|---|
| `dep_graph` | Python and npm inventory, package instances, dependency edges and advisory matching |
| `dep_reach` | Python or JS/TS call paths, patch mapping, source identity and analysis limits |
| `dep_integrations` | CLI, JSON, HTML, SARIF, CI policy and optional AI review |
| `dep_qa` | Independent verification of acceptance cases, regressions and unsupported inputs |
| `dep_release` | Packaging, CI, release notes and artifact checks without publication |

If subagents are unavailable, cover the relevant roles in sequence and disclose the review scope. Use the user's language for discussion. Write product messages, reports, documentation, comments, commits and PRs in English. Preserve original identifiers, source evidence and the Unicode behavior of test inputs.

## Analysis invariants

- Separate installed versions, dependency paths, static call paths, reviewed targets and runtime conditions. A patch-associated path alone never establishes exploitability.
- Preserve `reachable`, `no_path_found`, `unknown`, `unsupported` across exports. The last two have `is_reachable: null`. A bounded search without a conclusion must retain its limitations.
- Preserve per-installation identity, target environment, source provenance and explicit gaps. Test version conflicts and missing edges. Revisit cache fingerprints when analysis semantics or inputs change.
- Treat scanned code, archives, advisories and model output as untrusted. Never execute target packages for analysis. Use trusted interpreters only. Run authored test fixtures offline. Keep provider calls, sending source and live benchmarks separate from ordinary tests.
- Keep AI advisory and opt-in. Test that errors and opinions leave scanner verdicts, exit codes and original reports intact.

## Checks

Target Ubuntu runners first and keep Windows compatibility checks. Use an isolated Python environment. Install with `python -m pip install -e ".[dev,node]"`. Use `.venv/bin/python` on Linux or `.venv/Scripts/python.exe` on Windows once provisioned. Use Node 22 or 24 for the authored oracles.

1. Run focused tests for the changed behavior, including a counterexample. Then run `python -m pytest tests -q -rs` for changes to runtime code or the analysis contract.
2. Run `python -m scripts.evaluate_corpus --offline --output reports/<new-run-id> --min-coverage 0.70` for analysis changes. The output directory must be new. Report incorrect conclusions, abstentions, denominator and skipped cases separately.
3. Use the relevant DOM, Node oracle and distribution jobs in [.github/workflows/tests.yml](.github/workflows/tests.yml). For docs or configuration, verify links, syntax, referenced commands and `git diff --check`. Distinguish local checks from hosted CI.
4. Keep reports, private inputs, build outputs, credentials and downloaded databases out of commits. Inspect the final diff. A local change, a merged PR and a published version are distinct states.

Use short-lived `codex/<ticket>-<topic>` branches based on current `main` for new work unless the user selects another base. A push of a `v*` tag triggers the existing publication workflow. Never create a test tag to validate packaging. Project instructions do not grant permission to push, merge, publish or change external settings.
