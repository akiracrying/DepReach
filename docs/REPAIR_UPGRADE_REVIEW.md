# Offline Python upgrade review

## CI operator walkthrough

Use the provisioned tool checkout and immutable local artifacts from a trusted host. Keep rules, decisions, receipts and the upgraded requirements file outside the source and saved CI directories. The host must authenticate every expected digest and the authority behind it. Never take the expected pin from an untrusted artifact itself.

For a reproducible offline example, run the following command. The fixtures build two projects, simulate the failed upgrade from demo 1.2.0 to 1.3.0 and invoke the same command parsers used below.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_repair_upgrade_operator.py tests/test_repair_upgrade_cli.py
```

For host artifacts, set the shell variables below from the trusted job. Use the actual project and attempt IDs instead of the fixture values. This Bash example uses one approved call migration. For a keyword migration choose `keyword` and use its matching failure, rule and catalog.

```bash
plan=(--project-id sample --attempt-id trial-1 --root app --run failed-ci
      --revision "$REVISION" --upgraded evidence/upgraded.txt
      --option call evidence/failure.json "$FAILURE" evidence/rule.json "$RULE"
      evidence/catalog.json "$CATALOG")
python -B -m scripts.repair_upgrade_cli "${plan[@]}"
```

Expect `after_failed` and an eligible migration. For a blocked example omit the entire option group. The command exits 2 and asks for evidence. Restore the authorized catalog before continuing. For competing choices have the owner examine the exact options and record one selection. Only on a trusted local display, inspect both changes.

```bash
python -B -m scripts.repair_upgrade_cli "${plan[@]}" --show-diff evidence/choice.json "$CHOICE"
```

Have the host stage the selected change in a fresh external directory called `staged`. Keep the original unchanged. Obtain isolated results for the same suite and the independent regression before and after adaptation. Rescan the staged candidate offline. Place original_suite.json, original_regression.json, adapted_suite.json, adapted_regression.json and receipt.json beside host.json in `host`. Authenticate the latest manifest independently.

```bash
python -B -m scripts.repair_upgrade_operator --selection evidence/choice.json \
  --selection-sha256 "$CHOICE" --destination staged --report fresh-ci \
  --advisories evidence/osv.json --releases evidence/releases.json \
  --evidence-dir host --host-sha256 "$HOST" -- "${plan[@]}"
```

A successful replay reports `suite=passed`, `regression=passed` and `rescan=verified` in JSON. A missing result or changed candidate withholds JSON and exits 2. Obtain fresh evidence before continuing.

Even a successful example can report `installed=unavailable` and `transitive=unverified`. Check the resolved deployment inventory and indirect dependencies independently. The draft still says “Risk remains open.” Generating it cannot close a vulnerability or approve a merge.

## Evidence and selection

`scripts.repair_upgrade_planner.diagnose(job, option)` checks the saved CI comparison, independently pinned failure, source, recipe and exact proposed requirements edit. Only a passing baseline followed by a failed upgrade can qualify for call or keyword migration review. The scanner exit code remains separate. Coverage is direct only. Transitive exposure remains unverified and risk stays open.

Supply one separately authorized single-rule catalog per option, up to 12. Each host pin binds the exact external bytes. The catalogs bind project, attempt, failure and rule. Missing, denied, duplicate or malformed entries block the plan. Multiple valid choices require explicit owner selection.

Run `python -B -m scripts.repair_upgrade_cli --help` for the offline command. Repeat `--option` with family (`call` or `keyword`) followed by the failure, rule and catalog paths, each immediately followed by its trusted SHA-256. Exit 2 indicates unavailable or blocked review. The stored scanner exit code is unchanged.

The trusted host authenticates the owner's choice independently. Supply exact JSON bytes and their external SHA-256 as a pair. The selection has schema `depreach.upgrade-selection.v1`, project_id, attempt_id, revision, family, failure_sha256, catalog_sha256 and rule_sha256. A model suggestion has no authority.

`stage(job, options, selection, destination)` requires a fresh external directory name and a retained top-level Python test suite. It verifies the staged candidate and exact dependency edit. Use isolated host checks before review. No tests run inside the planner.

Only use `--show-diff SELECTION PIN` with local permission to display source. This rechecks the owner selection and prints the requirements and Python changes together.

## Checks and handoff

`repair_upgrade_review.compare` accepts the same job, options and selection with the family-specific check arguments excluding inputs. It reconstructs the approved inputs and checks four independent suite and regression receipts. Successful checks leave the fresh rescan and approval pending.

Pass the latest independently authenticated rescan arguments to `handoff`. A stale UTC scan, wrong family or failed replay withholds the handoff. Coverage stays limited to declared pins. The operator must independently verify transitive dependencies and approve any merge.

The operator command `python -B -m scripts.repair_upgrade_operator --help` lists the external handoff paths. Put the planner flags after a literal `--`. The external evidence directory contains host.json and the four named result files plus receipt.json. The authenticated host manifest pins those records and supplies the expected build, environment, suite, attempt and scan identities. Standard output contains a minimal JSON summary only on success.

`draft(**inputs)` replays the full handoff before rendering a local English description of at most 1,200 characters. It has no publication, merge, acceptance or closure operation.

`changes(allow_local=True, **inputs)` requires explicit local permission. It rechecks both snapshots and retained tests before listing changed file roles and outstanding review items. It does not expose file contents.

## Blocked attempts and retries

One host-authorized retry can be compared with a separately staged failed adaptation. The host supplies a pinned `depreach.upgrade-failed.v1` outcome with project_id, attempt_id, selection_sha256, candidate_sha256 and status `failed`. Both attempts must share the failed dependency upgrade and original bytes. Require distinct attempt IDs, candidates and fresh isolated checks. No retries run automatically.

Run `python -B -m pytest -p no:cacheprovider -q tests/test_repair_upgrade_operator.py` for two disposable projects and one conflicting pair. The runner, owner and host evidence are simulated. The tests prohibit provider calls and project execution. They compare original project bytes before and after the commands.

`guidance(reason, retries_used)` uses a trusted host classification and a count of zero or one. Repair source, approval or evidence gaps before another assessment. A failing test requires host review. An exhausted retry requires manual review.

`blocked(job, option, record)` requires the host's independently authenticated blocker for the project, attempt, revision, family, original failure and CI summary. Only a fixed reason, next action, remaining budget, family, open risk and short evidence fingerprint are returned.
