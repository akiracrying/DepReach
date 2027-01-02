# Offline temporary protection proposal

Call `scripts.protection_proposal.preview` with the root, source, rule_path, risk_report and risk_scope from the saved offline protection workflow. Supply the independently approved scope_sha256, original_sha256, advisory and component_ref. The scope pins the report, project, manifest, package and rule. Keep inputs immutable. Unknown fix status or a different installation blocks the request. The default local view omits source and grants no permission.

Set `include_source=True` only for local inspection of the reviewed wrapper. The whole wrapper must fit in 2,048 bytes. No other module is included.

Inspect `prompt` locally. Its fixed policy and regression expectations stay separate from the optional wrapper data. It has no provider callback.

Supply `recorded` to `suggest` as at most 64 JSON bytes. Only `{"choice":"limit_bytes"}` or `{"choice":"abstain"}` is supported. A choice cannot set a threshold, test or patch.

`candidate` returns the two exact SHA-256 digests. Set `include_diff=True` to see the in-memory unified diff, which includes source context. Abstention produces no candidate.

`regression` describes the host rule boundary. At the limit the wrapper forwards once. One byte above it, the wrapper must return None without calling the dependency. The original must reproduce the oversize forwarding failure.

`approval_request` binds the selected scope, recorded response, original, candidate and regression specification. The host must authenticate a wrapper owner and a separate regression reviewer. Neither decision approves deployment. Structured fingerprints use sorted compact JSON encoded as UTF-8.

`stage` requires a new destination under a private disposable parent outside both checkout and report. Pass owner and reviewer as separate (JSON bytes, trusted SHA-256) pairs with role, distinct canonical actor IDs, request_sha256 and decision `approve_stage`. The host authenticates the principals and pins. Only candidate.py and review.json are published locally. Keep both private.

`checked` accepts the isolated runner arguments for `protection_review.owner_packet` in results, excluding the five source selection fields. The runner must pin the canonical regression specification. Both normal suites must pass without skips. The four authenticated results must show the expected regression failure before and pass after.

`follow_up` matches the checked owner packet against independent host evidence before invoking the existing protection and cleanup controls. Staging consent cannot substitute for application or removal approval. Risk stays open.

Run `python -B -m scripts.protection_proposal FOLDER SCOPE_SHA256 ORIGINAL_SHA256 ADVISORY COMPONENT_REF` from the checkout. FOLDER contains app/web/audio.py, rule.json, scope.json and report/ from the authored two-service fixture. Use independent operator pins. Exit 0 means preview available. Exit 1 means withheld. Neither changes the saved scanner exit.

A positive release snapshot only identifies an upgrade candidate. Follow the single next_check returned by the existing controls. Retain the regression through application verification, upgrade and rescan of every copy, inverse checks and separate removal review.

The authored replay compares the exact diff and both fingerprints with the deterministic rule. The recorded selector duplicates this rule or abstains. It contributes no independent edit, test, approval or risk reduction. The isolated evidence is replayed against a separately staged copy.

The replay counts one supported choice, one abstention, two required staging reviews and one pending owner review. The valid and invalid previews exit 0 and 1 while the saved scanner failure remains 1. These fixture counts do not measure live model utility.

## Reproduce the local walkthrough

Use the development environment from the repository root. Each test builds its own temporary synthetic inputs.

```sh
python -B -m pytest -p no:cacheprovider -q -s tests/test_protection_proposal.py -k test_replay
python -B -m pytest -p no:cacheprovider -q -rs tests/test_protection_proposal.py tests/test_protection_followup.py
```

1. Read the saved no-fix result for the web installation. Check the operator pins and preview the metadata. The module command above is exercised by test_command.
2. Compare the recorded choice with the deterministic rule. Review the diff locally and check the boundary at 4,096 and 4,097 bytes.
3. Inspect the two simulated staging decisions. The replay writes a fresh private fixture export and compares the four results against it. Only authored test doubles run. Host identity, isolation, environment and receipt authentication are simulated.
4. Leave the owner request pending. The release control checks a later synthetic advisory. A separate cleanup fixture simulates owner consent, installation verification and upgrade evidence. Require every installation to be accounted for and the inverse change to pass independent checks before requesting removal approval.

No model calls, remote services, live installation, removal or deployment occur. An open finding remains open during the exercise.
