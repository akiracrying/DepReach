# Review an npm finding offline

Keep the original CI exit code for the release gate. This read-only command
does not apply fixes, run packages or authorize a release.

For an ordinary scan, use a checkout with package-lock.json and a trusted local
advisory snapshot. Keep the complete output directory, including summary.json,
findings.json and each project's sbom.json, findings.json, plan.json and
open-risks.json. Obtain the lowercase SHA-256 of summary.json independently
from the trusted scan job. Set SUMMARY_SHA to that value before inspecting
the downloaded report. A hash computed only from the download cannot establish
its provenance.

```sh
depreach ci checkout --offline --advisories db.json --fail-on never -o report
python -m scripts.npm_finding_review report --summary-sha256 "$SUMMARY_SHA"
python -m scripts.npm_finding_review report --summary-sha256 "$SUMMARY_SHA" --project 1 --installation node_modules/wrapper/node_modules/demo --json
python -m scripts.npm_finding_review report --summary-sha256 "$SUMMARY_SHA" --project 1 --parent node_modules/wrapper
```

The example uses a reporting-only threshold for synthetic data. Retain your
normal policy in production. Project 1 corresponds to project-0001. Choose
the installation path from the finding's npm-instance reference without
the prefix. Use exact paths from that project's SBOM. The default counts
affected copies and distinct published identifiers across npm projects.
Aliases of one matched source record do not multiply that count.

In the [authored fixture](../tests/test_npm_finding_review.py), demo 1.0.0 is
direct and wrapper 2.0.0 depends on a nested demo 1.1.0. Both match TEST-1
and TEST-2. Expect two copies and two identifiers. The nested parent is one
edge away. A hoisted copy shared by the root and a package has role both.
An installation without an observed root route remains unresolved.

The planner sees 1.2.0 and 1.3.0 as different fix suggestions for each
installed version and returns conflicting_versions. A second installed
version alone does not trigger this. A separate upstream_assessment conflict
can occur when a reviewed no-fix assessment contradicts a candidate.
Never pick the largest suggestion automatically. If only the nested copy
remains affected, review all listed top-level parents and their constraints,
regenerate the lock in isolation, test and rescan all copies. A child
candidate says nothing about a compatible parent release.

Treat incomplete inventory, missing platform or Node constraints and advisory
lookup gaps separately. Parent distances use recorded SBOM edges with a
100,000-unit traversal budget per project. Incomplete paths can omit parents.
Inventory-only call evidence is unsupported. To review a static path, supply
the entry file, trusted archives and reviewed targets described in
[NPM.md](NPM.md). Runtime execution remains unproven.

Inspection exits 0 for a verified report or parent review, 2 for invalid
arguments and 4 for unavailable evidence, missing selection or an oversized
selection (65,536 characters of encoded JSON). Inspect a single installation
to narrow a large parent selection.

Replay the commands with temporary authored inputs from the development checkout.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_npm_finding_review.py
```

Matrix v1 covers aliases, repeated versions, a missing edge, a disconnected
copy and a conflicting upstream assessment. Five cases, zero wrong conclusions
and zero skips. This measures the fixture set only.
