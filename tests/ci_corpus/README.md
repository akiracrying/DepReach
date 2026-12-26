# CI inventory and advisory evaluation

From a source checkout, run `python -m scripts.evaluate_ci --output reports/new-ci-evaluation`.
Choose a new directory for every run. The scanner receives only local synthetic
OSV records. Each project runs in its own temporary directory. No lockfiles,
package installs or application commands are needed to prepare the fixtures.

The 14 expected results were recorded before the first run. The fixtures cover
Python markers, ambiguous and incompatible uv records, missing pins, npm copies
with shared or different versions, missing edges, conflicting ranges, withdrawn
advisories and conflicting aliases. These cases measure regression behavior on
the specified inputs. They cannot estimate accuracy on real repositories.

## Files and scoring

* `projects.json` holds file contents by project. Lists are lines of text,
  objects are serialized as JSON. File names are drawn from a fixed allowlist.
* `advisories.json` is the frozen local OSV input.
* `expectations.json` lists each expected installed PURL, including duplicates.
  Findings are triples of PURL, primary advisory ID and aliases. Each path is
  either the ordered list of PURLs starting at a root dependency or the reason
  a path is unknown. Missing issue lists mean that no issues are expected.
* `summary.json` scores one observation per applicable project per category.
  Inventory, advisory and coverage expectations apply to all 14 projects.
  Paths and reachability apply to the 10 projects with expected findings.
  A missing copy fails the entire path comparison for that project.

For each category, the denominator is the sum of `correct`, `abstentions`,
`incorrect` and `skipped`. Expected unknown paths, disputed or incomplete OSV
evidence, and unsupported reachability count as abstentions. Unexpected
abstentions count as incorrect. Expected partial inventory coverage is checked
explicitly. A skipped project or any incorrect result fails the evaluation.
The per-project CI reports under `runs/` retain the underlying evidence.

Review changes to the input and expectations independently. Update the digest
assertion in `tests/test_evaluate_ci.py` only after reviewing a corpus revision.
