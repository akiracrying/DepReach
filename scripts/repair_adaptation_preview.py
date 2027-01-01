"""Inspect a single adaptation offline using trusted local paths and host pins."""
import argparse
import json
import sys

from scripts import repair_adaptation_handoff as review
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


_DIRS = ("root", "run", "destination", "report")
_FILES = ("recipe", "upgraded", "failure", "advisories", "releases", "receipt", *review._RESULTS)
_CHECKS = ("attempt_id", "environment_sha256", "suite_sha256", "tests", "original_build_sha256",
           "adapted_build_sha256")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid adaptation review arguments.\n")


def _inputs(options):
    dirs = {key: _root(_local(options[key])).resolve(strict=True) for key in _DIRS}
    files, seen = {}, set()
    for key in ("manifest", *_FILES):
        path = _local(options[key])
        resolved = path.resolve(strict=True)
        _require(resolved not in seen and all(not resolved.is_relative_to(base) for base in dirs.values()))
        seen.add(resolved)
        limit = {"recipe": 16384, "upgraded": 1 << 20, "releases": 8 << 20, "advisories": 8 << 20}.get(key, 8192)
        files[key] = _read(path, limit)
    manifest = _authenticated((files["manifest"], options["manifest_sha256"]))
    _require(manifest.keys() == {"revision", "run_id", "pins", *_CHECKS})
    pins = manifest["pins"]
    _require(type(pins) is dict and pins.keys() == set(_FILES))
    _require(all(_digest(files[key]) == pins[key] for key in _FILES))
    inputs = dict(root=dirs["root"], run=dirs["run"], recipe=options["recipe"], upgraded=options["upgraded"],
                  rule_sha256=pins["recipe"], revision=manifest["revision"],
                  failure=files["failure"], failure_sha256=pins["failure"])
    checks = dict(inputs=inputs, destination=dirs["destination"], **{key: manifest[key] for key in _CHECKS},
                  **{key: (files[key], pins[key]) for key in review._RESULTS})
    return dict(checks=checks, report=dirs["report"], advisories=options["advisories"],
                releases=options["releases"], run_id=manifest["run_id"], receipt=files["receipt"],
                receipt_sha256=pins["receipt"])


def main(argv=None):
    parser = _Parser(prog="python -m scripts.repair_adaptation_preview", description=__doc__, allow_abbrev=False)
    for key in (*_DIRS, *_FILES, "manifest", "manifest_sha256"):
        parser.add_argument("--" + key.replace("_", "-"), required=True, action="append")
    args = vars(parser.parse_args(argv))
    if any(len(values) != 1 for values in args.values()):
        parser.error("Repeated option")
    options = {key: values[0] for key, values in args.items()}
    try:
        inputs = _inputs(options)
        result = review.handoff(**inputs)
        _require(_inputs(options) == inputs)
    except Exception:
        print("Adaptation review withheld.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
