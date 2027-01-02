"""Inspect a reviewed Python keyword migration offline."""
import argparse
from difflib import unified_diff
import json
import sys

from scripts import repair_keyword_selection as selection
from scripts.repair_adaptation_preview import _lines
from scripts import isolated_tests
from scripts.protection_checks import _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid keyword arguments.\n")


def arguments(parser):
    for name in ("root", "run", "revision", "upgraded", "project-id", "attempt-id", "failure", "failure-sha256",
                 "catalog", "catalog-sha256", "recipe"):
        parser.add_argument("--" + name, action="append", required=True)


def options(parser, args):
    recipes = args.pop("recipe")
    if len(recipes) > 12 or any(len(v) != 1 for v in args.values()):
        parser.error("Option count")
    return dict(recipes=recipes, **{k: v[0] for k, v in args.items()})


def _preview(inputs, diff):
    plan = selection._select(**inputs)
    _, rule, raw, updated, edits, changes = plan
    if diff:
        (_, before, after), = changes
        pairs = (("requirements.txt", before, after), (rule["file"], raw, updated))
        data = "".join(line for name, left, right in pairs
                       for line in unified_diff(_lines(left), _lines(right), "a/" + name, "b/" + name)).encode()
    else:
        data = (json.dumps(dict(status="preview", change="python_keyword", sites=len(edits),
                                risk="open", approval="pending"), sort_keys=True) + "\n").encode()
    _require(selection._select(**inputs) == plan)
    return data


def _serialize(review):
    return (json.dumps(review, sort_keys=True) + "\n").encode()


def _plan(inputs, output=None):
    identity, rule, raw, updated, edits, changes = selection._select(**inputs)
    root = _root(_local(inputs["root"]))
    snapshots, excluded, _ = isolated_tests._snapshots(
        root, changes + [(root / rule["file"], raw, updated)], (None, output), set())
    _require(not excluded and snapshots[0] == identity["baseline_sha256"])
    review = dict(schema="depreach.keyword-preview.v1", evidence=identity, edits=edits, file=rule["file"],
                  adapted_sha256=snapshots[1], wrapper_sha256=_digest(updated),
                  catalog_sha256=inputs["catalog_sha256"], failure_sha256=inputs["failure_sha256"])
    return review, raw, updated


def verify(inputs, destination):
    folder = _root(_local(destination))
    review, raw, updated = _plan(inputs)
    _require({p.name for p in folder.iterdir()} == {"candidate", "review.json"})
    _require(_read(folder / "review.json", 65536) == _serialize(review))
    candidate = _root(folder / "candidate")
    snapshots, excluded, _ = isolated_tests._snapshots(
        candidate, [(candidate / review["file"], updated, raw)], (None, None), set())
    _require(not excluded and snapshots == [review["adapted_sha256"], review["evidence"]["failed_sha256"]])
    return review


def stage(inputs, destination):
    import os
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from scripts.temporary_protection_demo import _publish

    try:
        target = _local(destination)
        parent = _root(target.parent)
        _require(not os.path.lexists(target))
        for key in ("root", "run"):
            _require(not parent.resolve().is_relative_to(_root(_local(inputs[key])).resolve()))
        with TemporaryDirectory(prefix=".keyword-", dir=parent) as work:
            folder = Path(work) / "export"
            folder.mkdir(mode=0o700)
            review, _, _ = _plan(inputs, folder / "candidate")
            with (folder / "review.json").open("xb") as stream:
                stream.write(_serialize(review))
            _require(verify(inputs, folder) == review)
            _publish(folder, target)
        return dict(status="staged", sites=len(review["edits"]), next_action="isolated_checks")
    except Exception:
        pass
    raise ValueError("Keyword staging withheld")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    arguments(parser)
    parser.add_argument("--show-diff", action="count", default=0)
    parser.add_argument("--destination", action="append", default=[])
    args = vars(parser.parse_args(argv))
    destination = args.pop("destination")
    diff = args.pop("show_diff")
    if diff + len(destination) > 1:
        parser.error("Repeated option")
    inputs = options(parser, args)
    try:
        if destination:
            data = (json.dumps(stage(inputs, destination[0]), sort_keys=True) + "\n").encode()
        else:
            data = _preview(inputs, diff)
    except Exception:
        print("Keyword preview withheld.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
