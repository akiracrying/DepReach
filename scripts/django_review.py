"""Review conditional Django view paths without importing the URLconf."""

from pathlib import Path

from scripts import django_entries
from scripts.flask_review import emit, trace


def review(root, source, target):
    return trace(root, django_entries.discover(root, source), target)


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    return emit(review(args.root, args.source, args.target), "Django", args.json)


if __name__ == "__main__":
    raise SystemExit(main())
