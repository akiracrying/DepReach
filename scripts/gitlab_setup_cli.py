"""Preview a local GitLab SCA setup or stage it outside the checkout for review."""
import json
from pathlib import Path
import sys

from scripts import gitlab_setup_plan as setup
from scripts.gitlab_preflight import _name, profile
from scripts.gitlab_preflight_cli import Parser, _failure


def emit(data, machine=False):
    steps = {
        "unsupported": "Review unsupported configuration manually.",
        "manual": "Review the indicated prerequisite before planning again.",
        "unchanged": "Check the merged pipeline in GitLab.",
        "pending_review": "Review the staged files before integration." if "after" in data
                          else "Inspect with --show-diff or stage with --stage NEW_DIRECTORY.",
    }
    message = steps[data["status"]]
    if "upgrade_image" in data["actions"]:
        message = "Inspect the image-only preview with --show-diff."
    if machine:
        print(json.dumps(dict(data, next_step=message), sort_keys=True))
    else:
        print("GitLab setup", data["status"], "| Hosted pipeline unverified")
        print(", ".join(data["actions"]))
        if "diff" in data:
            print(json.dumps(data["diff"], sort_keys=True))
        print(message)
    return 3 if data["status"] in {"unsupported", "manual"} else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    machine = "--json" in argv
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path)
    parser.add_argument("--from-image", help="Preview a canonical image-only upgrade")
    parser.add_argument("--image", required=True)
    parser.add_argument("--profile", choices=("scan", "release"), required=True)
    parser.add_argument("--publish-job")
    parser.add_argument("--include-tags", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--show-diff", action="store_true")
    parser.add_argument("--stage", type=Path, metavar="NEW_DIRECTORY")
    try:
        flags = [value.split("=", 1)[0] for value in argv if value.startswith("--")]
        if len(set(flags)) != len(flags) or "--" in flags or (machine and ("--help" in argv or "-h" in argv)):
            raise ValueError
        args = parser.parse_args(argv)
        if args.from_image is not None and (not args.from_image or args.stage):
            raise ValueError
        release = args.profile == "release"
        if release != (args.publish_job is not None) or (release and not _name(args.publish_job)):
            raise ValueError
        requested = profile(args.image, include_tags=release or args.include_tags)
    except ValueError:
        return _failure(machine, 2, "invalid_arguments", "Invalid setup arguments. See --help.")
    try:
        if args.from_image:
            candidate = setup.upgrade(args.root, requested, args.from_image, publish=args.publish_job)
        else:
            candidate = setup.plan(args.root, requested, publish=args.publish_job)
        data = setup.preview(candidate, show_diff=args.show_diff)
        if args.stage and candidate.proposed:
            data.update(setup.stage(candidate, args.stage))
        return emit(data, machine)
    except (OSError, ValueError, RecursionError, RuntimeError):
        return _failure(machine, 4, "unavailable", "Check input files, profile and fresh external destination.")


if __name__ == "__main__":
    raise SystemExit(main())
