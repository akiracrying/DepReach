"""Check a local GitLab SCA setup without changing files or contacting GitLab."""
import argparse
import json
import sys
from pathlib import Path

from scripts import gitlab_preflight as check


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("Invalid arguments")


def assess(report, args):
    if not report["parent"]:
        return "setup_required", "Preview a standalone scan with depreach init."
    if report["effective"] == "missing_local":
        return "setup_required", "Generate the local include with depreach init."
    if report["effective"] == "missing_include":
        return "setup_required", "Review the parent and add one unconditional local include."
    if report["effective"] not in {"standalone", "split"}:
        return "unverified", "Compare the job with a fresh preview and check parent overrides."
    if report["gate"] not in {"mandatory", "not_requested"}:
        return "gate_unverified", "Require depreach-sca in the publish job needs and use on_success."
    if report["regular_stage"] != "present":
        return "unverified", "Check for an unconditional job in a declared regular stage."
    if "unverified" in report["contexts"].values():
        return "unverified", "Review the parent workflow rules."
    if report["gate"] == "mandatory" and ((not args.include_tags and not report["default_branch_only"])
                                          or args.fail_on == "never"):
        return "gate_unverified", "Enable tag scans and select a blocking threshold for releases."
    return "local_match", "Validate the merged pipeline and runner in GitLab."


def run(root, args, publish=None):
    if publish is not None and not check._name(publish):
        raise ValueError
    report = check.inspect(root, args, publish=publish)
    status, action = assess(report, args)
    return dict(report, schema_version=1, status=status, action=action)


def emit(result, machine=False):
    if machine:
        print(json.dumps(result, sort_keys=True))
        return 0 if result["status"] == "local_match" else 3
    print("GitLab preflight", result["status"])
    print("Configuration", result["effective"], "| Regular stage", result["regular_stage"])
    print("Publish dependency", result["gate"], "| Hosted pipeline unverified")
    if result["default_branch_only"]:
        print("Publish scope limited to the default branch.")
    print("Tag push", result["contexts"]["tag_push"], "| Web on tag", result["contexts"]["web_on_tag"])
    if "comparison" in result:
        print("Previous dependency", result["comparison"]["previous_gate"])
        print("A scan artifact cannot prove a publication was blocked.")
    print(result["action"])
    if result["include_example"]:
        print(result["include_example"])
    if result["needs_example"]:
        print("Review this needs block inside the selected publish job.")
        print(result["needs_example"])
    return 0 if result["status"] == "local_match" else 3


def _failure(machine, code, status, message):
    if machine:
        print(json.dumps(dict(schema_version=1, status=status, hosted="unverified", action=message), sort_keys=True))
    else:
        print(message)
    return code


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    machine = "--json" in argv
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("root", type=Path)
    parser.add_argument("--image", required=True)
    parser.add_argument("--publish-job")
    parser.add_argument("--compare", type=Path, metavar="BASE_CHECKOUT")
    parser.add_argument("--include-tags", action="store_true")
    parser.add_argument("--fail-on", choices=("critical", "high", "any", "never"), default="critical")
    parser.add_argument("--source", choices=("osv", "vdb"), default="vdb")
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument("--application-calls", action="store_true")
    parser.add_argument("--ai-preview", action="store_true")
    try:
        flags = [value.split("=", 1)[0] for value in argv if value.startswith("--")]
        if len(set(flags)) != len(flags) or "--" in flags or (machine and ("--help" in argv or "-h" in argv)):
            raise ValueError
        args = vars(parser.parse_args(argv))
        args.pop("json")
        if args["publish_job"] is not None and not check._name(args["publish_job"]):
            raise ValueError
        root, publish = args.pop("root"), args.pop("publish_job")
        base = args.pop("compare")
        if base is not None and not publish:
            raise ValueError
        profile = check.profile(**args)
    except ValueError:
        return _failure(machine, 2, "invalid_arguments", "Invalid GitLab preflight arguments. See --help.")
    try:
        current = run(root, profile, publish)
        if base is not None:
            previous = run(base, profile, publish)
            current["comparison"] = dict(previous_gate=previous["gate"], previous_status=previous["status"],
                                         current_gate=current["gate"], publication_proven=False,
                                         lost_local_match=(previous["status"] == "local_match"
                                                           and current["status"] != "local_match"))
        return emit(current, machine)
    except (ValueError, OSError, RecursionError):
        return _failure(machine, 4, "unavailable", "Local GitLab configuration unavailable or unsafe.")


if __name__ == "__main__":
    raise SystemExit(main())
