"""Read-only comparison and pending owner review for Python keyword migrations."""
from scripts import repair_keyword_checks as checks
from scripts.protection_checks import _digest


RESULTS = ("original_suite", "original_regression", "adapted_suite", "adapted_regression")


def owner_packet(**inputs):
    try:
        host, review = checks._replay(**inputs)
        return dict(schema="depreach.keyword-owner.v1", original_failure="after_failed",
                    change="python_keyword", sites=len(review["edits"]), original_risk="open",
                    approval="pending", merge="pending", next_action="owner_review",
                    transitive_closure="unproven", installed="unavailable" if host["installed_sha256"] is None
                    else "scoped_pins_attested", failure_sha256=review["failure_sha256"],
                    review_sha256=host["review_sha256"], receipt_sha256=_digest(inputs["receipt"]),
                    summary_sha256=host["summary_sha256"], adapted_sha256=host["snapshot_sha256"],
                    results_sha256={k: _digest(inputs["checks"][k][0]) for k in RESULTS})
    except Exception:
        pass
    raise ValueError("Keyword owner review withheld")


def _load(options):
    from scripts.protection_checks import _authenticated
    from scripts.reach_entrypoints import _root
    from scripts.temporary_protection import _local, _read, _require

    args = options.copy()
    folder = _root(_local(args.pop("evidence_dir")))
    paths = {k: _local(args.pop(k)) for k in ("destination", "report", "advisories", "releases")}
    for path in (args["root"], args["run"], paths["destination"], paths["report"]):
        base = _root(_local(path)).resolve()
        _require(not folder.resolve().is_relative_to(base) and not base.is_relative_to(folder.resolve()))
    host = _authenticated((_read(folder / "host.json", 8192), args.pop("host_sha256")))
    _require(host.keys() == {"attempt_id", "environment_sha256", "suite_sha256", "tests",
                             "original_build_sha256", "adapted_build_sha256", "run_id", "pins"})
    pins = host.pop("pins")
    keys = {*RESULTS, "receipt"}
    _require(type(pins) is dict and pins.keys() in (keys, keys | {"installed"}))
    records = {k: (_read(folder / (k + ".json"), 8192), pin) for k, pin in pins.items()}
    raw, pin = records.pop("receipt")
    installed = records.pop("installed", None)
    run_id = host.pop("run_id")
    return dict(checks=dict(inputs=args, destination=paths.pop("destination"), **host, **records),
                **paths, receipt=raw, receipt_sha256=pin, installed=installed, run_id=run_id)


def main(argv=None):
    import json
    import sys
    from scripts.temporary_protection import _require

    cli = checks.preview
    parser = cli.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("compare", "handoff"))
    cli.arguments(parser)
    for key in ("destination", "report", "advisories", "releases", "evidence-dir", "host-sha256"):
        parser.add_argument("--" + key, action="append", required=True)
    parsed = vars(parser.parse_args(argv))
    mode = parsed.pop("mode")
    args = cli.options(parser, parsed)
    try:
        inputs = _load(args)
        packet = owner_packet(**inputs)
        _require(_load(args) == inputs and owner_packet(**inputs) == packet)
        if mode == "compare":
            packet = dict(status="comparison_passed", **{k: packet[k] for k in (
                "original_failure", "approval", "original_risk", "transitive_closure", "installed", "next_action")})
    except Exception:
        print("Keyword review withheld.", file=sys.stderr)
        return 1
    print(json.dumps(packet, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
