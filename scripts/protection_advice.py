"""Opt-in advice on one verified byte-limit rule. No provider or checkout writes."""
import argparse
from hashlib import sha256
import sys

from scripts import protection_evidence as evidence
from scripts import temporary_protection as protection
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _choice(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= 64)
    reply = evidence._json(raw)
    _require(type(reply) is dict and reply.keys() == {"choice"}
             and reply["choice"] in ("limit_bytes", "abstain"))
    return reply["choice"]


def propose(root, *, source, rule_path, risk_report, risk_scope, advise):
    """Return candidate bytes for isolated tests, None on abstention, or raise on uncertainty.

    The host authenticates the selection, keeps the inputs immutable and
    supplies an explicit trusted callback returning a bounded JSON byte string.
    """
    return _propose(root, source, rule_path, risk_report, risk_scope, advise, None)


def _propose(root, source, rule_path, risk_report, risk_scope, advise, export):
    try:
        _require(callable(advise) and type(source) is str)
        root, rule_path, report, scope = map(_local, (root, rule_path, risk_report, risk_scope))
        selection = _read(scope, 8192)
        trusted = _read(rule_path, 8192)

        def checked():
            result = protection.preview(root, source, rule_path, "limit_bytes",
                                        risk_report=report, risk_scope=scope)
            _require(_read(scope, 8192) == selection and _read(rule_path, 8192) == trusted)
            return result

        before = checked()
        # This fixed projection is independent of every caller-controlled string.
        choice = _choice(advise({"fix_status": "no_fix_available", "input": "bytes",
                                 "choices": ["limit_bytes", "abstain"]}))
        if choice == "abstain":
            return None

        # Use the original local rule only. A second valid but different
        # report or selection cannot inherit advice from the first review.
        rule = protection._rule(trusted, source)
        original = _read(root / source, 16384)
        _require(sha256(original).hexdigest() == before["original_sha256"])
        candidate = protection._candidate(original.decode("utf-8"), rule).encode("utf-8")
        _require(sha256(candidate).hexdigest() == before["candidate_sha256"] and checked() == before)
        if export is not None:
            export(candidate, before, checked)
        return candidate
    except Exception:
        # Keep callback diagnostics and private input paths out of the result.
        pass
    raise ValueError("Protection advice withheld")


def _recorded(args):
    root, report = (_root(_local(p)) for p in (args.root, args.risk_report))
    decision = _local(args.decision)
    destination = _local(args.candidate_dir)
    parent = _root(destination.parent)
    raw = _read(decision, 64)
    for folder in (root, report):
        _require(not parent.resolve().is_relative_to(folder.resolve()))
        _require(not decision.resolve(strict=True).is_relative_to(folder.resolve()))

    def export(candidate, review, checked):
        def check_inputs():
            _require(checked() == review and _read(decision, 64) == raw)

        protection._export(root, destination, candidate, review, check_inputs)

    return _propose(root, args.source, args.rule, report, args.risk_scope, lambda _: raw, export)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root")
    for option in ("source", "rule", "risk-report", "risk-scope", "decision", "candidate-dir"):
        parser.add_argument("--" + option, action="append", required=True)
    args = parser.parse_args(argv)
    for name, values in vars(args).items():
        if name != "root":
            if len(values) != 1:
                parser.error("Supply each option exactly once")
            setattr(args, name, values[0])
    try:
        candidate = _recorded(args)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, RuntimeError, SyntaxError):
        print("Protection advice withheld.", file=sys.stderr)
        return 1
    if candidate is None:
        print("Recorded abstention. No candidate exported.")
        return 1
    print("Candidate exported for isolated testing only. Approval is still required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
