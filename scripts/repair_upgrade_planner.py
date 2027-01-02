"""Read-only planning for a pinned, failed single Python dependency upgrade."""
import re

from scripts import repair_adaptation, repair_diagnosis, repair_keyword_rule
from scripts.protection_checks import _authenticated
from scripts.temporary_protection import _local, _read, _require


def _inputs(job, option):
    _require(job.keys() == {"project_id", "attempt_id", "root", "run", "revision", "upgraded"})
    ids = {k: job[k] for k in ("project_id", "attempt_id")}
    _require(all(re.fullmatch("[a-zA-Z0-9_-]{1,128}", v) for v in ids.values()))
    args = {k: v for k, v in job.items() if k not in ids}
    failure = _local(option["failure"])
    _require(all(not failure.resolve().is_relative_to(_local(job[k]).resolve()) for k in ("root", "run")))
    args.update(failure=_read(failure, 8192), **{k: option[k] for k in ("failure_sha256", "recipe", "rule_sha256")})
    if option["family"] == "keyword":
        args.update(ids)
        repair_keyword_rule._plan(**args)
    else:
        _require(option["family"] == "call")
        repair_adaptation._plan(args)
    return args


def diagnose(job, option):
    report = repair_diagnosis.diagnose(_local(job["run"]))
    view = dict(diagnosis=report["diagnosis"], scan_exit_code=report["scan_exit_code"],
                coverage="direct_only", transitive="unverified", risk="open", eligible=False)
    try:
        args = _inputs(job, option)
        identity = _authenticated((args["failure"], args["failure_sha256"]))
        _require(report["diagnosis"] == "after_failed")
        return dict(view, eligible=True, family=option["family"], purl=identity["purl"],
                    target_purl=identity["target_purl"])
    except Exception:
        return view


def _authorized(job, option):
    from scripts import repair_adaptation_selection as calls, repair_keyword_selection as keywords

    args = _inputs(job, option)
    catalog = _local(option["catalog"])
    _require(all(not catalog.resolve().is_relative_to(_local(job[k]).resolve()) for k in ("root", "run")))
    common = dict(catalog_sha256=option["catalog_sha256"], recipes=[option["recipe"]])
    if option["family"] == "call":
        failure = {k: v for k, v in args.items() if k not in ("recipe", "rule_sha256")}
        selected = calls._select(project_id=job["project_id"], attempt_id=job["attempt_id"],
                                 failure_inputs=failure, catalog=_read(catalog, 8192), **common)
        _require(selected == args)
    else:
        identity, *_ = keywords._select(**job, failure=option["failure"], failure_sha256=option["failure_sha256"],
                                        catalog=catalog, **common)
        _require(identity["rule_sha256"] == args["rule_sha256"])
    return args


def plan(job, options):
    _require(type(options) is list and len(options) <= 12)
    report = repair_diagnosis.diagnose(_local(job["run"]))
    result = dict(diagnosis=report["diagnosis"], scan_exit_code=report["scan_exit_code"],
                  risk="open", coverage="direct_only", transitive="unverified", choices=[], status="blocked")
    seen = set()
    for option in options:
        try:
            _authorized(job, option)
            entry = diagnose(job, option)
            _require(entry["eligible"])
            key = option["rule_sha256"]
            _require(key not in seen)
            seen.add(key)
            choice = {k: option[k] for k in ("family", "failure_sha256", "catalog_sha256", "rule_sha256")}
            result.update(purl=entry["purl"], target_purl=entry["target_purl"])
            result["choices"].append(choice)
        except Exception:
            return dict(result, choices=[], status="blocked")
    if result["choices"]:
        result["status"] = "eligible" if len(seen) == 1 else "owner_selection_required"
    return result


def _selected(job, options, selection):
    choice = _authenticated(selection)
    view = plan(job, options)
    for index, row in enumerate(view["choices"]):
        expected = dict(schema="depreach.upgrade-selection.v1", project_id=job["project_id"],
                        attempt_id=job["attempt_id"], revision=job["revision"], **row)
        if choice == expected:
            option = options[index]
            args = _authorized(job, option)
            if row["family"] == "keyword":
                args = dict(job, failure=option["failure"], failure_sha256=row["failure_sha256"],
                            catalog=option["catalog"], catalog_sha256=row["catalog_sha256"],
                            recipes=[option["recipe"]])
            return row, args
    raise ValueError("Owner selection withheld")


def select(job, options, selection):
    return _selected(job, options, selection)[0]


def _suite(job):
    from pathlib import Path

    root = _local(job["root"])
    tests = [p for p in root.iterdir() if (p.name.startswith("test_") or p.name.endswith("_test.py"))
             and p.suffix == ".py"]
    _require(1 <= len(tests) <= 128)
    return {Path(p.name): _read(p, 1 << 20) for p in tests}


def _verify(row, args, destination):
    from scripts import repair_keyword_preview

    folder = _local(destination)
    if row["family"] == "call":
        return repair_adaptation._verify(folder, args)
    return repair_keyword_preview.verify(args, folder)


def stage(job, options, selection, destination):
    from scripts import repair_keyword_preview

    import os
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from scripts.reach_entrypoints import _root
    from scripts.temporary_protection_demo import _publish

    row, args = _selected(job, options, selection)
    tests = _suite(job)
    target = _local(destination)
    parent = _root(target.parent)
    _require(not os.path.lexists(target))
    for key in ("root", "run"):
        _require(not parent.resolve().is_relative_to(_root(_local(job[key])).resolve()))
    with TemporaryDirectory(prefix=".upgrade-", dir=parent) as work:
        staged = Path(work) / "checked"
        if row["family"] == "call":
            repair_adaptation.export(destination=staged, **args)
        else:
            repair_keyword_preview.stage(args, staged)
        review = _verify(row, args, staged)
        candidate = staged / "candidate"
        _require(all(_read(candidate / name, 1 << 20) == raw for name, raw in tests.items()))
        _require(select(job, options, selection) == row)
        _publish(staged, target)
    return dict(status="staged", family=row["family"], adapted_sha256=review["adapted_sha256"],
                next_action="isolated_checks")
