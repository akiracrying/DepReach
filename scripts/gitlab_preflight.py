"""Bounded local checks for a GitLab configuration. Never run or expand a pipeline."""
from pathlib import Path
import re
import stat

import yaml

from scripts import ci_setup
from scripts.discovery import check_path, declaration_bytes

LIMIT = 256 * 1024


def _read(path):
    if not ci_setup._existing(path):
        return None
    data = declaration_bytes(path, LIMIT)
    return data.decode("utf-8")


def _parse(text):
    if text is None:
        return {}
    try:
        depth = 0
        for index, event in enumerate(yaml.parse(text, Loader=yaml.SafeLoader)):
            if (index >= 4096 or getattr(event, "anchor", None) is not None
                    or getattr(event, "tag", None) is not None):
                return None
            if isinstance(event, yaml.events.CollectionStartEvent):
                depth += 1
            if isinstance(event, yaml.events.CollectionEndEvent):
                depth -= 1
            if depth > 16:
                return None
        node = yaml.compose(text, Loader=yaml.SafeLoader)

        def convert(value):
            if isinstance(value, yaml.MappingNode):
                mapping = {}
                for key, child in value.value:
                    name = convert(key)
                    if type(name) is not str or name in mapping or name == "<<":
                        raise ValueError
                    mapping[name] = convert(child)
                return mapping
            if isinstance(value, yaml.SequenceNode):
                return [convert(child) for child in value.value]
            if value.tag == "tag:yaml.org,2002:str":
                return value.value
            if value.tag == "tag:yaml.org,2002:bool" and value.value in {"true", "false"}:
                return value.value == "true"
            raise ValueError

        return convert(node) if isinstance(node, yaml.MappingNode) else None
    except (yaml.YAMLError, ValueError, RecursionError):
        return None


def _include(config):
    if config is None:
        return "unverified"
    if "include" not in config:
        return "absent"
    value = config["include"]
    entries = value if isinstance(value, list) else [value]
    if len(entries) == 1 and entries[0] in ({"local": ci_setup._INCLUDE}, {"local": "/" + ci_setup._INCLUDE}):
        return "direct"
    return "unverified"


def profile(image, *, include_tags=False, source="vdb", fail_on="critical", require_complete=False,
            application_calls=False, ai_preview=False):
    from argparse import Namespace

    if (not ci_setup._image(image) or len(set(image.split("@sha256:")[-1])) < 2
            or source not in {"osv", "vdb"} or fail_on not in {"never", "any", "high", "critical"}):
        raise ValueError("Invalid GitLab profile")
    return Namespace(image=image, platform="gitlab", sca=True, include_tags=include_tags,
                     source=source, fail_on=fail_on, require_complete=require_complete,
                     application_calls=application_calls, ai_preview=ai_preview, ai_review=False,
                     fetch_kev=False, fetch_epss=False, fail_on_kev=False, risk_max_age_days=None,
                     python_version=None)


def canonical(args, included):
    from scripts.gitlab_sca import generate

    workflow = generate(args, included, ci_setup._scan_inputs(args))
    return yaml.dump(workflow, Dumper=ci_setup._WorkflowDumper, sort_keys=False, width=160)


def _match(text, args, included):
    if text is None:
        return "missing"
    if args is None:
        return "unverified"
    expected = canonical(args, included)
    if expected == text:
        return "exact"
    parsed = _parse(text)
    if parsed is None or parsed == _parse(expected):
        return "unverified"
    return "drift"


def _effective(config, include, standalone, job):
    if standalone == "exact":
        return "standalone"
    if config is None:
        return "unverified"
    if include == "unverified":
        return "include_unverified"
    if "depreach-sca" in config:
        return "conflicting_job" if include == "direct" else "standalone_unverified"
    if include == "absent":
        return "missing_include"
    if job == "missing":
        return "missing_local"
    if job != "exact":
        return "local_unverified"
    if any(key in config for key in ("default", "variables", "image", "before_script", "after_script", "spec")):
        return "unsupported_override"
    return "split"


def _name(value):
    return (type(value) is str and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}", value)
            and value not in {"include", "stages", "workflow", "variables", "default", "image", "services",
                              "before_script", "after_script", "cache", "spec", "true", "false", "null"})


def _needs(job):
    needs = job.get("needs", [])
    if type(needs) is not list or len(needs) > 50:
        return None
    result = {}
    for entry in needs:
        if type(entry) is str:
            entry = {"job": entry}
        if (type(entry) is not dict or set(entry) - {"job", "optional", "artifacts"}
                or not _name(entry.get("job")) or entry["job"] in result
                or any(type(entry[k]) is not bool for k in entry if k != "job")):
            return None
        result[entry["job"]] = entry
    return result


def _script(job):
    if type(job) is not dict:
        return False
    value = job.get("script")
    lines = value if type(value) is list else [value]
    return bool(lines) and all(type(line) is str and line.strip() for line in lines)


def _stages(config):
    stages = config.get("stages", ["build", "test", "deploy"])
    if (type(stages) is not list or not stages or not all(_name(name) for name in stages)
            or len(set(stages)) != len(stages)):
        return None
    return stages


_DEFAULT_RULES = [{"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}]
_VERIFY_RULES = [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'}, {"if": '$CI_PIPELINE_SOURCE == "web"'}]


def _simple_rules(job):
    return "rules" not in job or job["rules"] in (_DEFAULT_RULES, _VERIFY_RULES)


def _upstream(config, name):
    """Check a bounded needs graph without evaluating user-defined rules."""
    stages = _stages(config)
    visiting, done = set(), set()
    budget = 256

    def visit(key, depth):
        nonlocal budget
        budget -= 1
        if key in visiting or depth > 16 or budget < 0:
            return False
        if key in done or key == "depreach-sca":
            return True
        job = config.get(key)
        if (not _script(job) or set(job) - {"script", "stage", "needs", "allow_failure", "when", "rules"}
                or job.get("when", "on_success") != "on_success" or job.get("allow_failure", False) is not False
                or ("rules" in job and (depth or not _simple_rules(job)))):
            return False
        stage = job.get("stage", "test")
        needs = _needs(job)
        if stage not in stages or needs is None:
            return False
        visiting.add(key)
        for other in needs:
            if not visit(other, depth + 1):
                return False
            if other != "depreach-sca" and stages.index(config[other].get("stage", "test")) > stages.index(stage):
                return False
        visiting.remove(key)
        done.add(key)
        return True

    return bool(stages) and visit(name, 0)


def _regular(config, effective, *, include_tags=True):
    if effective == "standalone":
        return "present"
    if effective != "split" or "workflow" in config:
        return "unverified"
    stages = _stages(config)
    if not stages:
        return "unsupported_stage"
    status = "missing"
    branch = verify = False
    for name, job in config.items():
        if name in {"include", "stages"} or name.startswith("."):
            continue
        if not _name(name) or not _script(job):
            return "unverified"
        stage = job.get("stage", "test")
        if stage in (".pre", ".post"):
            continue
        if stage not in stages:
            return "unsupported_stage"
        if job.get("rules") == [{"when": "never"}] or job.get("when") == "never":
            if status == "missing":
                status = "skipped"
            continue
        if (not _simple_rules(job) or set(job) - {"stage", "script", "needs", "allow_failure", "when", "rules"}
                or job.get("when", "on_success") != "on_success" or _needs(job) is None):
            return "unverified"
        if "needs" in job and not _upstream(config, name):
            return "unverified"
        # A conditional job alone can leave the scan as the only .pre job.
        branch |= job.get("rules") == _DEFAULT_RULES
        verify |= job.get("rules") == _VERIFY_RULES
        if "rules" not in job or (branch and verify and not include_tags):
            status = "present"
        elif status != "present":
            status = "unverified"
    return status


def _gate(config, effective, publish):
    if publish is None:
        return "not_requested"
    if (not _name(publish) or publish == "depreach-sca" or effective != "split"
            or "workflow" in config):
        return "unverified"
    if publish not in config:
        return "missing_publish"
    job = config[publish]
    if (not _script(job) or set(job) - {"script", "stage", "needs", "allow_failure", "when", "rules"}
            or ("rules" in job and job["rules"] != _DEFAULT_RULES)):
        return "unverified"
    if job.get("stage", "test") not in (_stages(config) or []):
        return "unverified"
    if job.get("allow_failure", False) is not False:
        return "allow_failure"
    if job.get("when", "on_success") != "on_success":
        return "bypassable"
    needs = _needs(job)
    if needs is None or not _upstream(config, publish):
        return "unverified"
    if "depreach-sca" not in needs:
        return "missing_need"
    return "optional" if needs["depreach-sca"].get("optional") else "mandatory"


def _contexts(config, effective, args):
    contexts = ("default_branch", "tag_push", "web", "web_on_tag", "merge_request")
    if effective not in {"standalone", "split"} or "workflow" in config:
        return dict.fromkeys(contexts, "unverified")
    result = dict.fromkeys(contexts, "covered")
    if not args.include_tags:
        result["tag_push"] = "not_covered"
    return result


def _suggest_include(config, effective, job):
    if (effective != "missing_include" or job != "exact" or "workflow" in config
            or _regular(config, "split") != "present"):
        return None
    if any(key != "stages" and (not _name(key) or not _script(value) or "needs" in value)
           for key, value in config.items()):
        return None
    return "include:\n  - local: depreach.gitlab-ci.yml"


def _suggest_needs(config, publish, gate, regular):
    if gate not in {"missing_need", "optional"} or regular != "present":
        return None
    needs = _needs(config[publish])
    if len(needs) >= 50 and "depreach-sca" not in needs:
        return None
    for name in needs:
        if name != "depreach-sca" and ("needs" in config[name] or "rules" in config[name]):
            return None
    scan = dict(needs.get("depreach-sca", {"job": "depreach-sca"}))
    scan.pop("optional", None)
    needs["depreach-sca"] = scan
    return yaml.safe_dump({"needs": list(needs.values())}, sort_keys=False).strip()


def local_files(root, config):
    """Only flat, non-overlapping local job fragments are visible here."""
    if not config or not isinstance(config.get("include"), list):
        return {}
    entries = config["include"]
    if not 1 <= len(entries) <= 8:
        return None
    files, names = {}, set(config)
    paths = set()
    for entry in entries:
        if type(entry) is not dict or set(entry) != {"local"} or type(entry["local"]) is not str:
            return None
        name = entry["local"].removeprefix("/")
        if (not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}\.yml", name) or name in paths
                or name.split(".")[0] in {"con", "aux", "nul", "prn"}
                or re.fullmatch(r"(com|lpt)[0-9]", name.split(".")[0])):
            return None
        paths.add(name)
        if name == ci_setup._INCLUDE:
            continue
        text = _read(root / name)
        jobs = _parse(text)
        if not jobs:
            return None
        for key, job in jobs.items():
            if (not _name(key) or key in names or key == "depreach-sca" or not _script(job)
                    or set(job) - {"stage", "script"} or job.get("stage", "test") not in (_stages(config) or [])):
                return None
            names.add(key)
        files[name] = text
    return files


def inspect(root, args=None, *, publish=None):
    root = Path(root).absolute()
    check_path(root)
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("Invalid project")
    parent = _read(root / ci_setup._GITLAB)
    local = _read(root / ci_setup._INCLUDE)
    layout = "existing"
    if parent is None:
        layout = "no_parent" if local is None else "orphan_include"
    elif local is None and parent.startswith("depreach-sca:\n"):
        layout = "standalone_candidate"
    elif local is None:
        layout = "parent_only"
    config = _parse(parent)
    include = _include(config)
    fragments = local_files(root, config)
    if fragments:
        include = "direct" if any(item["local"].removeprefix("/") == ci_setup._INCLUDE
                                  for item in config["include"]) else "absent"
    standalone, job = _match(parent, args, False), _match(local, args, True)
    effective = _effective(config, include, standalone, job)
    gate = _gate(config, effective, publish)
    regular = _regular(config, effective, include_tags=getattr(args, "include_tags", True))
    contexts = _contexts(config, effective if regular == "present" else "unverified", args)
    branch_only = gate == "mandatory" and config[publish].get("rules") == _DEFAULT_RULES
    return dict(default_branch_only=branch_only, needs_example=_suggest_needs(config, publish, gate, regular),
                include_example=None if fragments else _suggest_include(config, effective, job),
                regular_stage=regular, gate=gate, contexts=contexts,
                include=include, layout=layout, parent=parent is not None, local=local is not None,
                standalone=standalone, job=job, effective=effective, hosted="unverified")
