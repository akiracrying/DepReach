"""Plan a narrow, local GitLab SCA configuration without changing a checkout."""
from dataclasses import dataclass, field
from pathlib import Path

from scripts import gitlab_preflight as check
from scripts.ci_setup import _GITLAB as PARENT, _INCLUDE as LOCAL


@dataclass(frozen=True)
class Plan:
    status: str
    actions: tuple
    root: Path = field(repr=False)
    original: dict = field(repr=False)
    proposed: dict = field(repr=False)
    contexts: dict
    profile: object = field(repr=False)
    publish: str | None = field(repr=False)

    def summary(self):
        return dict(schema_version=1, status=self.status, actions=list(self.actions),
                    scan_contexts=dict(self.contexts), hosted="unverified", review_required=True)


def _snapshot(root):
    files = {name: check._read(root / name) for name in (PARENT, LOCAL)}
    fragments = check.local_files(root, check._parse(files[PARENT]))
    if fragments:
        files.update(fragments)
    return files


def _simple(config):
    if not config:
        return False
    for name, value in config.items():
        if name in {"stages", "include"}:
            continue
        if (not check._name(name) or not check._script(value)
                or set(value) - {"script", "stage", "needs", "when", "allow_failure"}
                or value.get("when", "on_success") != "on_success"
                or value.get("allow_failure", False) is not False):
            return False
    return True


def _newline(text):
    if "\r" in text:
        if "\r" in text.replace("\r\n", "") or "\n" in text.replace("\r\n", ""):
            raise ValueError("Mixed line endings")
        return "\r\n"
    return "\n"


def _validated(text, expected):
    if len(text.encode()) > check.LIMIT or check._parse(text) != expected:
        raise ValueError("Unsupported YAML layout")
    return text


def _insert(parent, config):
    newline = _newline(parent)
    if "include" in config:
        import yaml

        tree = yaml.compose(parent, Loader=yaml.SafeLoader)
        node, = [v for k, v in tree.value if k.value == "include"]
        if not isinstance(node, yaml.SequenceNode) or node.flow_style or len(node.value) >= 8:
            raise ValueError("Unsupported include list")
        first = node.start_mark
        if not parent.startswith("- ", first.index) or first.column > 16:
            raise ValueError("Unsupported include indentation")
        updated = parent[:first.index] + f"- local: {LOCAL}{newline}" + " " * first.column + parent[first.index:]
        return _validated(updated, dict(config, include=[{"local": LOCAL}, *config["include"]]))
    prefix = f"include:{newline}  - local: {LOCAL}{newline}"
    return _validated(prefix + parent, dict(config, include=[{"local": LOCAL}]))


def _add_need(parent, config, publish):
    import yaml

    gate = check._gate(config, "split", publish)
    if gate == "mandatory":
        return parent
    if gate != "missing_need" or "needs" not in config[publish] or len(config[publish]["needs"]) >= 50:
        raise ValueError("Manual publish review required")
    tree = yaml.compose(parent, Loader=yaml.SafeLoader)
    job, = [v for k, v in tree.value if k.value == publish]
    node, = [v for k, v in job.value if k.value == "needs"]
    pos = node.start_mark.index
    if node.flow_style and parent[pos] == "[":
        pos += 1
        insertion = "depreach-sca" + (", " if node.value else "")
    elif parent.startswith("- ", pos) and node.start_mark.column <= 16:
        insertion = "- depreach-sca" + _newline(parent) + " " * node.start_mark.column
    else:
        raise ValueError("Unsupported needs layout")
    updated = parent[:pos] + insertion + parent[pos:]
    expected = dict(config)
    expected[publish] = dict(config[publish], needs=["depreach-sca", *config[publish]["needs"]])
    if check._gate(expected, "split", publish) != "mandatory":
        raise ValueError("Unverified publish dependency")
    return _validated(updated, expected)


def plan(root, profile, *, publish=None):
    root = Path(root).absolute()
    original = _snapshot(root)
    report = check.inspect(root, profile)

    def finish(status, *actions, proposed=None):
        if original != _snapshot(root):
            raise ValueError("Configuration changed")
        if proposed:
            proposed = {k: v for k, v in {**original, **proposed}.items() if v is not None}
        contexts = check._contexts({}, "split" if proposed else "unverified", profile)
        return Plan(status, actions, root, original, proposed or {}, contexts, profile, publish)

    parent, local = original[PARENT], original[LOCAL]
    if publish is not None and (not check._name(publish) or not parent):
        return finish("unsupported", "review_publish_job")
    if parent is None and local is None:
        return finish("pending_review", "add_standalone", proposed={PARENT: check.canonical(profile, False)})
    if report["standalone"] == "exact" and local is None and publish is None:
        return finish("unchanged", "verify_pipeline", proposed={PARENT: parent})
    config = check._parse(parent)
    if (parent is None or not _simple(config) or "workflow" in config or "depreach-sca" in config
            or report["include"] == "unverified" or report["job"] not in {"missing", "exact"}
            or check._regular(config, "split", include_tags=profile.include_tags) in {"unverified", "unsupported_stage"}):
        return finish("unsupported", "review_configuration")
    if check._regular(config, "split", include_tags=profile.include_tags) != "present":
        return finish("manual", "add_regular_stage_job")
    actions = []
    if publish is not None:
        try:
            changed = _add_need(parent, config, publish)
        except ValueError:
            return finish("manual", "review_publish_job")
        if changed != parent:
            actions.append("require_scan")
            parent, config = changed, check._parse(changed)
    if report["include"] == "absent":
        try:
            changed = _insert(parent, config)
        except ValueError:
            return finish("unsupported", "review_parent_include")
        actions.append("add_include")
        if local is None:
            actions.append("add_local_job")
        return finish("pending_review", *actions, proposed={PARENT: changed, LOCAL: check.canonical(profile, True)})
    if report["effective"] not in {"split", "missing_local"}:
        return finish("unsupported", "review_configuration")
    candidate = {PARENT: parent, LOCAL: check.canonical(profile, True)}
    if local is None:
        actions.append("add_local_job")
    if actions:
        return finish("pending_review", *actions, proposed=candidate)
    return finish("unchanged", "verify_pipeline", proposed=candidate)


def upgrade(root, profile, previous_image, *, publish=None):
    """Review an image-only change. Never infer the prior trusted digest."""
    previous = check.profile(previous_image, include_tags=profile.include_tags)
    if previous_image == profile.image:
        raise ValueError("Identical image selection")
    baseline = plan(root, previous, publish=publish)
    name = LOCAL if LOCAL in baseline.proposed else PARENT
    proposed = dict(baseline.proposed)
    if (baseline.status != "unchanged" or proposed.get(name) != check.canonical(previous, name == LOCAL)
            or proposed[name].count(previous_image) != 1
            or proposed[name].replace(previous_image, profile.image) != check.canonical(profile, name == LOCAL)):
        raise ValueError("Original job is not canonical")
    proposed[name] = check.canonical(profile, name == LOCAL)
    return Plan("pending_review", ("upgrade_image",), baseline.root, baseline.original, proposed,
                baseline.contexts, profile, publish)


def _insertion(before, after):
    """Describe only inserted bytes, even inside a line containing private data."""
    offset = next((i for i, (a, b) in enumerate(zip(before, after)) if a != b), len(before))
    size = len(after) - len(before)
    if size <= 0 or after[offset + size:] != before[offset:]:
        raise ValueError("Not a supported insertion")
    return dict(file=PARENT, offset=len(before[:offset].encode()), insert=after[offset:offset + size])


def preview(candidate, *, show_diff=False):
    result = candidate.summary()
    if show_diff is not True:
        return result
    changes = []
    for name in (PARENT, LOCAL):
        original = candidate.original[name]
        proposed = candidate.proposed.get(name)
        if proposed is None or proposed == original:
            continue
        if original is None:
            if proposed != check.canonical(candidate.profile, name == LOCAL):
                raise ValueError("Unexpected job")
            changes.append(dict(file=name, offset=0, insert=proposed))
            continue
        if candidate.actions == ("upgrade_image",):
            if proposed != check.canonical(candidate.profile, name == LOCAL):
                raise ValueError("Unexpected upgrade")
            image = candidate.profile.image
            prefix, suffix = proposed.split(image)
            changes.append(dict(file=name, offset=len(prefix.encode()),
                                remove_bytes=len(original.encode()) - len((prefix + suffix).encode()), insert=image))
            continue
        if name != PARENT:
            raise ValueError("Unsupported change")
        text = original
        if "require_scan" in candidate.actions:
            updated = _add_need(text, check._parse(text), candidate.publish)
            changes.append(_insertion(text, updated))
            text = updated
        if "add_include" in candidate.actions:
            updated = _insert(text, check._parse(text))
            changes.append(_insertion(text, updated))
            text = updated
        if text != proposed:
            raise ValueError("Unexpected edits")
    return dict(result, diff=changes)


def _confirm(candidate):
    if (not candidate.proposed or candidate.status not in {"pending_review", "unchanged"}
            or candidate != plan(candidate.root, candidate.profile, publish=candidate.publish)):
        raise ValueError("Unavailable or stale plan")


def _identity(path):
    stat = path.lstat()
    return stat.st_dev, stat.st_ino


def _verify(candidate, folder, identity):
    check.check_path(folder)
    if _identity(folder) != identity or {p.name for p in folder.iterdir()} != set(candidate.proposed):
        raise ValueError("Unexpected staged files")
    for name, text in candidate.proposed.items():
        if check._read(folder / name) != text:
            raise ValueError("Staged content changed")
    if _identity(folder) != identity or {p.name for p in folder.iterdir()} != set(candidate.proposed):
        raise ValueError("Staged files changed")


def _publish(folder, target):
    """Atomic directory rename with no replacement, including an empty destination."""
    import os
    import sys

    if os.name == "nt":
        folder.rename(target)
        return
    if sys.platform == "linux":
        import ctypes

        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        if rename is not None:
            # AT_FDCWD, RENAME_NOREPLACE
            if rename(-100, os.fsencode(folder), -100, os.fsencode(target), 1):
                raise OSError(ctypes.get_errno(), "Cannot publish candidate")
            return
    raise OSError("Exclusive directory rename unavailable")


def _discard(folder, identity, owned, expected):
    # Never recursively delete a staging directory. Leave unexpected content intact.
    try:
        check.check_path(folder)
        if _identity(folder) != identity:
            return
        for name, pin in owned.items():
            path = folder / name
            if _identity(path) == pin and check._read(path) == expected[name]:
                path.unlink()
        folder.rmdir()
    except (OSError, ValueError):
        pass


def _write(candidate, target):
    import os

    owned = {}
    identity = _identity(target)
    try:
        for name, text in candidate.proposed.items():
            check.check_path(target)
            path = target / name
            with path.open("xb") as stream:
                info = os.fstat(stream.fileno())
                owned[name] = info.st_dev, info.st_ino
                stream.write(text.encode())
        return owned
    except Exception:
        _discard(target, identity, owned, candidate.proposed)
        raise


def stage(candidate, destination):
    """Only create a new external directory under an existing trusted parent."""
    target = Path(destination).absolute()
    if ".." in target.parts or str(target).startswith(("//", "\\\\")):
        raise ValueError("Unsafe destination")
    check.check_path(target.parent)
    root = candidate.root.resolve(strict=True)
    resolved = target.resolve()
    if resolved.is_relative_to(root) or root.is_relative_to(resolved):
        raise ValueError("Overlapping destination")
    _confirm(candidate)
    from tempfile import mkdtemp
    from scripts.gitlab_preflight_cli import run

    if target.exists() or target.is_symlink():
        raise ValueError("Destination exists")
    before = run(candidate.root, candidate.profile, candidate.publish)
    folder = Path(mkdtemp(dir=target.parent, prefix=".depreach-stage-"))
    identity = _identity(folder)
    owned = {}
    try:
        owned = _write(candidate, folder) or {}
        report = run(folder, candidate.profile, candidate.publish)
        if report["status"] != "local_match" or report["contexts"] != candidate.contexts:
            raise ValueError("Candidate preflight failed")
        _confirm(candidate)
        _verify(candidate, folder, identity)
        _publish(folder, target)
    except Exception:
        _discard(folder, identity, owned, candidate.proposed)
        raise
    _verify(candidate, target, identity)
    return dict(candidate.summary(), status="pending_review", before=before["status"],
                after=report["status"], gate=report["gate"])
