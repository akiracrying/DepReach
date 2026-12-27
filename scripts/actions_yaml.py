"""Extract declared action references without expanding expressions or reading other files."""
import re

import yaml


_OWNER = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_REPO = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,99}")
_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,100}")
_COMMIT = re.compile(r"[0-9a-fA-F]{40}")
_REF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+/-]{0,255}")
_LIMIT = 1 << 20


def valid_repository(value):
    """Accept only a canonical, lowercase GitHub owner and repository pair."""
    if type(value) is not str or len(value) > 140:
        return False
    owner, _, repo = value.partition("/")
    return bool(len(owner) <= 39 and _OWNER.fullmatch(owner) and _REPO.fullmatch(repo)
                and ".." not in repo and not repo.endswith((".", ".git")))


def valid_subpath(value, kind):
    if type(value) is not str or len(value) > 256 or kind not in ("step", "composite", "workflow"):
        return False
    if not value:
        return kind != "workflow"
    parts = value.split("/")
    if kind == "workflow" and (len(parts) != 3 or parts[:2] != [".github", "workflows"]
                               or not parts[2].endswith((".yaml", ".yml")) or parts[2] in (".yaml", ".yml")):
        return False
    return all(_SEGMENT.fullmatch(p) and not p.endswith(".") and ".." not in p for p in parts)


def _check(ok):
    if not ok:
        raise ValueError("Invalid or unsupported GitHub Actions YAML")


class _Loader(yaml.BaseLoader):
    """Keep scalar text and source marks. Never construct Python objects from YAML tags."""

    def __init__(self, stream):
        super().__init__(stream)
        self.nodes = self.scalar_bytes = 0
        self.heights = []
        self.sizes = {}

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent):
            # Only completed subtrees may be reused. Charge their entire cost
            # each time, including nested aliases and large repeated scalars.
            _check(event.anchor in self.sizes and not (isinstance(parent, yaml.MappingNode) and index is None))
            count, size, height = self.sizes[event.anchor]
            self.nodes += count
            self.scalar_bytes += size
            _check(len(self.heights) + height <= 40)
            node = super().compose_node(parent, index)
        else:
            _check(event.tag is None and len(self.heights) < 40)
            previous = self.nodes, self.scalar_bytes
            self.nodes += 1
            if isinstance(event, yaml.ScalarEvent):
                self.scalar_bytes += len(event.value.encode("utf-8"))
            self.heights.append(0)
            node = super().compose_node(parent, index)
            height = 1 + self.heights.pop()
            if event.anchor:
                self.sizes[event.anchor] = self.nodes - previous[0], self.scalar_bytes - previous[1], height
            if isinstance(node, yaml.MappingNode):
                seen = set()
                for key, _ in node.value:
                    _check(isinstance(key, yaml.ScalarNode) and key.value not in ("", "<<"))
                    name = key.value.casefold()
                    _check(name not in seen)
                    seen.add(name)
        _check(self.nodes <= 50_000 and self.scalar_bytes <= 2 * _LIMIT)
        if self.heights:
            self.heights[-1] = max(self.heights[-1], height)
        return node


def _mapping(node):
    _check(isinstance(node, yaml.MappingNode))
    return {key.value.lower(): (key.start_mark.line + 1, value) for key, value in node.value}


def _reference(kind, line, node):
    _check(isinstance(node, yaml.ScalarNode) and node.value)
    record = dict(kind=kind, line=line, state="unsupported", repository=None, commit=None, subpath=None)
    value = node.value
    if len(value) > 660 or not value.isascii() or not value.isprintable() or "$" in value or " " in value:
        return record
    if value.startswith("./"):
        if valid_subpath(value[2:], kind):
            record["state"] = "local"
    elif value.startswith("docker://"):
        if kind != "workflow" and len(value) > len("docker://"):
            record["state"] = "docker"
    else:
        location, _, ref = value.partition("@")
        owner, _, path = location.partition("/")
        name, separator, subpath = path.partition("/")
        repository = f"{owner}/{name}".lower()
        if not (valid_repository(repository) and valid_subpath(subpath, kind) and (subpath or not separator)
                and _REF.fullmatch(ref) and ".." not in ref and "//" not in ref and not ref.endswith(("/", "."))):
            return record
        if _COMMIT.fullmatch(ref):
            if ref == "0" * 40:
                return record
            record.update(state="pinned", commit=ref.lower())
        else:
            record["state"] = "mutable"
        record.update(repository=repository, subpath=subpath)
    return record


def _steps(node, kind):
    _check(isinstance(node, yaml.SequenceNode))
    for step in node.value:
        fields = _mapping(step)
        _check(("uses" in fields) != ("run" in fields) and "steps" not in fields)
        if "uses" in fields:
            yield _reference(kind, *fields["uses"])
        else:
            _check(isinstance(fields["run"][1], yaml.ScalarNode))


def _references(document, action):
    root = _mapping(document)
    _check("uses" not in root and "steps" not in root)
    if action:
        _check("runs" in root and "jobs" not in root)
        runs = _mapping(root["runs"][1])
        _check("using" in runs and isinstance(runs["using"][1], yaml.ScalarNode) and "uses" not in runs)
        runtime = runs["using"][1].value.lower()
        if runtime == "composite":
            _check("steps" in runs)
            yield from _steps(runs["steps"][1], "composite")
        else:
            _check("steps" not in runs and (runtime == "docker" or re.fullmatch(r"node[0-9]+", runtime)))
        return
    _check("jobs" in root and "runs" not in root)
    jobs = _mapping(root["jobs"][1])
    _check(jobs)
    for _, job in jobs.values():
        fields = _mapping(job)
        _check(("uses" in fields) != ("steps" in fields))
        if "uses" in fields:
            yield _reference("workflow", *fields["uses"])
        else:
            yield from _steps(fields["steps"][1], "step")


def parse(raw: bytes, *, action: bool) -> list[dict]:
    """Read one bounded workflow or action and preserve each uses site in source order."""
    _check(type(raw) is bytes and 0 < len(raw) <= _LIMIT and type(action) is bool)
    try:
        loader = _Loader(raw.decode("utf-8-sig"))
        try:
            document = loader.get_single_node()
        finally:
            loader.dispose()
    except (yaml.YAMLError, ValueError, OverflowError, RecursionError):
        raise ValueError("Invalid or unsupported GitHub Actions YAML") from None
    references = []
    for item in _references(document, action):
        _check(len(references) < 1000)
        references.append(item)
    # An aliased step points to the original uses key, possibly in an earlier job.
    return sorted(references, key=lambda item: item["line"])
