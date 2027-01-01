"""Classify a fresh, host-authenticated Docker Hub policy snapshot offline."""
import json


_REPOSITORY = "akiracry/depreach"
_COMPONENT = "(0|[1-9][0-9]*)"
_FAMILY = "^v" + r"\.".join([_COMPONENT] * 3) + "$"
_FIELDS = {"namespace", "name", "is_private", "immutable_tags_settings"}


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _release(version):
    if not 5 <= len(version) <= 63 or version == "0.0.0":
        return False
    parts = version.split(".")
    return len(parts) == 3 and all(
        part.isascii() and part.isdigit() and (part == "0" or not part.startswith("0"))
        for part in parts
    )


def _exact_tags(rule):
    """Expand only the two allowed literal templates, never an arbitrary pattern."""
    if type(rule) is not str or not rule.endswith("$"):
        return ()
    for prefix in ("^v?", "^v"):
        if rule.startswith(prefix):
            version = rule[len(prefix):-1].replace(r"\.", ".")
            if _release(version) and rule == prefix + version.replace(".", r"\.") + "$":
                return ("v" + version, version) if prefix == "^v?" else ("v" + version,)
    return ()


def recognize_rule(repository: str, tag: str, snapshot: bytes) -> str | None:
    """Return 'exact' or 'family' for a recognized snapshot, never write authority.

    The host authenticates the source, freshness and complete policy projection.
    No pattern is evaluated and no continued enforcement is inferred.
    """
    if (type(repository) is not str or repository != _REPOSITORY or type(tag) is not str
            or len(tag) > 64 or not _release(tag.removeprefix("v"))
            or type(snapshot) is not bytes or not 0 < len(snapshot) <= 4096):
        return None
    try:
        data = json.loads(snapshot.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None
    if (type(data) is not dict or data.keys() != _FIELDS
            or data["namespace"] != "akiracry" or data["name"] != "depreach"
            or data["is_private"] is not False):
        return None
    settings = data["immutable_tags_settings"]
    if (type(settings) is not dict or settings.keys() != {"enabled", "rules"}
            or settings["enabled"] is not True):
        return None
    rules = settings["rules"]
    if type(rules) is not list or not 1 <= len(rules) <= 32:
        return None
    if rules == [_FAMILY]:
        return "family" if tag.startswith("v") else None
    covered = set()
    for rule in rules:
        tags = _exact_tags(rule)
        if not tags or covered.intersection(tags):
            return None
        covered.update(tags)
    return "exact" if tag in covered else None
