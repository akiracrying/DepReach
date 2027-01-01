"""Read direct Spring MVC annotations without retaining annotation arguments."""
import hashlib
import io
import zipfile

from scripts import jvm_class, jvm_review
from scripts.build_calls import require
from scripts.discovery import declaration_bytes, load_inventory

_PREFIX = "Lorg/springframework/web/bind/annotation/"
_CONTROLLER = _PREFIX + "RestController;"
_REQUEST = _PREFIX + "RequestMapping;"
_MAPPINGS = {_PREFIX + verb + "Mapping;": verb.upper() for verb in ("Get", "Post", "Put", "Patch", "Delete")}


def mappings(cls):
    if _CONTROLLER not in cls.annotations:
        return {}
    return {key: method.annotations.intersection(_MAPPINGS) for key, method in cls.methods.items()
            if not method.annotations.isdisjoint(_MAPPINGS)}


_MAX_HANDLERS = 16
_GENERATED = {"Lgroovy/transform/Generated;", "Ljavax/annotation/Generated;",
              "Ljavax/annotation/processing/Generated;", "Ljakarta/annotation/Generated;",
              "Llombok/Generated;"}


def _candidates(cls, digest, reasons):
    if cls.access & (0x1000 | 0x0400 | 0x0200) or not cls.annotations.isdisjoint(_GENERATED):
        return
    direct = mappings(cls)
    if _CONTROLLER in cls.annotations or direct or any(
            not m.annotations.isdisjoint(_MAPPINGS) for m in cls.methods.values()):
        if cls.inherited:
            reasons.add("inherited_dispatch_unsupported")
        if _CONTROLLER not in cls.annotations:
            reasons.add("controller_annotation_unverified")
    if _CONTROLLER in cls.annotations:
        for method in cls.methods.values():
            labels = method.annotations
            require(len(labels.intersection(_MAPPINGS.keys() | {_REQUEST})) <= 1)
            if _REQUEST in labels:
                reasons.add("request_mapping_unsupported")
            if labels - _MAPPINGS.keys() - {_REQUEST} - _GENERATED:
                reasons.add("composed_mapping_unverified")
    for (name, descriptor), labels in sorted(direct.items()):
        method = cls.methods[name, descriptor]
        if (name.startswith("<") or method.access & (0x0002 | 0x0008 | 0x0040 | 0x0100 | 0x0400 | 0x1000)
                or not method.annotations.isdisjoint(_GENERATED)):
            reasons.add("unsupported_handler_method")
            continue
        label, = labels
        yield dict(owner=cls.owner, name=name, descriptor=descriptor, class_sha256=digest,
                   mapping=label, verb=_MAPPINGS[label])


def _discover(capture, *, count_all=False):
    # Reopen only the exact archive already checked by the bounded JAR reader.
    digest = capture.digests[capture.entry[0]]
    path, = (p for p, value in capture.inputs.digests.items() if value == digest)
    raw = declaration_bytes(path, 16 << 20)
    require(hashlib.sha256(raw).hexdigest() == digest)
    owners = sorted(owner for owner, package in capture.packages.items() if package is None)
    candidates, reasons = [], set()
    total = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for owner in owners:
            body = archive.read(owner + ".class")
            cls = jvm_class.parse(body, java=capture.java, annotations=True)
            require(cls.owner == owner and capture.digests[owner] == digest)
            for item in _candidates(cls, hashlib.sha256(body).hexdigest(), reasons):
                total += 1
                if len(candidates) >= _MAX_HANDLERS:
                    reasons.add("handler_limit")
                    if count_all:
                        continue
                    break
                candidates.append(item)
            if not count_all and "handler_limit" in reasons:
                break
    capture.confirm()
    if not candidates:
        reasons.add("no_supported_mapping")
    return dict(**({"total": total} if count_all else {}), candidates=candidates, reasons=sorted(reasons), truncated="handler_limit" in reasons,
                entry_sha256=digest, review_sha256=capture.catalog_sha256, input_sha256=capture.input_sha256,
                registration_proven=False, runtime_proven=False, is_reachable=None)


def discover(path, jars, catalog, output):
    """Discover conditional handlers only in the approved Maven application archive."""
    require(path.name == "maven-deps.json")
    capture = jvm_review.Review(path, jars, catalog, output)
    _, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    capture.attach(inventory, [], paths)
    return _discover(capture)
