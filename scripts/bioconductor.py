"""Canonical release and channel identities for separately approved R package indexes."""
import re

from packageurl import PackageURL

from scripts import renv_version


_RELEASE = re.compile(r"[1-9][0-9]{0,2}\.(?:0|[1-9][0-9]{0,2})")
_R_VERSION = re.compile(_RELEASE.pattern + r"\.(?:0|[1-9][0-9]{0,2})")
_CHANNELS = {
    "bioc": "software",
    "data/annotation": "annotation",
    "data/experiment": "experiment",
    "workflows": "workflows",
    "books": "books",
}


def _release(value):
    return type(value) is str and _RELEASE.fullmatch(value) is not None


def public_purl(pkg: PackageURL, purl: str) -> bool:
    """Keep arbitrary generic packages and noncanonical PURL spellings outside OSV."""
    if (pkg.type != "generic" or pkg.namespace != "bioconductor" or pkg.subpath
            or pkg.qualifiers.keys() != {"bioconductor_release", "channel"}
            or not renv_version.valid_name(pkg.name)):
        return False
    release, channel = pkg.qualifiers["bioconductor_release"], pkg.qualifiers["channel"]
    try:
        renv_version.key(pkg.version)
    except ValueError:
        return False
    return (_release(release) and channel in _CHANNELS.values()
            and purl == (f"pkg:generic/bioconductor/{pkg.name}@{pkg.version}"
                         f"?bioconductor_release={release}&channel={channel}"))


def _require(ok):
    if not ok:
        raise ValueError("Invalid Bioconductor approval")


def validate(summary, pins):
    """Reconcile the selected release and the index used for each channel."""
    _require(type(summary) is dict and summary.keys() == {"release", "r_version", "packages"}
             and _release(summary["release"])
             and type(summary["r_version"]) is str and _R_VERSION.fullmatch(summary["r_version"])
             and type(summary["packages"]) is int and 0 < summary["packages"] == len(pins) <= 10_000)
    indexes = {}
    for pkg, digest in pins.values():
        channel = pkg.qualifiers["channel"]
        _require(pkg.qualifiers["bioconductor_release"] == summary["release"]
                 and type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest)
                 and indexes.setdefault(channel, digest) == digest)
    _require(len(set(indexes.values())) == len(indexes))


def selection(doc, approval):
    """The protected approval maps exact package versions to verified public indexes."""
    _require(type(doc) is dict and type(doc.get("R")) is dict
             and all(k in ("R", "Packages", "Bioconductor") or k.lower() not in ("r", "packages", "bioconductor")
                     for k in doc)
             and all(k in ("Version", "Repositories") or k.lower() not in (
                 "version", "repositories", "repository", "repos", "bioconductor") for k in doc["R"])
             and type(approval) is dict and approval.keys() == {"release", "r_version", "packages"}
             and _release(approval["release"]) and type(approval["packages"]) is list
             and 0 < len(approval["packages"]) <= 10_000)
    release = approval["release"]
    _require(doc.get("Bioconductor") == {"Version": release}
             and doc["R"].get("Version") == approval["r_version"])
    repos = {f"https://bioconductor.org/packages/{release}/{path}": channel
             for path, channel in _CHANNELS.items()}
    pins = {}
    for entry in approval["packages"]:
        _require(type(entry) is dict and entry.keys() == {"name", "version", "repository", "index_sha256"}
                 and type(entry["repository"]) is str and entry["repository"] in repos)
        name, version = entry["name"], entry["version"]
        _require(renv_version.valid_name(name) and name not in pins)
        renv_version.key(version)
        pkg = PackageURL(type="generic", namespace="bioconductor", name=name, version=version,
                         qualifiers={"bioconductor_release": release, "channel": repos[entry["repository"]]})
        pins[name] = pkg, entry["index_sha256"]
    summary = {"release": release, "r_version": approval["r_version"], "packages": len(pins)}
    validate(summary, pins)
    return summary, pins
