"""Join a trusted dart pub deps export to a single approved Dart lock."""
import yaml

from scripts import pub_graph, pub_lock
from scripts.build_calls import Inputs, require
from scripts.pnpm_lock import _LockLoader
from scripts.polyglot import _ROOT


def _manifest(raw):
    try:
        doc = yaml.load(raw.decode("utf-8-sig"), Loader=_LockLoader)
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid pubspec") from None
    require(type(doc) is dict)
    return doc


def evidence(build, rows, previous):
    """Project the same bounded package paths for a scan or saved-evidence check."""
    packages = {p["ref"]: p for p in build["packages"]}
    remaining = 100_000
    for row in rows:
        ref, = row["component_refs"]
        package = packages[ref]
        require(package["source"] == "hosted" and package["purl"] == row["purl"])
        paths = []
        for scope in package["scopes"]:
            steps, current = [], ref
            while current != _ROOT:
                require(len(steps) < 64 and remaining > 0)
                remaining -= 1
                step = packages[current]
                steps.append({key: step[key] for key in ("ref", "source", "purl") if key in step})
                current = previous[current, scope]
            paths.append({"scope": scope, "steps": steps[::-1]})
        require(paths)
        yield {"status": "selected", "component_ref": ref, "paths": paths}


class Selection:
    def __init__(self, path, deps, approval, output):
        self.override = path.with_name("pubspec_overrides.yaml")
        self.inputs = Inputs(path.parent, output)
        self.confirm()
        raw, self.digest = self.inputs.capture(path, inventory=True)
        project, manifest_digest = self.inputs.capture(path.with_name("pubspec.yaml"), 1 << 20, inventory=True)
        self.deps, deps_digest = self.inputs.document(deps)
        build, receipt_digest = self.inputs.document(approval, 4096)
        require(type(build.get("schema")) is int and build == {
            "schema": 1, "lock_sha256": self.digest, "manifest_sha256": manifest_digest, "deps_sha256": deps_digest,
        })
        self.build = dict(build, build_sha256=receipt_digest)
        self.lock = pub_lock._parse(raw.decode("utf-8-sig"))
        self.manifest = _manifest(project)
        self.confirm()

    def confirm(self):
        try:
            self.override.lstat()
        except FileNotFoundError:
            self.inputs.confirm()
            return
        raise ValueError("Pub overrides are not supported")

    def bind(self, bom, inventory):
        require(inventory["provider"] == "pub" and inventory["input_sha256"] == self.digest)
        self.build.update(pub_graph.select(self.lock, self.manifest, self.deps, bom))
        self.confirm()

    def attach(self, rows):
        previous = pub_graph.paths(self.build)
        for row, selected in zip(rows, evidence(self.build, rows, previous), strict=True):
            row["pub_build_evidence"] = selected
        self.confirm()
        return self.build
