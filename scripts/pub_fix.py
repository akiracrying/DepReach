"""Verify one public Dart Pub patch without resolving in the checkout."""
from packageurl import PackageURL

from scripts import polyglot, pub_contract
from scripts.discovery import check_path
from scripts.locked_patch import LockedPatch, validate_inputs
from scripts.pub_packages import Feed
from scripts.pub_resolver import Runtime


def validate(parser, args):
    validate_inputs(parser, args, "Dart Pub", ("pub_releases", "pub_archives", "pub_dart"))


def _require(ok):
    if not ok:
        raise ValueError("pub_graph_changed")


def validate_selection(before, after, proof):
    """Check both raw inventories against the same independently resolved requirements."""
    graph = proof["pub_graph"]
    action, = proof["actions"]
    target = PackageURL.from_string(action["purl"])
    selections = []
    for bom in (before, after):
        inventory = polyglot._Inventory("pub", include_dev=True)
        versions = {}
        for component in bom["components"]:
            pkg = PackageURL.from_string(component["purl"])
            _require(pkg.type == "pub" and not (pkg.namespace or pkg.subpath or pkg.qualifiers)
                     and pkg.name not in versions)
            versions[pkg.name] = pkg.version
            direct = pkg.name in graph["roots"]
            ref = inventory.add(pkg, scope="main" if direct else "transitive")
            if direct:
                inventory.link(polyglot._ROOT, [ref])
        pub_contract.validate_graph(graph, versions)
        expected = inventory.export(b"")
        del expected["depreach"]
        _require(type(bom["version"]) is int and bom == expected)
        selections.append(versions)
    old, new = selections
    _require(old[target.name] == target.version and new[target.name] == action["candidate_version"]
             and action["target_purl"] == target._replace(version=new[target.name]).to_string()
             and old[target.name] != new[target.name] and new == {**old, target.name: new[target.name]})
    incoming = sum(target.name in deps for deps in (graph["roots"], *graph["packages"].values()))
    _require(type(proof["incoming_requirements"]) is int and proof["incoming_requirements"] == incoming > 0
             and type(proof["packages_checked"]) is int and proof["packages_checked"] == len(old))
    return (["pub_sdk_constraints_not_verified"]
            + (["pub_transitive_paths_unknown"] if len(graph["roots"]) < len(old) else []))


class Update(LockedPatch):
    ecosystem = prefix = "pub"
    runtime = None
    lock_name, project_name, registry = "pubspec.lock", "pubspec.yaml", "pub.dev"

    def _layout(self):
        # Overrides and package hooks can change an otherwise identical selection.
        for name in ("pubspec_overrides.yaml", "hook", "build.dart"):
            path = self.project.parent / name
            try:
                check_path(path, allow_missing=True)
                path.lstat()
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                raise ValueError("pub_project_layout") from None
            raise ValueError("pub_project_layout")

    def _feed(self):
        self._layout()
        if self.runtime is None:
            self.runtime = Runtime.pin(self.args.pub_dart)
        for path in self.runtime.confirm():
            if any(path.resolve().is_relative_to(root.resolve()) for root in (*self.outside, self.args.pub_archives)):
                raise ValueError("pub_unsafe_runtime")
        return Feed(self.args.pub_archives, self.args.pub_releases, outside=self.outside)

    def _complete(self, inventory):
        return (inventory["provider"] == "pub" and inventory.get("manifest_sha256")
                and "pub_sdk_constraints_not_verified" in inventory["reasons"]
                and set(inventory["reasons"]) <= {"pub_sdk_constraints_not_verified", "pub_transitive_paths_unknown"})

    def _tools(self):
        self._layout()
        keys = ("dart_sha256", "dartaotruntime_sha256", "dartdev_sha256")
        return tuple((key, path, 128 << 20) for key, path in zip(keys, self.runtime.confirm(), strict=True))

    def _resolve(self, manifest, raw, feed):
        return pub_contract.prepare(manifest, raw, self.name, self.package.version, self.version,
                                    feed=feed, dart=self.runtime)
