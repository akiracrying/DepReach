"""Verify a single Yarn Classic patch against both complete lock selections."""
from collections import defaultdict, deque
import hashlib
import json

from packageurl import PackageURL

from scripts import polyglot, yarn_contract, yarn_lock
from scripts.locked_patch import LockedPatch, validate_inputs
from scripts.yarn_packages import Feed
from scripts.yarn_resolver import Runtime


def validate(parser, args):
    validate_inputs(parser, args, "Yarn Classic", ("yarn_releases", "yarn_archives", "yarn_node", "yarn_cli"))


def complete(inventory):
    return (inventory["provider"] == "yarn" and inventory["lockfile_version"] == "1"
            and inventory["completeness"] == "complete" and not inventory["reasons"]
            and inventory.get("manifest_sha256") and inventory["include_dev"] is True
            and inventory["input_sha256"] == yarn_lock.input_digest(
                inventory["lockfile_sha256"], inventory["manifest_sha256"]))


def _require(ok):
    if not ok:
        raise ValueError("yarn_graph_changed")


def resolution_digest(proof):
    """Keep the original immutable solver facts separate from mutable project check results."""
    data = {key: proof[key] for key in ("before_sha256", "after_sha256", "project_sha256", "manifest_sha256",
                                        "candidate_archive_sha256", "previous_archive_sha256", "node_sha256",
                                        "yarn_cli_sha256", "node_version", "yarn_version", "yarn_graph")}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_proof(project, proof):
    """Only the fixed schema can claim an independently checked Yarn selection."""
    digests = {name + "_sha256" for name in ("before", "after", "project", "manifest", "candidate_archive",
                                              "previous_archive", "node", "yarn_cli")}
    _require(proof.keys() == digests | {
        "schema_version", "provider", "status", "actions", "verification", "project_tests", "apply_eligible",
        "strategy", "yarn_graph", "node_version", "yarn_version", "incoming_requirements", "packages_checked",
        "archive_verified", "rescan",
    })
    action, = proof["actions"]
    _require(action.keys() == {"purl", "target_purl", "candidate_version", "status", "reasons"})
    _require(len({proof[name] for name in digests}) == len(digests)
             and project["yarn_resolution_sha256"] == resolution_digest(proof))


def _selection(bom, graph):
    versions = {row["name"]: row["version"] for row in bom["components"]}
    _require(len(versions) == len(bom["components"]))
    yarn_contract.validate_graph(graph, versions)
    # Direct roots are sorted. Each parent enqueues its unseen children as
    # a group in lock order, which can differ from the archive's JSON order.
    names = list(versions)
    roots = sorted(graph["roots"])
    _require(names[:len(roots)] == roots)
    pending, seen = deque(roots), set(roots)
    while pending:
        children = graph["packages"][pending.popleft()].keys() - seen
        group = names[len(seen):len(seen) + len(children)]
        _require(set(group) == children)
        pending.extend(group)
        seen.update(children)
    # A Classic ref includes the version and the entire set of grouped selectors.
    # Reconstruct each ref and every edge, including parents outside the shortest path.
    declarations = {polyglot._ROOT: graph["roots"], **graph["packages"]}
    selectors = defaultdict(set)
    for deps in declarations.values():
        for name, constraint in deps.items():
            selectors[name].add(f"{name}@{constraint}")
    inv = polyglot._Inventory("yarn", include_dev=True)
    refs = {polyglot._ROOT: polyglot._ROOT}
    for name, version in versions.items():
        refs[name] = yarn_lock.reference(name, version, selectors[name])
        inv.add(PackageURL(type="npm", name=name, version=version), ref=refs[name])
    for parent, deps in declarations.items():
        for name in deps:
            inv.link(refs[parent], [refs[name]])
    expected = inv.export(b"")
    del expected["depreach"]
    _require(type(bom["version"]) is int and bom == expected)
    return versions, refs


def validate_selection(before, after, proof):
    """Match both SBOMs to the reviewed graph and return the new target reference."""
    graph = proof["yarn_graph"]
    action, = proof["actions"]
    target = PackageURL.from_string(action["purl"])
    old, _ = _selection(before, graph)
    new, refs = _selection(after, graph)
    name = target.name
    _require(target == PackageURL(type="npm", name=name, version=old[name])
             and action["candidate_version"] == new[name]
             and action["target_purl"] == target._replace(version=new[name]).to_string()
             and list(old) == list(new) and new == {**old, name: new[name]})
    _require(yarn_contract.patch_upgrade(old[name], new[name]))
    parents = sum(name in deps for deps in (graph["roots"], *graph["packages"].values()))
    _require(type(proof["incoming_requirements"]) is int and proof["incoming_requirements"] == parents > 0
             and type(proof["packages_checked"]) is int and proof["packages_checked"] == len(old))
    return refs[name]


class Update(LockedPatch):
    ecosystem = prefix = "yarn"
    runtime = None
    lock_name, project_name, registry = "yarn.lock", "package.json", "npm"
    _complete = staticmethod(complete)

    def _layout(self):
        forbidden = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
                     "bun.lock", "bun.lockb", "bunfig.toml", "deno.lock", "deno.json", "deno.jsonc",
                     ".npmrc", ".pnpmfile.cjs", "binding.gyp", "yarn.config.cjs"}
        required = {self.lock.name, self.project.name}
        try:
            # Classic walks upwards for workspaces. Never parse outside the selected root.
            for parent in self.project.parent.parents:
                for marker in ("package.json", "yarn.lock", ".yarnrc", ".yarnrc.yml", ".npmrc"):
                    try:
                        (parent / marker).lstat()
                    except FileNotFoundError:
                        continue
                    raise ValueError("yarn_project_layout")
            for path in self.project.parent.iterdir():
                name = path.name.casefold().rstrip(" .")
                if (name in forbidden or name.startswith((".yarn", ".pnp."))
                        or (name in {self.lock.name, self.project.name} and path.name != name)):
                    raise ValueError("yarn_project_layout")
                required.discard(path.name)
        except OSError:
            raise ValueError("yarn_project_layout") from None
        if required:
            raise ValueError("yarn_project_layout")

    def _feed(self):
        self._layout()
        if self.runtime is None:
            self.runtime = Runtime.pin(self.args.yarn_node, self.args.yarn_cli)
        for path in self.runtime.confirm():
            if any(path.resolve().is_relative_to(root.resolve()) for root in (*self.outside, self.args.yarn_archives)):
                raise ValueError("yarn_unsafe_runtime")
        return Feed(self.args.yarn_archives, self.args.yarn_releases, outside=self.outside)

    def _input_digest(self, proof):
        return yarn_lock.input_digest(proof["before_sha256"], proof["project_sha256"])

    def _tools(self):
        self._layout()
        node, cli = self.runtime.confirm()
        return ("node_sha256", node, 192 << 20), ("yarn_cli_sha256", cli, 8 << 20)

    def _resolve(self, manifest, raw, feed):
        return yarn_contract.prepare(manifest, raw, self.name, self.package.version, self.version,
                                     feed=feed, runtime=self.runtime)
