"""Bind a selected Cargo graph to an approved lock and target without invoking Cargo."""
import re

from scripts import cargo_graph
from scripts.build_calls import Inputs, require
from scripts.polyglot import tomllib


class Selection:
    def __init__(self, path, metadata, approval, output):
        self.inputs = Inputs(path.parent, output)
        raw, self.digest = self.inputs.capture(path, inventory=True)
        self.lock = tomllib.loads(raw.decode("utf-8-sig"))
        # Cargo carries arbitrary package metadata, including TOML floats.
        self.metadata, metadata_digest = self.inputs.document(metadata, allow_floats=True)
        build, receipt_digest = self.inputs.document(approval, 4096)
        require(set(build) == {"schema", "target", "lock_sha256", "metadata_sha256"}
                and type(build["schema"]) is int and build["schema"] == 1
                and build["lock_sha256"] == self.digest and build["metadata_sha256"] == metadata_digest
                and isinstance(build["target"], str) and len(build["target"]) <= 128
                and re.fullmatch(r"[a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+){1,5}", build["target"]))
        self.build = dict(build, build_sha256=receipt_digest, feature_scope="metadata_union",
                          evaluated_predicates=False)

    def confirm(self):
        self.inputs.confirm()

    def bind(self, bom, inventory):
        require(inventory["provider"] == "cargo" and inventory["input_sha256"] == self.digest)
        self.build.update(cargo_graph.select(self.metadata, self.lock, bom))
        self.confirm()

    def attach(self, rows):
        self.confirm()
        by_ref = {pkg["ref"]: pkg for pkg in self.build["packages"]}
        for row in rows:
            packages = [by_ref[ref] for ref in row["component_refs"] if ref in by_ref]
            require(all(pkg["purl"] == row["purl"] for pkg in packages))
            row["cargo_build_evidence"] = {
                "status": "selected" if packages else "not_in_selection",
                "target": self.build["target"], "packages": packages,
            }
        return self.build
