"""Bind reviewed PHP calls to runtime Composer components and exact revisions."""
from scripts import php_calls, php_inputs
from scripts.build_calls import require
from scripts.class_review import MethodReview


class Review(MethodReview):
    def __init__(self, path, sources, catalog, output):
        super().__init__(path, sources, catalog, output, language="php", scope="php_psr4_static_v1",
                         load=php_inputs.load, analyze=php_calls.analyze)

    def attach(self, inventory, rows, paths):
        require(inventory["provider"] == "composer" and inventory.get("composer_graph")
                and inventory["input_sha256"] == self.review["lock_sha256"]
                and inventory["manifest_sha256"] == self.review["manifest_sha256"])
        refs = {item["purl"]: ref for ref, item in paths.components.items()
                if ref in paths.previous and any(prop["name"] == "depreach:scope" and prop["value"] == "runtime"
                                                 for prop in item["properties"])}
        require(self.review["references"].keys() <= refs.keys())
        return self.report(rows, refs, references=self.review["references"])
