"""Only attribute singleton calls to reviewed, unambiguous RubyGems versions."""
from scripts import ruby_calls, ruby_inputs
from scripts.build_calls import require
from scripts.class_review import MethodReview


class Review(MethodReview):
    def __init__(self, path, sources, catalog, output):
        super().__init__(path, sources, catalog, output, language="ruby", scope="ruby_singleton_static_v1",
                         load=ruby_inputs.load, analyze=ruby_calls.analyze)

    def attach(self, inventory, rows, paths):
        require(inventory["provider"] == "bundler" and inventory["input_sha256"] == self.review["lock_sha256"]
                and set(inventory["reasons"]) == {"version_ranges_not_validated", "bundler_platform_selection_unknown"})
        refs = {item["purl"]: ref for ref, item in paths.components.items() if ref in paths.previous}
        require(len(refs) == len(paths.components))
        return self.report(rows, refs, platform=self.review["platform"])
