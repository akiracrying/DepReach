"""Verify one pure-Ruby Bundler patch from a protected, offline RubyGems feed."""
from scripts import gem_contract
from scripts.discovery import check_path
from scripts.gem_packages import Feed
from scripts.gem_resolver import Runtime
from scripts.locked_patch import LockedPatch, validate_inputs


def validate(parser, args):
    validate_inputs(parser, args, "Bundler", ("gem_releases", "gem_archives", "gem_ruby"))


class Update(LockedPatch):
    ecosystem, prefix = "bundler", "gem"
    runtime = None
    lock_name, project_name, registry = "Gemfile.lock", "Gemfile", "rubygems"

    def _layout(self):
        # Bundler prefers gems.rb to Gemfile. Local settings and cached
        # archives can also change the selection seen by a project check.
        for name in ("gems.rb", "gems.locked", ".bundle", "vendor/cache"):
            path = self.project.parent / name
            try:
                check_path(path, allow_missing=True)
                path.lstat()
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                raise ValueError("gem_project_layout") from None
            raise ValueError("gem_project_layout")

    def _feed(self):
        self._layout()
        if self.runtime is None:
            self.runtime = Runtime.pin(self.args.gem_ruby)
        else:
            self.runtime.confirm()
        return Feed(self.args.gem_archives, self.args.gem_releases, outside=self.outside)

    def _complete(self, inventory):
        return (inventory["provider"] == self.ecosystem and inventory.get("manifest_sha256")
                and set(inventory["reasons"]) == {"bundler_platform_selection_unknown", "version_ranges_not_validated"})

    def _tools(self):
        self._layout()
        binary, _ = self.runtime.confirm()
        return (("ruby_sha256", binary, 128 << 20),)

    def _resolve(self, manifest, raw, feed):
        return gem_contract.prepare(
            manifest, raw, self.name, self.package.version, self.version, feed=feed, ruby=self.runtime)
