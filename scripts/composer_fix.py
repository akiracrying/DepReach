"""Verify one locked Packagist patch without installing any project dependency."""
from scripts import composer_contract
from scripts.composer_packages import Feed
from scripts.locked_patch import LockedPatch, validate_inputs


def validate(parser, args):
    validate_inputs(parser, args, "Composer",
                    ("composer_releases", "composer_archives", "composer_php", "composer_phar"))


class Update(LockedPatch):
    ecosystem = prefix = "composer"
    lock_name, project_name, registry = "composer.lock", "composer.json", "packagist"

    def _feed(self):
        return Feed(self.args.composer_archives, self.args.composer_releases, outside=self.outside)

    def _complete(self, inventory):
        return (inventory["provider"] == self.ecosystem and inventory.get("composer_graph")
                and set(inventory["reasons"]) == {"composer_platform_not_verified"})

    def _tools(self):
        return (("php_sha256", self.args.composer_php.resolve(), 128 << 20),
                ("resolver_sha256", self.args.composer_phar, 16 << 20))

    def _resolve(self, manifest, raw, feed):
        return composer_contract.prepare(
            manifest, raw, self.name, self.package.version, self.version, feed=feed,
            php=self.args.composer_php, phar=self.args.composer_phar)
