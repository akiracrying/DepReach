"""Build two offline npm locks for the installed CLI and composite action smoke jobs."""
import argparse
import base64
import hashlib
import json
from pathlib import Path


def project(folder, version, *, script=False):
    folder.mkdir(parents=True)
    package = {"name": "sample-client", "version": "1.0.0", "dependencies": {"sample-kit": "^1.0.0"}}
    digest = hashlib.sha512(("synthetic-" + version).encode("ascii")).digest()
    lock = {"lockfileVersion": 3, "packages": {
        "": package,
        "node_modules/sample-kit": {
            "version": version,
            "resolved": f"https://registry.npmjs.org/sample-kit/-/sample-kit-{version}.tgz",
            "integrity": "sha512-" + base64.b64encode(digest).decode("ascii"),
            "hasInstallScript": script,
        },
    }}
    for name, value in (("package.json", package), ("package-lock.json", lock)):
        (folder / name).write_text(json.dumps(value), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("head", type=Path)
    parser.add_argument("--new-script", action="store_true")
    args = parser.parse_args()
    project(args.base, "1.0.0")
    project(args.head, "1.1.0", script=args.new_script)
