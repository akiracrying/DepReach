"""Export installed Python metadata without loading an interpreter from the target."""
import argparse
import json
import os
import platform
import re
import sys
import tempfile
from pathlib import Path

from scripts.discovery import check_path
from scripts.python_environment import read_environment


def _save_new(path, data):
    """Expose a complete file exclusively, including when another writer wins the race."""
    check_path(path, allow_missing=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    check_path(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
    try:
        temp.write_bytes(data)
        if os.name == "nt":
            # Windows rename is exclusive and also works on volumes without hard links.
            os.rename(temp, path)
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach inventory", description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--site-packages", type=Path, help="Directory holding *.dist-info metadata")
    source.add_argument("--pip-inspect", type=Path, help="Saved pip inspect v1 report (*.json)")
    parser.add_argument("--python-version", default=platform.python_version())
    parser.add_argument("-o", "--output", required=True, type=Path, help="New CycloneDX *.cdx.json file")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[1-9]\.\d{1,2}(?:\.\d{1,3})?", args.python_version):
        parser.error("Expected a numeric Python version")
    if not args.output.name.endswith((".cdx.json", ".cyclonedx.json")):
        parser.error("Output must end in .cdx.json or .cyclonedx.json")
    try:
        source = (args.site_packages or args.pip_inspect).absolute()
        target = args.output.absolute()
        check_path(source)
        if args.site_packages:
            if not source.is_dir() or target.resolve().is_relative_to(source.resolve()):
                parser.error("Choose a site-packages directory and an output outside it")
        elif source.suffix.lower() != ".json" or not source.is_file():
            parser.error("Expected a pip inspect report (*.json)")
        bom = read_environment(source, python_version=args.python_version, explicit_inspect=bool(args.pip_inspect))
        meta = bom.pop("depreach")
        bom["metadata"]["properties"] = [
            {"name": "depreach:" + name, "value": value}
            for name, value in (("provider", meta["provider"]), ("input_sha256", meta["input_sha256"]),
                                ("completeness", meta["completeness"]), ("reasons", ",".join(meta["reasons"])))
        ]
        _save_new(target, json.dumps(bom, ensure_ascii=False, indent=2).encode())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"DepReach inventory error ({type(exc).__name__})", file=sys.stderr)
        return 4
    total = len(bom["components"])
    identified = sum(bool(c.get("purl")) for c in bom["components"])
    label = "component" if total == 1 else "components"
    print(f"DepReach inventory | {total} {label} | {identified} with PURL | "
          f"{total - identified} without PURL | {meta['completeness']}")
    return 0 if identified else 3


if __name__ == "__main__":
    sys.exit(main())
