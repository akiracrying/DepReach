"""Create and scan an isolated synthetic monorepo. No checkout or API keys required."""
import argparse
import base64
import hashlib
import json
from pathlib import Path

from scripts import ci, watch
from scripts.discovery import check_path
from scripts.scan_summary import write_json


def _advisory(key, ecosystem, name, severity, version, fix=None):
    affected = {"package": {"ecosystem": ecosystem, "name": name}, "versions": [version]}
    if fix:
        affected["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fix}]}]
    return {"id": key, "affected": [affected], "database_specific": {"severity": severity},
            "summary": "Synthetic demonstration only. No real vulnerability is asserted."}


def _npm_release(version):
    token = base64.b64encode(hashlib.sha512(version.encode()).digest()).decode()
    url = f"https://registry.npmjs.org/demo-leaf/-/demo-leaf-{version}.tgz"
    return {"name": "demo-leaf", "version": version, "dist": {"tarball": url, "integrity": "sha512-" + token}}


def _fixture(root):
    project, data = root / "example", root / "data"
    (project / "api").mkdir(parents=True)
    (project / "api/requirements.txt").write_bytes(b"demo-client==1.0.0\n")
    (project / "worker").mkdir()
    (project / "worker/go.mod").write_text("module example.org/demo\nrequire example.org/helper v1.0.0\n",
                                           encoding="utf-8")
    parents = ["demo-charts", "demo-export"]
    app = {"name": "example", "dependencies": {name: "1.0.0" for name in parents}}
    locked = {"": app}
    original = _npm_release("2.0.0")["dist"]
    for parent in parents:
        path = "node_modules/" + parent
        locked[path] = {"version": "1.0.0", "dependencies": {"demo-leaf": "^2.0.0"}}
        locked[path + "/node_modules/demo-leaf"] = {
            "version": "2.0.0", "resolved": original["tarball"], "integrity": original["integrity"]}
    write_json(project / "web/package.json", app)
    write_json(project / "web/package-lock.json", {"lockfileVersion": 3, "packages": locked})
    advisories = [
        _advisory("EXAMPLE-PY", "PyPI", "demo-client", "HIGH", "1.0.0", "1.0.1"),
        _advisory("EXAMPLE-JS", "npm", "demo-leaf", "CRITICAL", "2.0.0", "2.1.0"),
        _advisory("EXAMPLE-GO", "Go", "example.org/helper", "MEDIUM", "1.0.0"),
    ]
    write_json(data / "advisories.json", advisories)
    write_json(data / "pypi.json", [{"info": {"name": "demo-client", "version": "1.0.1",
                                             "requires_dist": [], "requires_python": ">=3.9", "yanked": False},
                                     "urls": [{"packagetype": "bdist_wheel", "yanked": False,
                                               "filename": "demo_client-1.0.1-py3-none-any.whl"}]}])
    write_json(data / "npm.json", [_npm_release("2.1.0")])
    write_json(data / "later.json", advisories + [
        _advisory("EXAMPLE-LATER", "npm", "demo-charts", "LOW", "1.0.0", "1.0.1")])
    return project, data


def _review_before_updates(root, options):
    """Keep the original inventory separate from the run that applies updates."""
    from scripts import ci_explain
    original = root / "original"
    if status := ci.main([*options, "-o", str(original)]):
        return status
    return ci_explain.main([str(original), "--scope", "dependencies", "--dry-run",
                            "--provider", "openai", "--model", "offline-preview",
                            "--output", str(root / "dependency-review.json"),
                            "--html", str(root / "dependency-review.html")])


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach demo", description=__doc__, allow_abbrev=False)
    parser.add_argument("--extended", action="store_true",
                        help="Include Cargo, Python API migration, a temporary control and a four-service fleet view")
    parser.add_argument("--ai-preview", action="store_true",
                        help="With --extended, preview anonymized dependency paths offline. No key or model call.")
    parser.add_argument("--output", "-o", type=Path, required=True, help="A new directory for the example and reports")
    args = parser.parse_args(argv)
    if args.ai_preview and not args.extended:
        parser.error("--ai-preview requires --extended")
    root = args.output.absolute()
    check_path(root, allow_missing=True)
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=False)
    except OSError:
        parser.error("Expected a writable new directory")
    print("DepReach demo uses synthetic inputs and offline snapshots. No packages will be installed.")
    project, data = _fixture(root)
    options = [str(project), "--offline", "--advisories", str(data / "advisories.json")]
    if args.ai_preview:
        if status := _review_before_updates(root, options):
            return status
    first = ci.main([*options, "--releases", str(data / "pypi.json"), "--npm-releases", str(data / "npm.json"),
                     "--apply", "-o", str(root / "before")])
    if first:
        return first
    second = ci.main([*options, "-o", str(root / "after")])
    if second:
        return second
    third = watch.main([str(root / "after"), "--offline", "--advisories", str(data / "later.json"),
                        "-o", str(root / "watch")])
    if third:
        return third
    before, after = [json.loads((root / side / "summary.json").read_bytes()) for side in ("before", "after")]
    events = json.loads((root / "watch/watch.json").read_bytes())["events"]
    success = (before["findings"] == 3 and after["findings"] == 1 and len(before["applied"]) == 2
               and [e["kind"] for e in events] == ["new_advisory"])
    print(f"Demo | {before['findings']} initial findings | {len(before['applied'])} files updated | "
          f"{after['findings']} still open | {len(events)} new watch events")
    if not success:
        return 4
    if args.extended:
        from scripts.demo_extended import run, run_fleet
        from scripts.demo_report import write_overview
        if status := run(root):
            return status
        try:
            if status := run_fleet(root):
                return status
            write_overview(root, ai_preview=args.ai_preview)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            print("Extended demo could not create or validate the fleet overview or supporting reports.")
            return 4
        print("Open " + ascii(str(root / "index.html")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
