"""Exercise the installed selector and pull only the approved checker for the next Linux tests."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def fixture(app, profile):
    if profile == "unittest":
        (app / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
        (app / "test_app.py").write_text(
            "import unittest\nclass Test(unittest.TestCase):\n    def test_feature(self):\n        assert False\n",
            encoding="utf-8")
    elif profile == "npm":
        root = {"name": "app", "private": True, "dependencies": {"demo": "^1.0.0"}}
        release = {"version": "1.0.1", "resolved": "https://registry.npmjs.org/demo/-/demo-1.0.1.tgz",
                   "integrity": "sha512-" + base64.b64encode(b"a" * 64).decode()}
        lock = {"lockfileVersion": 3, "packages": {"": root, "node_modules/demo": release}}
        (app / "package.json").write_text(json.dumps(root), encoding="utf-8")
        (app / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        (app / "app.test.cjs").write_text("const test = require('node:test'); test('fake', () => {});\n",
                                          encoding="utf-8")
    else:
        raise ValueError("Unexpected checker profile")


def main(profile, image):
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        work = Path(folder)
        app = work / "checkout"
        app.mkdir()
        fixture(app, profile)
        command = [sys.executable, "-I", "-m", "scripts.action_autofix", str(app)]
        clean = {"HOME": str(work), "PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": str(Path(sys.base_prefix) / "lib")}
        preview = json.loads(subprocess.check_output(command, cwd=work, env=clean, timeout=60))
        assert preview["profile"] == profile and preview["image"] == image
        assert json.loads(subprocess.check_output([*command, "--pull"], cwd=work, env=clean, timeout=210)) == preview


if __name__ == "__main__":
    main(*sys.argv[1:])
