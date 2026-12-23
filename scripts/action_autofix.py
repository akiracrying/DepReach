"""Select one built-in profile for a trusted Action before any write token is present."""
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import sys
import tempfile

from scripts import ci_profile, isolated_tests
from scripts.discovery import check_path


_PROFILES = {
    ("unittest", "python_unittest_import"): "unittest",
    ("pytest", "python_pytest_pin"): "pytest",
    ("node:test", "npm_node_test_import"): "npm",
    ("node:test", "pnpm_node_test_import"): "pnpm",
}


def select(root: Path, *, go: bool = False) -> dict:
    """Only a recognized test runner and its corresponding inventory may opt in."""
    if go is False:
        runner, reason = ci_profile.detect_profile(root)
        profile = (_PROFILES.get((runner, reason)) if type(runner) is str and type(reason) is str else None)
    else:
        from scripts import go_profile
        profile = "go" if go is True and go_profile.supported(root) is True else None
        reason = "go_module_tests"
    if not profile:
        return {"profile": None, "reason": "unsupported_project", "args": [], "image": None}
    if profile == "go":
        image = isolated_tests.GO_IMAGE
        checks = ["--allow-go", "--verify-go"]
    elif profile in ("unittest", "pytest"):
        image = isolated_tests.PYTHON_IMAGE
        checks = ["--search-alternatives", "--allow-pypi", "--verify-python", profile, "--download-wheels"]
    else:
        image = isolated_tests.NODE_IMAGE
        checks = ["--search-alternatives", "--allow-npm", "--verify-node", "--download-npm-archives"]
    args = ["--autofix-profile", profile, "--github-draft", "--verify-image", image]
    return {"profile": profile, "reason": reason, "args": args + checks, "image": image}


def _pull(root, image):
    # The Action starts this process in its private runner.temp workspace.
    # Never borrow a repository's Docker executable, registry login or context.
    work = Path.cwd()
    check_path(root)
    check_path(work)
    root = root.resolve(strict=True)
    if (not root.is_dir() or work.resolve(strict=True).is_relative_to(root)
            or image not in (isolated_tests.PYTHON_IMAGE, isolated_tests.NODE_IMAGE, isolated_tests.GO_IMAGE)
            or not isolated_tests._IMAGE.fullmatch(image)):
        raise ValueError
    docker = isolated_tests._docker(root)
    with tempfile.TemporaryDirectory(prefix="depreach-pull-", dir=work) as private:
        if isolated_tests._invoke([docker, "pull", image], Path(private), 120) != 0:
            raise ValueError


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        # This is a private machine-readable interface. An option parser's
        # default diagnostics can echo arbitrary input to the workflow log.
        if not args or tuple(args[1:]) not in ((), ("--pull",), ("--allow-go",), ("--pull", "--allow-go")):
            raise ValueError
        root = Path(args[0])
        if not root.is_absolute() or ".." in root.parts or str(root).startswith(("\\\\", "//")):
            raise ValueError
        with open(os.devnull, "w", encoding="utf-8") as sink, redirect_stdout(sink), redirect_stderr(sink):
            result = select(root, go=True) if "--allow-go" in args[1:] else select(root)
            if "--pull" in args[1:] and result["profile"] is not None:
                _pull(root, result["image"])
    except Exception:
        print("DepReach could not prepare automatic dependency checks.", file=sys.stderr)
        return 4
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
