"""Build a synthetic, offline Pub project for the trusted Dart analyzer checks."""
import hashlib
import os
from pathlib import Path
import subprocess

from tests.test_ci import write
from tests.test_ci_mobile import record
from tests.test_pub_native import _package


DART = Path(os.environ.get("DEPREACH_DART_BINARY", ""))
TOOL = Path(__file__).resolve().parents[1] / "tools/dart_capture"
PACKAGES = f"--packages={TOOL / '.dart_tool/package_config.json'}"
GATEWAY = "package:gateway/gateway.dart"
CODEC = "package:codec/codec.dart"
PRIVATE = "private_harness"
COMMENT = "// private_marker \U0001f331\r\n"
SOURCES = {
    CODEC: COMMENT + "void encode() {}\r\n",
    GATEWAY: COMMENT + f"import '{CODEC}' as api;\r\n"
             "void forward() => api.encode();\r\n"
             "void encode() {}\r\n",
    "bin/main.dart": COMMENT + f"import '{GATEWAY}' as bridge;\r\n"
                     "void main() {\r\n  bridge.forward();\r\n}\r\n",
    "bin/unused.dart": COMMENT + f"import '{GATEWAY}' as bridge;\r\n"
                       "void main() => bridge.encode();\r\n",
    "bin/dynamic.dart": COMMENT + f"import '{GATEWAY}' as bridge;\r\n"
                        "dynamic item;\r\nvoid main() { item.encode(); bridge.forward(); }\r\n",
    "bin/invalid.dart": "void main() { missing(); }\r\n",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def offset(uri, token):
    source = SOURCES[uri]
    return len(source[:source.index(token)].encode("utf-16-le")) // 2


def dart(root, *args, cwd=None, check=True):
    home = root / "home"
    home.mkdir(exist_ok=True)
    env = {key: str(home) for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR")}
    env.update({key: os.environ[key] for key in ("SYSTEMROOT", "SYSTEMDRIVE") if key in os.environ})
    env.update(PATH=str(DART.parent), DART_SUPPRESS_ANALYTICS="true", CI="true", PUB_ENVIRONMENT="bot",
               PUB_CACHE=str(root / "cache"), LANG="C.UTF-8", https_proxy="http://127.0.0.1:1",
               http_proxy="http://127.0.0.1:1")
    return subprocess.run([DART, *args], cwd=cwd or root, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=None if check else subprocess.PIPE, check=check, timeout=120)


def prepare(root):
    """Use only the synthetic package contents below. No target is executed."""
    cache = root / "cache"
    for name in ("codec", "gateway", "dev_helper"):
        home = cache / f"hosted/pub.dev/{name}-1.2.3"
        _package(home, name, "dependencies:\n  codec: ^1.2.0\n" if name == "gateway" else "", version="1.2.3")
        (home / "lib").mkdir()
        code = SOURCES.get(f"package:{name}/{name}.dart", "void encode() {}\r\n")
        source = home / f"lib/{name}.dart"
        source.write_bytes(code.encode("utf-8"))
        # Synthetic cache metadata. No registry archive is downloaded.
        sha = cache / f"hosted-hashes/pub.dev/{name}-1.2.3.sha256"
        sha.parent.mkdir(parents=True, exist_ok=True)
        sha.write_text(digest(source), encoding="ascii")
    app = root / "app"
    _package(app, PRIVATE, "dependencies:\n  gateway: ^1.2.0\ndev_dependencies:\n  dev_helper: ^1.2.0\n")
    (app / "bin").mkdir()
    for uri, source in SOURCES.items():
        if uri.startswith("bin/"):
            (app / uri).write_bytes(source.encode("utf-8"))

    dart(root, "pub", "get", "--offline", "--no-example", cwd=app)
    lock = digest(app / "pubspec.lock")
    deps = root / "deps.json"
    deps.write_bytes(dart(root, "pub", "deps", "--json", cwd=app).stdout)
    assert lock == digest(app / "pubspec.lock")
    write(root / "build.json", {"schema": 1, "lock_sha256": lock, "manifest_sha256": digest(app / "pubspec.yaml"),
                                "deps_sha256": digest(deps)})
    inventory = root / "inventory"
    inventory.mkdir()
    for name in ("pubspec.lock", "pubspec.yaml"):
        (inventory / name).write_bytes((app / name).read_bytes())
    write(root / "advisories.json", [dict(record("Pub", name), id=f"TEST-{name}")
                                    for name in ("codec", "dev_helper")])
    return root


def compile_tool(root):
    """Compile the trusted producer once, before inspecting any app files."""
    dart(root, "compile", "kernel", PACKAGES, "-o", root / "capture.dill", TOOL / "bin/capture.dart")


def capture(root, destination, entry, *packages, check=True, approval=None, app=None):
    return dart(root, PACKAGES, root / "capture.dill", app or root / "app", approval or root / "build.json",
                destination, entry, *packages, check=check)


def approve(root, destination, entry):
    """Pin an independently specified function in the authored codec source."""
    write(destination / "review.json", {
        "format": "depreach.dart.review", "schema_version": 1,
        "pub_build_sha256": digest(root / "build.json"),
        "calls_sha256": digest(destination / "calls.json"),
        "entry": {"uri": entry, "offset": offset(entry, "main()")},
        "targets": [{"purl": "pkg:pub/codec@1.2.3", "advisory": "TEST-codec", "uri": CODEC,
                     "offset": offset(CODEC, "encode()"), "symbol": "encode",
                     "sha256": hashlib.sha256(SOURCES[CODEC].encode()).hexdigest()}],
    })


def arguments(root, destination, output):
    return [str(root / "inventory"), "--offline", "--fail-on", "any", "--advisories", str(root / "advisories.json"),
            "--pub-deps", str(root / "deps.json"), "--pub-build", str(root / "build.json"),
            "--dart-calls", str(destination / "calls.json"), "--dart-sources", str(destination / "sources"),
            "--dart-reviewed-targets", str(destination / "review.json"), "-o", str(output)]
