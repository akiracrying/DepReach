"""Authored Deno locks with independently selected public npm components."""
import base64
import hashlib

from tests.test_ci import advisory, read, write


PURL = "pkg:npm/codec@1.2.3"
GATEWAY = "gateway@2.0.0"
CODEC = "codec@1.2.3"
ROOT = "npm:gateway@^2"


def integrity(identifier):
    return "sha512-" + base64.b64encode(hashlib.sha512(identifier.encode()).digest()).decode()


def package(identifier, *deps):
    return {"integrity": integrity(identifier), **({"dependencies": list(deps)} if deps else {})}


def approval(lock, packages, roots):
    return {"schema": 1, "registry": "https://registry.npmjs.org",
            "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            "packages": [{"id": name, "integrity": data["integrity"]} for name, data in packages.items()],
            "roots": roots}


def prepare(tmp_path, case="transitive"):
    inventory = tmp_path / "inventory"
    data = {"version": "5", "specifiers": {ROOT: "2.0.0"}, "npm": {
        GATEWAY: package(GATEWAY, "alias@npm:" + CODEC), CODEC: package(CODEC)}}
    roots = [] if case == "unknown" else [ROOT]
    if case == "conflicting":
        data["specifiers"]["npm:second@1"] = "1.0.0"
        data["npm"]["second@1.0.0"] = package("second@1.0.0", "codec@1.2.4")
        data["npm"]["codec@1.2.4"] = package("codec@1.2.4")
        roots.append("npm:second@1")
    else:
        assert case in {"transitive", "unknown", "excluded"}
    lock = write(inventory / "deno.lock", data)
    selected = data["npm"] if case != "excluded" else {GATEWAY: data["npm"][GATEWAY]}
    build = write(tmp_path / "approval.json", approval(lock, selected, roots))
    snapshot = write(tmp_path / "osv.json", [advisory("npm", "codec", "1.2.4")])
    return [str(inventory), "--offline", "--advisories", str(snapshot), "--deno-build", str(build),
            "--fail-on", "any", "-o", str(tmp_path / "out")]
