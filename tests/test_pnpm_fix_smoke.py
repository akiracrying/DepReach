"""Use a trusted pnpm on two frozen locks. Serve only synthetic JSON packages on loopback."""
import base64
from contextlib import contextmanager
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import threading

import pytest

from scripts import ci, pnpm_fix
from scripts.ci_data import Advisories, NpmReleases
from tests.test_ci import read, write


_PNPM = Path(os.environ.get("DEPREACH_PNPM_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _PNPM.is_absolute(), reason="requires an explicitly provisioned pnpm")
_OLD, _NEW = "1.0.0", "1.0.1"
_PARENTS = ("bridge", "wrapper")
_MANIFEST = json.dumps({"name": "fixture", "version": "1.0.0",
                        "dependencies": {parent: "1.0.0" for parent in _PARENTS}}).encode()


def _archive(manifest):
    # No JavaScript, scripts, executables or external package contents.
    body = json.dumps(manifest, sort_keys=True).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        member = tarfile.TarInfo("package/package.json")
        member.size = len(body)
        tar.addfile(member, io.BytesIO(body))
    return gzip.compress(stream.getvalue(), mtime=0)


def _packages():
    archives, records = {}, {}
    manifests = [{"name": name, "version": "1.0.0", "dependencies": {"demo": "^1.0.0"}} for name in _PARENTS]
    manifests.extend({"name": "demo", "version": version, "dependencies": {}} for version in (_OLD, _NEW))
    for package in manifests:
        name, version = package["name"], package["version"]
        path = f"/{name}/-/{name}-{version}.tgz"
        archives[path] = _archive(package)
        sri = "sha512-" + base64.b64encode(hashlib.sha512(archives[path]).digest()).decode("ascii")
        # These canonical coordinates are data for the offline DepReach snapshot.
        dist = {"tarball": "https://registry.npmjs.org" + path, "integrity": sri}
        records[f"{name}@{version}"] = {**package, "dist": dist}
    return archives, records


def _lock(records, version):
    def integrity(key):
        return records[key]["dist"]["integrity"]

    return f"""lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      bridge:
        specifier: 1.0.0
        version: 1.0.0
      wrapper:
        specifier: 1.0.0
        version: 1.0.0

packages:

  bridge@1.0.0:
    resolution: {{integrity: {integrity("bridge@1.0.0")}}}

  demo@{version}:
    resolution: {{integrity: {integrity("demo@" + version)}}}

  wrapper@1.0.0:
    resolution: {{integrity: {integrity("wrapper@1.0.0")}}}

snapshots:

  bridge@1.0.0:
    dependencies:
      demo: {version}

  demo@{version}: {{}}

  wrapper@1.0.0:
    dependencies:
      demo: {version}
""".encode()


def _project(folder, lock):
    folder.mkdir()
    (folder / "package.json").write_bytes(_MANIFEST)
    (folder / "pnpm-lock.yaml").write_bytes(lock)


def _graph(bom, version):
    origins = {bom["metadata"]["component"]["bom-ref"]: "root"}
    origins.update({c["bom-ref"]: c["purl"] for c in bom["components"]})
    parents = {f"pkg:npm/{name}@1.0.0" for name in _PARENTS}
    leaf = f"pkg:npm/demo@{version}"
    assert len(bom["components"]) == 3 and set(origins.values()) == parents | {"root", leaf}
    edges = {(origins[row["ref"]], origins[child]) for row in bom["dependencies"] for child in row["dependsOn"]}
    assert edges == {("root", parent) for parent in parents} | {(parent, leaf) for parent in parents}


def _preview(root, records):
    source, output = root / "app", root / "reports"
    before = _lock(records, _OLD)
    _project(source, before)
    releases = write(root / "releases.json", list(records.values()))
    database = write(root / "osv.json", [{"id": "TEST-1", "affected": [
        {"package": {"name": "demo", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": _NEW}]}]}]}])
    assert ci.main([str(source), "--offline", "--advisories", str(database), "--npm-releases",
                    str(releases), "-o", str(output)]) == 0
    summary = read(output / "summary.json")
    assert summary["findings"] == 1 and not summary["applied"] and not summary["errors"]
    assert (source / "pnpm-lock.yaml").read_bytes() == before and (source / "package.json").read_bytes() == _MANIFEST
    project, = summary["projects"]
    artifacts = output / project["artifacts"]
    plan = read(artifacts / "plan.json")
    instance, = plan["actions"][0]["instances"]
    assert instance["relationship"] == "transitive" and instance["root_dependency"] in _PARENTS
    assert instance["review_other_parents"] and instance["declaration_group"] == "importers"
    # Recover exact candidate bytes independently. A preview must not modify the checkout.
    candidate, proof = pnpm_fix.propose_updates(
        before, _MANIFEST, plan, lookup_release=NpmReleases(snapshot=releases).lookup,
        lookup_findings=Advisories(snapshot=database, offline=True).checked)
    assert candidate == _lock(records, _NEW), proof
    proposal = read(artifacts / "proposal.json")
    assert project["update"] == proposal["status"] == proof["status"] == "proposed"
    assert proposal["strategy"] == "pnpm_frozen_graph" and not proposal["apply_eligible"]
    assert proposal["project_tests"] == "not_run" and proposal["rescan"]["status"] == "passed"
    assert not proposal["rescan"]["remaining"] and proposal["verification"] == "metadata_only"
    assert proposal["before_sha256"] == hashlib.sha256(before).hexdigest()
    assert proposal["after_sha256"] == proposal["rescan"]["input_sha256"] == hashlib.sha256(candidate).hexdigest()
    action, = proposal["actions"]
    assert action["candidate_version"] == _NEW and action["incoming_count"] == 2 and action["dependency_count"] == 0
    _graph(read(artifacts / "sbom.json"), _OLD)
    _graph(read(artifacts / "proposed-sbom.json"), _NEW)
    return {_OLD: before, _NEW: candidate}


@contextmanager
def _registry(archives, records):
    responses, served = dict(archives), set()

    class Request(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = responses.get(self.path)
            if body is None:
                # pnpm 11 also asks about attestations. No signatures are claimed here.
                self.send_error(404)
                return
            served.add(self.path)
            self.send_response(200)
            mime = "application/octet-stream" if self.path in archives else "application/json"
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Request) as server:
        registry = f"http://127.0.0.1:{server.server_port}"
        docs = {}
        for record in records.values():
            name, version = record["name"], record["version"]
            doc = docs.setdefault(name, {"name": name, "versions": {}, "time": {}, "dist-tags": {}})
            dist = {**record["dist"], "tarball": f"{registry}/{name}/-/{name}-{version}.tgz"}
            doc["versions"][version] = {**record, "dist": dist}
            doc["dist-tags"]["latest"] = version
            doc["time"][version] = "2024-01-01T00:00:00.000Z"
        responses.update({"/" + name: json.dumps(doc).encode() for name, doc in docs.items()})
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield registry + "/"
        finally:
            server.shutdown()
            thread.join(timeout=5)
        assert archives.keys() <= served


def _runner(root, registry):
    binary = _PNPM.resolve(strict=True)
    assert binary.is_file() and binary.suffix.lower() not in {".cmd", ".bat", ".ps1"}
    node = Path(shutil.which("node") or "")
    assert node.is_absolute() and node.is_file()
    command = [node, binary] if binary.suffix in {".cjs", ".js", ".mjs"} else [binary]
    home, temp = root / "home", root / "temp"
    home.mkdir()
    temp.mkdir()
    # No user config, inherited tokens, global store or package-manager auto-install.
    env = {
        "HOME": str(home), "USERPROFILE": str(home), "PATH": str(node.parent), "CI": "true",
        "TMPDIR": str(temp), "TMP": str(temp), "TEMP": str(temp),
        "APPDATA": str(home / "appdata"), "LOCALAPPDATA": str(home / "local"),
        "XDG_DATA_HOME": str(home / "share"), "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_CACHE_HOME": str(home / "cache"), "XDG_STATE_HOME": str(home / "state"),
        "COREPACK_HOME": str(home / "corepack"), "COREPACK_ENABLE_NETWORK": "0", "PNPM_HOME": str(home / "pnpm"),
        "npm_config_userconfig": str(home / "empty.npmrc"), "npm_config_globalconfig": str(home / "global.npmrc"),
        "pnpm_config_pm_on_fail": "ignore", "pnpm_config_registry": registry, "npm_config_registry": registry,
        "npm_config_update_notifier": "false", "pnpm_config_update_notifier": "false",
        "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1",
    }
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]

    def run(cwd, *args):
        result = subprocess.run([*command, *args], cwd=cwd, env=env, timeout=60, shell=False,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert result.returncode == 0, result.stdout[-2048:].decode(errors="replace")
        return result.stdout.strip()

    assert run(root, "--version").split(b".", 1)[0].isdigit()
    return run


def test_frozen_offline_install_selects_exact_demo_under_both_parents(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The DepReach preview must use only supplied metadata")

    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    archives, records = _packages()
    locks = _preview(tmp_path, records)
    with _registry(archives, records) as registry:
        run = _runner(tmp_path, registry)
        install = ["install", "--frozen-lockfile", "--ignore-scripts", "--ignore-workspace", "--fetch-retries=0",
                   "--config.package-import-method=copy", "--store-dir", str(tmp_path / "store"),
                   "--registry=" + registry]
        for version, raw in locks.items():
            seed = tmp_path / ("prime-" + version)
            _project(seed, raw)
            run(seed, *install)
    # Both validation projects start empty, after the only registry has stopped.
    for version, raw in locks.items():
        checkout = tmp_path / ("frozen-" + version)
        _project(checkout, raw)
        run(checkout, *install, "--offline")
        assert (checkout / "pnpm-lock.yaml").read_bytes() == raw
        assert (checkout / "package.json").read_bytes() == _MANIFEST
        modules = checkout / "node_modules"
        assert not (modules / "demo").exists()
        targets = set()
        for parent in _PARENTS:
            installed = (modules / parent).resolve(strict=True)
            assert read(installed / "package.json") == {"name": parent, "version": "1.0.0",
                                                        "dependencies": {"demo": "^1.0.0"}}
            child = (installed.parent / "demo").resolve(strict=True)
            assert child.is_relative_to(modules)
            assert read(child / "package.json") == {"name": "demo", "version": version, "dependencies": {}}
            targets.add(child)
        assert len(targets) == 1
