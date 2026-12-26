"""Reproducible Maven app, dependency POMs and manifest-only JARs. No executable code."""
import hashlib
import json
from pathlib import Path
import zipfile


GROUP = "org.example.demo"
_PACKAGES = (("bridge", "1.0.0", "leaf"), ("leaf", "1.0.0", None), ("leaf", "1.0.1", None))


def _pom(artifact, version, child):
    dependencies = ""
    if child is not None:
        dependencies = f"""  <dependencies>
    <dependency>
      <groupId>{GROUP}</groupId>
      <artifactId>{child}</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
"""
    return f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>{GROUP}</groupId>
  <artifactId>{artifact}</artifactId>
  <version>{version}</version>
{dependencies}</project>
""".encode("ascii")


def _release(repo, artifact, version, child):
    folder = repo.joinpath(*GROUP.split("."), artifact, version)
    folder.mkdir(parents=True)
    name = f"{artifact}-{version}"
    pom, jar = folder / (name + ".pom"), folder / (name + ".jar")
    pom.write_bytes(_pom(artifact, version, child))
    with zipfile.ZipFile(jar, "x") as archive:
        # Keep ZIP timestamps, mode and line endings identical on all hosts.
        entry = zipfile.ZipInfo("META-INF/MANIFEST.MF")
        entry.create_system = 3
        entry.external_attr = 0o100644 << 16
        manifest = (f"Manifest-Version: 1.0\r\nImplementation-Title: {artifact}\r\n"
                    f"Implementation-Version: {version}\r\n\r\n")
        archive.writestr(entry, manifest.encode("ascii"))
    return {"groupId": GROUP, "artifactId": artifact, "version": version,
            "pom_sha256": hashlib.sha256(pom.read_bytes()).hexdigest(),
            "jar_sha256": hashlib.sha256(jar.read_bytes()).hexdigest()}


def build(root: Path, *, transitive=True) -> tuple[Path, Path, Path, Path]:
    """Make an isolated app importing either bridge -> leaf or only leaf."""
    project, repo = root / "project", root / "repository"
    project.mkdir(parents=True)
    repo.mkdir()
    (project / "pom.xml").write_bytes(_pom("app", "1.0.0", "bridge" if transitive else "leaf"))
    releases = root / "releases.json"
    releases.write_bytes(json.dumps([_release(repo, *package) for package in _PACKAGES], indent=2).encode())
    advisories = root / "advisories.json"
    advisories.write_bytes(json.dumps([{
        "id": "TEST-MAVEN-01", "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "Maven", "name": GROUP + ":leaf"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}],
    }], indent=2).encode())
    return project, repo, releases, advisories
