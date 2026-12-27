"""Reproducible, inert RubyGems packages for offline checks."""
import gzip
import hashlib
import io
import json
import re
import tarfile


def _tar(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as stream:
        for path, data in entries:
            item = tarfile.TarInfo(path)
            item.size = len(data)
            stream.addfile(item, io.BytesIO(data))
    return buffer.getvalue()


def _compress(data):
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as stream:
        stream.write(data)
    return buffer.getvalue()


def _requirement(value, indent):
    lines = ["!ruby/object:Gem::Requirement", " " * indent + "requirements:"]
    for term in value.split(","):
        match = re.fullmatch(r"(~>|!=|>=|<=|=|<|>)? *(.+)", term.strip())
        lines.extend([" " * indent + "  -", " " * indent + "    - " + json.dumps(match[1] or "="),
                      " " * indent + "    - !ruby/object:Gem::Version",
                      " " * indent + "      version: " + json.dumps(match[2])])
    return "\n".join(lines)


def _metadata(name, version, require, ruby, rubygems):
    dependencies = []
    for dep, constraint in sorted(require.items()):
        spec = _requirement(constraint, 6)
        dependencies.extend(["  - !ruby/object:Gem::Dependency", "    name: " + json.dumps(dep),
                             "    requirement: " + spec, "    type: :runtime", "    prerelease: false",
                             "    version_requirements: " + spec])
    return "\n".join([
        "--- !ruby/object:Gem::Specification", "name: " + json.dumps(name),
        "version: !ruby/object:Gem::Version", "  version: " + json.dumps(version), "platform: ruby",
        "authors: [DepReach]", "bindir: bin", "cert_chain: []",
        "dependencies:" if require else "dependencies: []", *dependencies, "executables: []", "extensions: []",
        "extra_rdoc_files: []", "files: [lib/fixture.rb]", "licenses: []", "metadata: {}", "rdoc_options: []",
        "require_paths: [lib]", "required_ruby_version: " + _requirement(ruby, 2),
        "required_rubygems_version: " + _requirement(rubygems, 2), "requirements: []",
        "rubygems_version: 4.1.4", "specification_version: 4", "summary: Offline fixture", "test_files: []", "",
    ]).encode()


def _package(metadata, data):
    entries = [("metadata.gz", _compress(metadata)), ("data.tar.gz", _compress(data))]
    checksums = ["---"]
    for algorithm in ("SHA256", "SHA512"):
        checksums.append(algorithm + ":")
        for path, payload in entries:
            checksums.append(f"  {path}: {hashlib.new(algorithm.lower(), payload).hexdigest()}")
    return _tar([*entries, ("checksums.yaml.gz", _compress(("\n".join(checksums) + "\n").encode()))])


def archive(name, version, require=None, *, ruby=">= 0", rubygems=">= 0"):
    metadata = _metadata(name, version, require or {}, ruby, rubygems)
    return _package(metadata, _tar([("lib/fixture.rb", b"# Offline fixture\n")]))
