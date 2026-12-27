"""Cross-check authored Podfile.lock projections with the pinned CocoaPods Core models."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote

import pytest

from scripts import polyglot
from scripts.discovery import DependencyPaths


_CDN = "https://cdn.cocoapods.org/"
_RUBY = os.environ.get("DEPREACH_RUBY_SMOKE_BINARY")
_LIB = os.environ.get("DEPREACH_COCOAPODS_LIB")
pytestmark = pytest.mark.skipif(_LIB is None, reason="requires explicitly provisioned Ruby and CocoaPods Core 1.17.0")
_ORACLE = r"""
require "json"
require "yaml"
require "cocoapods-core/gem_version"
require "cocoapods-core/vendor"
require "cocoapods-core/version"
require "cocoapods-core/requirement"
require "cocoapods-core/dependency"
require "cocoapods-core/lockfile"
abort "Wrong CocoaPods Core version" unless Pod::CORE_VERSION == "1.17.0"

input = JSON.parse(STDIN.read)
if input.key?("cases")
  puts JSON.generate(input.fetch("cases").map do |version, condition|
    Pod::Requirement.new(condition.split(",")).satisfied_by?(Pod::Version.new(version))
  end)
  exit
end

data = YAML.safe_load(input.fetch("lock"), permitted_classes: [Symbol], permitted_symbols: [:path])
lock = Pod::Lockfile.new(data)
versions, edges, repos, checksums = {}, {}, {}, {}
requests = lock.dependencies.dup
data.fetch("PODS").each do |row|
  spec, children = row.is_a?(Hash) ? row.first : [row, []]
  pod = Pod::Dependency.from_string(spec)
  op, version = pod.requirement.requirements.fetch(0)
  abort "Expected an exact release" unless op == "="
  versions[pod.name] = version.to_s
  dependencies = children.map { |value| Pod::Dependency.from_string(value) }
  requests.concat(dependencies)
  edges[pod.name] = dependencies.map(&:name)
  repos[pod.root_name] = lock.spec_repo(pod.root_name)
  checksums[pod.root_name] = lock.checksum(pod.root_name)
end
invalid = requests.select do |dep|
  versions.key?(dep.name) && !dep.requirement.satisfied_by?(Pod::Version.new(versions.fetch(dep.name)))
end
puts JSON.generate(versions: versions, edges: edges, repos: repos, checksums: checksums.compact,
                   roots: lock.dependencies.map(&:name), invalid: invalid.map(&:name),
                   external: lock.dependencies.select(&:external?).map(&:root_name))
"""


def _native(tmp_path, **payload):
    assert _RUBY and Path(_RUBY).is_absolute() and Path(_RUBY).is_file()
    assert _LIB and Path(_LIB).is_absolute() and Path(_LIB).is_dir()
    env = {k: str(tmp_path) for k in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR")}
    env.update({k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ})
    env.update(PATH=str(Path(_RUBY).parent), LANG="C.UTF-8")
    result = subprocess.run([_RUBY, "--disable-gems", "-I", _LIB, "-e", _ORACLE], cwd=tmp_path, env=env,
                            input=json.dumps(payload).encode(), stdout=subprocess.PIPE, timeout=30, check=True)
    return json.loads(result.stdout)


def test_native_requirement_boundaries(tmp_path):
    from scripts.cocoapods_lock import satisfies

    versions = ["0", "0.0", "0.1", "1", "1.0", "1.0.0", "1.0.1", "1.2", "1.02", "1.2.0", "1.2.3",
                "1.2.3.4", "1.2.10", "1.3", "1.9", "1.10", "2", "2.0.0", "10.1", "1.0.b2",
                "1.0.b10", "1.0.0-beta.1", "1.0.0-rc.2", "2.0.0-beta.1", "0.0.0-alpha.1"]
    operators = ["", "= ", "!= ", "< ", "<= ", "> ", ">= ", "~> "]
    conditions = [op + v for op, v in product(operators, versions)]
    conditions.extend(["", "~> 1.0, >= 1.2", ">= 1.2, < 2", ">= 1.2, != 1.2.3, <= 1.3"])
    cases = list(product(versions, conditions))
    expected = _native(tmp_path, cases=cases)
    for (version, condition), verdict in zip(cases, expected, strict=True):
        assert satisfies(version, condition) is verdict, (version, condition)


def _lock(case):
    root, child, leaf = "Gateway (~> 1.0)", "Kit/Core (>= 2, < 3)", "Codec (~> 3.2.0)"
    gateway_repo, extras = "trunk", ""
    if case == "local":
        root = "Gateway (from `../Gateway`)"
        extras = "EXTERNAL SOURCES:\n  Gateway:\n    :path: ../Gateway\n"
        gateway_repo = None
    elif case == "private":
        gateway_repo = "https://private.invalid/specs"
    elif case == "cdn":
        gateway_repo = _CDN
    elif case == "subspec_root":
        root = "Kit/Core (= 2.0)"
    elif case == "absent_child":
        leaf = "Missing (~> 3.2)"
    elif case == "wrong_root":
        root = "Gateway (>= 2)"
    elif case == "wrong_child":
        child = "Kit/Core (!= 2.0)"
    elif case == "wrong_leaf":
        leaf = "Codec (~> 3.1.0)"
    elif case == "wrong_compound":
        child = "Kit/Core (>= 2, < 2.0)"
    roots = "" if case == "no_root" else f"DEPENDENCIES:\n  - {root}\n"
    if case == "two_roots":
        roots += "  - Codec (= 3.2.1)\n"
    nodes = (f"PODS:\n  - Gateway (1.2.3):\n    - {child}\n"
             f"  - Kit/Core (2.0):\n    - {leaf}\n  - Kit/UI (2.0)\n  - Codec (3.2.1)\n")
    if case == "nested":
        nodes = nodes.replace("Kit/Core", "Kit/Core/IO+zip")
    repos = "SPEC REPOS:\n  trunk:\n    - Kit\n    - Codec\n"
    if gateway_repo:
        if gateway_repo != "trunk":
            repos += f"  {gateway_repo}:\n"
        repos += "    - Gateway\n"
    checksums = f"SPEC CHECKSUMS:\n  Gateway: {'a' * 40}\n  Kit: {'b' * 40}\n  Codec: {'c' * 40}\n"
    if case == "no_checksum":
        checksums = checksums.replace(f"  Kit: {'b' * 40}\n", "")
    return nodes + roots + repos + extras + checksums + f"PODFILE CHECKSUM: {'d' * 40}\nCOCOAPODS: 1.17.0\n"


@pytest.mark.parametrize("case", ["wrong_root", "wrong_child", "wrong_leaf", "wrong_compound"])
def test_native_contradiction(tmp_path, case):
    from scripts.cocoapods_lock import read_lock

    text = _lock(case)
    assert len(_native(tmp_path, lock=text)["invalid"]) == 1
    with pytest.raises(ValueError):
        read_lock(text)


@pytest.mark.parametrize("name", ["0x12", "0b101", "1.2e-2"])
def test_native_numeric_scalar_cannot_bind_origin(tmp_path, name):
    from scripts.cocoapods_lock import read_lock

    text = _lock("transitive").replace("Gateway", name)
    native = _native(tmp_path, lock=text)
    # Psych treats the plain repo entry and checksum key as numbers. The
    # dependency name remains a string, so CocoaPods cannot find either.
    assert name in native["versions"] and native["repos"][name] is None
    assert name not in native["checksums"]
    with pytest.raises(ValueError):
        read_lock(text)


@pytest.mark.parametrize("case", ["transitive", "subspec_root", "nested", "two_roots", "local", "private",
                                  "cdn", "absent_child", "no_root", "no_checksum", "omit_parent"])
def test_native_pods_and_selected_paths(tmp_path, case):
    from scripts import cocoapods_build, cocoapods_lock

    text = _lock(case)
    native = _native(tmp_path, lock=text)
    assert not native["invalid"]
    lock = cocoapods_lock.read_lock(text)
    assert lock["versions"] == native["versions"] and lock["checksums"] == native["checksums"]
    assert lock["roots"] == set(native["roots"]) and lock["unverified"] == 0
    assert lock["edges"] == {name: set(children) for name, children in native["edges"].items()}
    public = {key for key, repo in native["repos"].items() if repo in ("trunk", _CDN)}
    assert lock["public"] == public
    assert lock["external"] == set(native["external"]) | {
        key for key, repo in native["repos"].items() if repo and key not in public}

    selected = {}
    packages = []
    for name, version in native["versions"].items():
        pod, _, subpath = name.partition("/")
        if pod not in public or pod not in native["checksums"] or (case == "omit_parent" and name == "Kit/Core"):
            continue
        purl = f"pkg:cocoapods/{pod}@{version}" + ("#" + quote(subpath) if subpath else "")
        selected[name] = purl
        packages.append({"purl": purl, "spec_sha1": native["checksums"][pod]})
    raw = text.encode()
    approval = {"schema": 1, "lock_sha256": sha256(raw).hexdigest(), "registry": _CDN, "packages": packages}
    inv = polyglot._Inventory("cocoapods", include_dev=True)
    digest = sha256(json.dumps(approval).encode()).hexdigest()
    bom, _, _ = cocoapods_build.project(inv, text, raw, approval=(approval, digest))
    refs = {item["purl"]: item["bom-ref"] for item in bom["components"]}
    assert sorted(refs) == sorted(selected.values())
    paths = DependencyPaths(bom, provider="cocoapods")
    expected = {name: [name] for name in native["roots"] if name in selected}
    for _ in range(len(selected)):
        for parent, path in list(expected.items()):
            for child in native["edges"][parent]:
                if child in selected:
                    expected.setdefault(child, path + [child])
    for name, purl in selected.items():
        path = paths.path(refs[purl])
        assert path["status"] == ("resolved" if name in expected else "unknown")
        assert [step["purl"] for step in path["steps"]] == [selected[n] for n in expected.get(name, [])]
