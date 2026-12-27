"""Reproduce a locked selection with RubyGems using only inert, anonymous metadata."""
from dataclasses import dataclass
from graphlib import TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from scripts import ruby_inputs
from scripts.discovery import check_path, declaration_bytes


_MAX_PACKAGES = 128
_MAX_EDGES = 2048
_RELEASE = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
# Only the fixed driver and a sanitized JSON projection enter the interpreter.
# InstalledSpecification wraps an in-memory object. No installed gem set,
# project declaration, gemspec, archive or remote source is consulted.
_DRIVER = r"""
require "json"
require "rubygems"

class Selection < Gem::Resolver::Set
  def initialize(records)
    super()
    self.remote = false
    @packages = {}
    records.each do |row|
      spec = Gem::Specification.new do |s|
        s.name = row.fetch("name")
        s.version = row.fetch("version")
        s.required_ruby_version = row.fetch("ruby").split(", ")
        s.required_rubygems_version = row.fetch("rubygems").split(", ")
        row.fetch("require").each do |name, requirement|
          s.add_runtime_dependency(name, *requirement.split(", "))
        end
      end
      exit 2 unless spec.required_ruby_version.satisfied_by?(Gem.ruby_version)
      exit 2 unless spec.required_rubygems_version.satisfied_by?(Gem.rubygems_version)
      @packages[spec.name] = Gem::Resolver::InstalledSpecification.new(self, spec)
    end
  end

  def find_all(request)
    package = @packages[request.name]
    package && request.matches_spec?(package) ? [package] : []
  end
end

data = JSON.parse(STDIN.read)
set = Selection.new(data.fetch("packages"))
roots = data.fetch("roots").map do |name, requirement|
  Gem::Dependency.new(name, *requirement.split(", "))
end
resolved = Gem::Resolver.new(roots, set).resolve
selected = resolved.map { |r| [r.name, r.version.to_s] }.sort
File.binwrite("result.json", JSON.generate([Gem.ruby_version.to_s, Gem::VERSION, selected]))
"""


class Rejected(ValueError):
    """Stable reason that does not contain project data."""


def check(ok, code="gem_resolver_input"):
    if not ok:
        raise Rejected(code)


def requirement(value, *, ruby=False):
    """Normalize conjunction order while preserving pessimistic bound precision."""
    check(type(value) is str and 0 < len(value) <= 256 and value.isascii() and value.isprintable())
    terms = set()
    for term in value.split(","):
        match = ruby_inputs._TERM.fullmatch(term.strip())
        check(match and (not ruby or match[2].count(".") <= 2))
        check(all(part == "0" or not part.startswith("0") for part in match[2].split(".")))
        canonical = f"{match[1] or '='} {match[2]}"
        check(canonical not in terms and len(terms) < 16)
        terms.add(canonical)
    return ", ".join(sorted(terms))


def _problem(roots, records):
    check(type(roots) is dict and roots and type(records) is list and 1 <= len(records) <= _MAX_PACKAGES)
    versions = {}
    for row in records:
        check(type(row) is dict and row.keys() == {"name", "version", "require", "ruby", "rubygems"})
        name, version = row["name"], row["version"]
        check(type(name) is str and re.fullmatch(ruby_inputs._NAME, name)
              and name.lower() not in ("bundler", "rubygems-update") and name not in versions
              and type(version) is str and _RELEASE.fullmatch(version))
        versions[name] = version
    check(len(set(map(str.lower, versions))) == len(versions))
    aliases = {name: f"depreach-p{i}" for i, name in enumerate(sorted(versions))}
    remaining = _MAX_EDGES

    def links(values):
        nonlocal remaining
        check(type(values) is dict and len(values) <= remaining and values.keys() <= aliases.keys())
        remaining -= len(values)
        return {aliases[key]: requirement(values[key]) for key in sorted(values)}

    direct = links(roots)
    packages, graph = [], {}
    for row in records:
        name = aliases[row["name"]]
        graph[name] = links(row["require"])
        packages.append({"name": name, "version": row["version"], "require": graph[name],
                         "ruby": requirement(row["ruby"], ruby=True), "rubygems": requirement(row["rubygems"])})
    TopologicalSorter(graph).prepare()
    data = json.dumps({"roots": direct, "packages": packages}, separators=(",", ":"), sort_keys=True).encode("ascii")
    check(len(data) <= 1 << 20)
    return data, sorted([aliases[key], version] for key, version in versions.items())


def _local(path):
    check(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
          and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
          and not any(":" in part for part in path.parts[1:]), "gem_resolver_path")


def _identity(path):
    check_path(path)
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "gem_resolver_path")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _tool(path):
    _local(path)
    # Ubuntu supplies /usr/bin/ruby as a link to a versioned interpreter.
    if os.name == "posix" and path == Path("/usr/bin/ruby"):
        path = path.resolve(strict=True)
    name = r"ruby\.exe" if os.name == "nt" else r"ruby(?:[0-9]+\.[0-9]+)?"
    check(re.fullmatch(name, path.name) and os.access(path, os.X_OK), "gem_resolver_path")
    return path, _identity(path)


@dataclass(frozen=True)
class Runtime:
    """Keep the original executable selection for both graphs and all later checks."""
    path: Path
    binary: Path
    state: tuple
    sha256: str

    @classmethod
    def pin(cls, path):
        try:
            binary, state = _tool(path)
            digest = hashlib.sha256(declaration_bytes(binary, 128 << 20)).hexdigest()
            check((binary, state) == _tool(path), "gem_resolver_changed")
            return cls(path, binary, state, digest)
        except Rejected:
            raise
        except (ValueError, RuntimeError, OSError):
            raise Rejected("gem_resolver_path") from None

    def confirm(self):
        check(self == Runtime.pin(self.path), "gem_resolver_changed")
        return self.binary, self.state


def _environment(private):
    home, temp, empty = (private / name for name in ("home", "tmp", "bin"))
    for directory in (home, temp, empty):
        directory.mkdir(mode=0o700)
    env = dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                         "XDG_CACHE_HOME", "GEM_HOME", "GEM_PATH", "GEM_SPEC_CACHE"), str(home))
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), PATH=str(empty), LANG="C")
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return env


def _result(project, expected):
    code = "gem_resolver_output"
    target = project / "result.json"
    check([item.name for item in project.iterdir()] == [target.name], code)
    state = _identity(target)
    result = json.loads(declaration_bytes(target, 16 << 10).decode("ascii"))
    check(state == _identity(target) and type(result) is list and len(result) == 3, code)
    ruby, rubygems, selected = result
    check(type(ruby) is str and _RELEASE.fullmatch(ruby) and type(rubygems) is str
          and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}", rubygems) and selected == expected, code)
    return ruby, rubygems


def verify(ruby: Path | Runtime, roots: dict, records: list[dict]) -> tuple[str, str]:
    """Check all requirements, including runtime constraints, and the exact solved inventory."""
    try:
        data, expected = _problem(roots, records)
        runtime = ruby if isinstance(ruby, Runtime) else Runtime.pin(ruby)
        base = Path(tempfile.gettempdir())
        _local(base)
        check_path(base)
        for folder in (base, *base.parents):
            for marker in ("Gemfile", "Gemfile.lock", "gems.rb", ".bundle", ".gemrc", ".git"):
                try:
                    (folder / marker).lstat()
                except FileNotFoundError:
                    continue
                raise Rejected("gem_unsafe_temp")
        with tempfile.TemporaryDirectory(prefix="depreach-gem-", dir=base) as directory:
            private = Path(directory)
            project = private / "project"
            project.mkdir(mode=0o700)
            env = _environment(private)
            binary, _ = runtime.confirm()
            result = subprocess.run([str(binary), "--disable-gems", "--disable-rubyopt", "-e", _DRIVER],
                                    cwd=project, env=env, shell=False, check=False, input=data,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            check(result.returncode == 0, "gem_resolution_failed")
            runtime.confirm()
            return _result(project, expected)
    except Rejected:
        raise
    except subprocess.TimeoutExpired:
        raise Rejected("gem_resolver_timeout") from None
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError):
        raise Rejected("gem_resolver_input") from None
