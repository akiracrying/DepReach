"""Compare authored Carton snapshots and module constraints with Perl's native models."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import polyglot
from scripts.discovery import DependencyPaths


_PERL = os.environ.get("DEPREACH_PERL_BINARY")
_LIB = os.environ.get("DEPREACH_CARTON_LIB")
pytestmark = pytest.mark.skipif(_LIB is None, reason="requires explicitly provisioned Perl and Carton v1.0.35")
_ORACLE = r"""
use strict;
use warnings;
use Carton;
use Carton::Snapshot::Parser;
use CPAN::Meta::Requirements;
use JSON::PP;
die "Unexpected Carton version" unless "$Carton::VERSION" eq "v1.0.35";

my $input = decode_json(do { local $/; <STDIN> });
if (exists $input->{cases}) {
    my @decisions;
    for my $pair (@{$input->{cases}}) {
        my ($version, $condition) = @$pair;
        my $reqs = CPAN::Meta::Requirements->new;
        $reqs->add_string_requirement("Example::Codec", $condition);
        push @decisions, $reqs->accepts_module("Example::Codec", $version)
            ? JSON::PP::true : JSON::PP::false;
    }
    print encode_json(\@decisions);
    exit;
}

# Keep only the parser's in-memory callbacks. Never load a cpanfile.
{
    package Snapshot;
    sub version { $_[0]->{version} = $_[1] }
    sub add_distribution { push @{$_[0]->{dists}}, $_[1] }
}
my $snapshot = bless { dists => [] }, "Snapshot";
Carton::Snapshot::Parser->new->parse($input->{lock}, $snapshot);
die "Unexpected snapshot version" unless $snapshot->{version} eq "1.0";
my $roots = CPAN::Meta::Requirements->new;
for my $root (@{$input->{roots}}) {
    $roots->add_string_requirement($root->{module}, $root->{requirement});
}
my (%items, %providers);
my %checks = (app => $roots);
for my $dist (@{$snapshot->{dists}}) {
    $checks{$dist->name} = $dist->requirements;
    $items{$dist->name} = {
        pathname => $dist->pathname,
        provides => { map { $_ => $dist->version_for($_) } keys %{$dist->provides} },
        requires => [sort $dist->required_modules],
    };
}
for my $owner (keys %checks) {
    my $reqs = $checks{$owner};
    for my $module ($reqs->required_modules) {
        my @matches;
        for my $dist (@{$snapshot->{dists}}) {
            next unless $dist->provides_module($module);
            my $ok = $reqs->accepts_module($module, $dist->version_for($module));
            push @matches, [$dist->name, $ok ? JSON::PP::true : JSON::PP::false];
        }
        $providers{$owner}{$module} = \@matches;
    }
}
print encode_json({items => \%items, providers => \%providers});
"""


def _native(tmp_path, **payload):
    assert _PERL and Path(_PERL).is_absolute() and Path(_PERL).is_file()
    assert _LIB and Path(_LIB).is_absolute() and Path(_LIB).is_dir()
    env = {k: str(tmp_path) for k in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR")}
    env.update({k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ})
    env.update(PATH=str(Path(_PERL).parent), LANG="C", LC_ALL="C")
    result = subprocess.run([_PERL, "-I", _LIB, "-e", _ORACLE], cwd=tmp_path, env=env,
                            input=json.dumps(payload).encode(), stdout=subprocess.PIPE, timeout=30, check=True)
    return json.loads(result.stdout)


def test_native_requirement_boundaries(tmp_path):
    from scripts.carton_lock import satisfies

    versions = ["0", "0.0", "0.001", "0.1", "1", "1.0", "1.02", "1.2", "1.002", "1.02_01",
                "1.002003", "1.002004", "1.2.3", "v1.2.3", "v1.2.03", "1.20", "2.0", "5.010001",
                "v5.10.1", "v5.40.0", "20250401"]
    conditions = [op + v for op, v in product(("", "== ", "!= ", "< ", "<= ", "> ", ">= "), versions)]
    conditions += [">= 1.002, < 1.02", "> 1, <= 2.0, != v1.2.3", ">= 1.002003, != 1.002004"]
    cases = [*product(versions, conditions), ("undef", "0")]
    expected = _native(tmp_path, cases=cases)
    for (version, condition), verdict in zip(cases, expected, strict=True):
        assert satisfies(version, condition) is verdict, (version, condition)


def _fixture(case):
    codec = "Example::Codec"
    gateway = "Example::Gateway"
    modules = {codec: "2.003", "Example::Alias": "v1.2.3"}
    requests = {codec: ">= 2.001, < 3"}
    roots = {gateway: "== 0.901"}
    if case == "alias":
        requests["Example::Alias"] = "== 1.002003"
    if case == "missing":
        requests["Other::Module"] = "0"
    if case == "self":
        requests[gateway] = "0.9"
    if case == "undef":
        modules[codec], requests[codec] = "undef", "0"
    if case == "wrong_edge":
        requests[codec] = "== 1.02"
    if case == "wrong_alias":
        requests["Example::Alias"] = "== 1.2"
    if case == "wrong_root":
        roots[gateway] = "== 3.0"
    if case == "no_root":
        roots = {}
    if case == "direct":
        roots = {codec: "2.003"}
    if case == "two_roots":
        roots["Example::Alias"] = "== v1.2.3"
    if case == "missing_root":
        roots = {"Unlisted::Module": "0"}
    dists = [
        ("Example-Gateway-3.0", {gateway: "0.901"}, requests),
        ("Example-Codec-1.02", modules, {"Wire": "1.002003"}),
        ("Example-Wire-0.1", {"Wire": "v1.2.3"}, {"perl": "5.010001"}),
    ]
    if case.startswith("ambiguous"):
        module = gateway if case == "ambiguous_root" else codec
        dists.append(("Example-Shadow-1.0", {module: "0.901" if module == gateway else "2.003"}, {}))
    if case == "reordered":
        dists.reverse()
    lines = ["# carton snapshot format: version 1.0", "DISTRIBUTIONS"]
    for dist, provides, requirements in dists:
        prefix = "W/WR/WRITER" if dist == "Example-Wire-0.1" else "D/DE/DEMO"
        lines += [f"  {dist}", f"    pathname: {prefix}/{dist}.tar.gz", "    provides:"]
        lines += [f"      {m} {v}" for m, v in sorted(provides.items())]
        lines += ["    requirements:"]
        lines += [f"      {m} {v}" for m, v in sorted(requirements.items())]
    newline = "\r\n" if case == "crlf" else "\n"
    return newline.join([*lines, ""]), [{"module": m, "requirement": v} for m, v in roots.items()]


def _selection(tmp_path, case):
    text, roots = _fixture(case)
    native = _native(tmp_path, lock=text, roots=roots)
    packages, selected = [], {}
    omitted = {"omit_bridge": "Example-Codec-1.02", "omit_leaf": "Example-Wire-0.1",
               "ambiguous_excluded": "Example-Shadow-1.0"}
    for dist, item in native["items"].items():
        if dist == omitted.get(case):
            continue
        name, version = dist.rsplit("-", 1)
        author = item["pathname"].split("/")[2]
        purl = f"pkg:cpan/{name}@{version}?author={author}"
        selected[dist] = purl
        packages.append({"purl": purl, "pathname": item["pathname"]})
    approval = {"schema": 1, "snapshot_sha256": sha256(text.encode()).hexdigest(),
                "registry": "https://www.cpan.org/", "packages": packages, "roots": roots}
    return text, native, selected, (approval, sha256(json.dumps(approval).encode()).hexdigest())


@pytest.mark.parametrize("case", ["transitive", "direct", "two_roots", "no_root", "crlf", "alias",
                                  "self", "missing", "undef", "omit_bridge", "omit_leaf", "reordered"])
def test_native_module_resolution(tmp_path, case):
    from scripts import carton_build, carton_lock

    text, native, selected, approval = _selection(tmp_path, case)
    parsed = carton_lock.read_lock(text)
    assert parsed.keys() == native["items"].keys()
    for name, item in native["items"].items():
        if name in selected:
            assert parsed[name]["purl"] == selected[name]
        assert parsed[name]["pathname"] == item["pathname"]
        assert parsed[name]["provides"] == item["provides"]
        assert sorted(parsed[name]["requirements"]) == item["requires"]

    inv = polyglot._Inventory("carton", include_dev=True)
    bom, inventory, _ = carton_build.project(inv, text, text.encode(), approval=approval)
    components = {item["purl"]: item for item in bom["components"]}
    assert sorted(components) == sorted(selected.values())
    refs = {name: components[purl]["bom-ref"] for name, purl in selected.items()}
    links = {name: {} for name in selected}
    roots, missing = {}, 0
    for owner, requirements in native["providers"].items():
        if owner != "app" and owner not in selected:
            continue
        for module, providers in requirements.items():
            if not providers or providers[0][0] not in selected:
                assert owner != "app"
                missing += 1
                continue
            (child, accepted), = providers
            assert accepted
            if owner == "app":
                roots.setdefault(child, []).append(module)
            elif owner != child:
                links[owner].setdefault(child, []).append(module)
    assert inventory["carton_counts"]["missing"] == missing
    paths = DependencyPaths(bom, provider="carton")
    expected = {name: [name] for name in roots}
    for _ in range(len(selected)):
        for name, path in list(expected.items()):
            for child in links[name]:
                expected.setdefault(child, [*path, child])
    for name, purl in selected.items():
        details = carton_build.details(components[purl])
        assert details["root_modules"] == sorted(roots.get(name, []))
        assert details["pathname_sha256"] == sha256(native["items"][name]["pathname"].encode()).hexdigest()
        assert carton_build.links(components[purl]) == {
            refs[child]: sorted(modules) for child, modules in links[name].items()}
        path = paths.path(refs[name])
        assert path["status"] == ("resolved" if name in expected else "unknown")
        assert [step["purl"] for step in path["steps"]] == [selected[n] for n in expected.get(name, [])]
        route = expected.get(name, [])
        for i, step in enumerate(path["steps"]):
            modules = roots[route[i]] if i == 0 else links[route[i-1]][route[i]]
            assert step["carton_modules"] == sorted(modules) and step["omitted_modules"] == 0


@pytest.mark.parametrize("case", ["wrong_edge", "wrong_alias", "wrong_root", "missing_root",
                                  "ambiguous_edge", "ambiguous_root", "ambiguous_excluded"])
def test_native_invalid_module_selection(tmp_path, case):
    from scripts import carton_build

    text, native, _, approval = _selection(tmp_path, case)
    candidates = [p for reqs in native["providers"].values() for name, p in reqs.items() if name != "perl"]
    if case.startswith("ambiguous"):
        assert any(len(p) > 1 for p in candidates)
    elif case == "missing_root":
        assert native["providers"]["app"]["Unlisted::Module"] == []
    else:
        assert any(len(p) == 1 and not p[0][1] for p in candidates)
    inv = polyglot._Inventory("carton", include_dev=True)
    with pytest.raises(ValueError):
        carton_build.project(inv, text, text.encode(), approval=approval)
