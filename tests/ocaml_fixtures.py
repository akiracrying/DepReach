"""Small offline switch selections and authored OCaml typed call projections."""
import hashlib

from tests.test_ci import advisory, read, write


PURL = "pkg:opam/codec@1.2.3"
GATEWAY = "pkg:opam/gateway@2.0"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def call(module, name, arguments=1, line=1):
    return {"kind": "call", "module": module, "name": name, "arguments": arguments,
            "interface_digest": fingerprint(module + ".cmi"), "line": line}


def function(name, body, arity=1, line=1):
    return {"name": name, "arity": arity, "line": line, "body": body}


def module(name, *functions, entry=False):
    return {"module": name, "source_digest": fingerprint(name + ".ml"),
            "interface_digest": fingerprint(name + ".cmi"), "entry": entry, "functions": list(functions)}


def approve(root):
    """Simulate a fresh independent review after changing a test fixture."""
    build = read(root / "opam.json")
    build["selection_sha256"] = sha(root / "inventory/opam-switch.export")
    write(root / "opam.json", build)
    review = read(root / "review.json")
    review.update(opam_build_sha256=sha(root / "opam.json"), calls_sha256=sha(root / "calls.json"))
    write(root / "review.json", review)


def prepare(tmp_path, case="transitive", version="5.4.1"):
    inventory = tmp_path / "inventory"
    inventory.mkdir(parents=True)
    roots = '"gateway.2.0"'
    main = call("Gateway", "forward", line=2)
    target = {"module": "Codec", "name": "bad", "arity": 1, "purl": PURL, "advisory": "TEST-1"}
    if case == "direct":
        roots += ' "codec.1.2.3"'
        main = call("Codec", "bad", line=2)
    elif case == "unused":
        main = {"kind": "pure"}
    elif case in ("deferred", "higher", "partial"):
        reasons = {"deferred": "deferred_argument", "higher": "higher_order", "partial": "partial_application"}
        main = {"kind": "gap", "reason": reasons[case]}
    elif case == "missing":
        main = call("Other", "forward", line=2)
    elif case == "unrelated":
        target["advisory"] = "TEST-2"
    else:
        assert case == "transitive"
    (inventory / "opam-switch.export").write_text(f"""opam-version: "2.0"
compiler: [ "ocaml-base-compiler.{version}" ]
roots: [ {roots} ]
installed: [ "gateway.2.0" "codec.1.2.3" "ocaml-base-compiler.{version}" ]
""", encoding="utf-8")
    build = write(tmp_path / "opam.json", {
        "schema": 1, "repository": "https://opam.ocaml.org",
        "packages": [{"name": "gateway", "version": "2.0", "opam_sha256": "1" * 64},
                     {"name": "codec", "version": "1.2.3", "opam_sha256": "2" * 64},
                     {"name": "ocaml-base-compiler", "version": version, "opam_sha256": "3" * 64}],
        "edges": [{"from": "gateway.2.0", "to": "codec.1.2.3"}]})
    modules = [module("Main", function("@init", main, 0, 2), entry=True),
               module("Gateway", function("forward", call("Codec", "bad")),
                      function("pair", call("Codec", "bad", line=2), 2, 2)),
               module("Codec", function("bad", {"kind": "pure"}))]
    capture = write(tmp_path / "calls.json", {"format": "depreach.ocaml.calls", "schema_version": 1,
                                              "ocaml_version": version, "modules": modules})
    owners = [{"module": "Gateway", "purl": GATEWAY}, {"module": "Codec", "purl": PURL}]
    catalog = write(tmp_path / "review.json", {"format": "depreach.ocaml.review", "schema_version": 1,
                                              "compiler": f"pkg:opam/ocaml-base-compiler@{version}",
                                              "entry": "Main", "owners": owners, "targets": [target]})
    approve(tmp_path)
    snapshot = write(tmp_path / "osv.json", [advisory("opam", "codec", "1.2.4")])
    return [str(inventory), "--offline", "--advisories", str(snapshot), "--opam-build", str(build),
            "--ocaml-calls", str(capture), "--ocaml-reviewed-targets", str(catalog),
            "--fail-on", "any", "-o", str(tmp_path / "out")]
