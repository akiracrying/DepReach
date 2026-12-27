"""Synthetic Gleam projects with independently scoped public Hex approvals."""
import hashlib
import json

from tests.test_ci import advisory, write


PURL = "pkg:hex/codec@1.2.3"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(tmp_path, case="shared"):
    directory = tmp_path / "inventory"
    directory.mkdir(parents=True)
    main = {"gateway": ">= 1.0.0 and < 2.0.0"}
    dev = {"testkit": "~> 1.0"}
    graph = {"gateway": ["codec"], "testkit": ["codec"], "codec": []}
    skip = set()
    if case == "unknown":
        graph["gateway"] = ["private_parent"]
        graph["testkit"] = []
        graph["private_parent"] = ["adapter"]
        graph["adapter"] = ["codec"]
        skip.add("private_parent")
    elif case == "direct":
        main["codec"] = "1.2.3"
    elif case == "main":
        graph["testkit"] = []
    elif case == "dev":
        graph["gateway"] = []
    elif case == "excluded":
        skip.add("codec")
    elif case == "private":
        graph["gateway"].append("local_lib")
        graph["local_lib"] = ["codec"]
        skip.add("local_lib")
    else:
        assert case in {"shared", "raw"}
    lines = ["packages = ["]
    packages = []
    for name, requirements in graph.items():
        sha = digest(name.encode())
        if name == "local_lib":
            source = 'source = "local", path = "../private_code"'
        else:
            source = f'source = "hex", outer_checksum = "{sha.upper()}"'
        lines.append('  { name = "' + name + '", version = "1.2.3", build_tools = ["gleam"], '
                     + "requirements = " + json.dumps(requirements) + ", " + source + " },")
        if name not in skip:
            packages.append({"name": name, "version": "1.2.3", "outer_sha256": sha})
    lines.extend(["]", "", "[requirements]"])
    project = ['name = "private_service"', 'version = "1.0.0"']
    for group, deps in (("dependencies", main), ("dev_dependencies", dev)):
        project.append(f"[{group}]")
        for name, spec in deps.items():
            project.append(f'{name} = "{spec}"')
            lines.append(f'{name} = {{ version = "{spec}" }}')
    manifest = ("\n".join(lines) + "\n").encode()
    declaration = ("\n".join(project) + "\n").encode()
    (directory / "manifest.toml").write_bytes(manifest)
    (directory / "gleam.toml").write_bytes(declaration)
    receipt = write(tmp_path / "approval.json", {
        "schema": 1, "registry": "https://hex.pm", "manifest_sha256": digest(manifest),
        "project_sha256": digest(declaration), "packages": packages})
    snapshot = write(tmp_path / "osv.json", [advisory("Hex", "codec", "1.2.4")])
    flags = [] if case == "raw" else ["--gleam-build", str(receipt)]
    return [str(directory), "--offline", "--advisories", str(snapshot), *flags,
            "--fail-on", "any", "-o", str(tmp_path / "out")]
