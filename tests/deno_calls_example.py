"""Synthetic Deno source snapshots. None of the captured JavaScript is executed."""
from hashlib import sha256
from types import SimpleNamespace

from tests.deno_fixtures import CODEC, GATEWAY, PURL, advisory, approval, package, read, write


ROOT = "npm:" + GATEWAY


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def target(package_row, advisory="TEST-1", *, purl=PURL, name="decode", line=1):
    return {"advisory": advisory, "purl": purl, "id": package_row["id"], "file": package_row["file"],
            "source_sha256": sha256(package_row["source"].encode()).hexdigest(), "name": name, "line": line}


def seal(case):
    """Refresh outer hashes only. Tests must approve changed target bytes explicitly."""
    receipt = read(case.approval)
    write(case.approval, dict(receipt, lock_sha256=digest(case.lock)))
    write(case.review, dict(read(case.review), deno_build_sha256=digest(case.approval),
                            sources_sha256=digest(case.sources)))


def build(root, *, mode="reachable"):
    assert mode in {"reachable", "direct", "unused", "dynamic", "other", "shortcut", "peer", "peer_gap", "ranked"}
    app = root / "inventory"
    specifiers = {ROOT: "2.0.0"}
    npm = {GATEWAY: package(GATEWAY, "alias@npm:" + CODEC), CODEC: package(CODEC)}
    entry = 'import { send as relay } from "npm:gateway@2.0.0";\nrelay();\n'
    gateway = {"id": GATEWAY, "file": "index.js",
               "source": 'import { decode } from "alias";\nexport function send() { return decode(); }\n'}
    codec = {"id": CODEC, "file": "index.js", "source": "export function decode() { return 1; }\n"}
    modules = [gateway, codec]
    advisories = [advisory("npm", "codec", "1.2.4")]
    if mode in {"direct", "shortcut"}:
        entry = 'import { decode } from "npm:codec@1.2.3";\ndecode();\n'
        if mode == "direct":
            specifiers = {"npm:" + CODEC: "1.2.3"}
            del npm[GATEWAY]
            modules = [codec]
    elif mode == "unused":
        entry = "function dormant() { return 0; }\n"
    elif mode == "dynamic":
        entry = 'import("npm:gateway@2.0.0");\n'
    elif mode in {"peer", "peer_gap"}:
        first, second = (CODEC + f"_host@{n}.0.0" for n in (1, 2))
        npm = {GATEWAY: package(GATEWAY, "alias@npm:" + first, "spare@npm:" + second),
               first: package(CODEC), second: package(CODEC)}
        codec["id"] = first if mode == "peer" else second
        modules.append(dict(codec, id=second if mode == "peer" else first))
    elif mode == "ranked":
        gateway["source"] = ('import { decode } from "alias";\nexport function send() { return first(); }\n'
                             'function first() { return forward(); }\nfunction forward() { return decode(); }\n')
        advisories.append(dict(advisory("npm", "gateway", "2.0.1"), id="TEST-2", aliases=[]))
    lock = write(app / "deno.lock", {"version": "5", "specifiers": specifiers, "npm": npm})
    selected = write(root / "build.json", approval(lock, npm, list(specifiers)))
    sources = write(root / "sources.json", {"schema": 1, "deno_version": "2.9.10",
                                           "entry": {"file": "main.ts", "source": entry}, "packages": modules})
    targets = [target(codec, "TEST-OTHER" if mode == "other" else "TEST-1")]
    if mode == "ranked":
        targets.append(target(gateway, "TEST-2", purl="pkg:npm/gateway@2.0.0", name="send", line=2))
    review = write(root / "review.json", {"schema": 1, "deno_build_sha256": digest(selected),
                                         "sources_sha256": digest(sources), "targets": targets})
    db = write(root / "osv.json", advisories)
    args = [str(app), "--offline", "--advisories", str(db), "--deno-build", str(selected),
            "--deno-sources", str(sources), "--deno-reviewed-targets", str(review)]
    return SimpleNamespace(app=app, lock=lock, approval=selected, sources=sources, review=review, db=db, args=args,
                           purl=PURL, advisory="TEST-1")
