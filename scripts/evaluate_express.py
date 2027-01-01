"""Evaluate authored Express npm call witnesses offline without executing fixture code."""
import argparse
import base64
import gzip
from hashlib import sha256, sha512
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory

from scripts import express_package_calls
from scripts.node_reviewed import load_reviewed
from scripts.npm_inventory import read_npm_inventory
from scripts.polyglot import _invalid_constant, _unique


DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests" / "express_corpus" / "cases.json"
_FILES = {"javascript": "api.js", "typescript": "api.ts"}
_FUNCTION = b"function parse(value) { return value; }"
_MODULE = b"export " + _FUNCTION + b"\n"


def _archive(cache, name, capture):
    package = dict(name=name, version="1.0.0", type="commonjs" if capture == "commonjs" else "module",
                   exports="./missing.js" if capture == "missing" else "./index.js")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for filename, raw in (("package.json", json.dumps(package).encode()), ("index.js", _MODULE)):
            info = tarfile.TarInfo("package/" + filename)
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
    raw = gzip.compress(buffer.getvalue(), compresslevel=9, mtime=0)
    integrity = "sha512-" + base64.b64encode(sha512(raw).digest()).decode()
    url = f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"
    key = sha256(json.dumps([f"pkg:npm/{name}@1.0.0", url, integrity]).encode()).hexdigest()
    (cache / (key + ".tgz")).write_bytes(raw)
    return dict(version="1.0.0", resolved=url, integrity=integrity)


def _run(case):
    with TemporaryDirectory() as work:
        base = Path(work)
        root, cache = base / "app", base / "cache"
        root.mkdir()
        cache.mkdir()
        # The corpus controls source text, never filesystem names or archive members.
        source = _FILES[case["language"]]
        raw = case["source"].encode()
        (root / source).write_bytes(raw + (b"// drift" if case["capture"] == "stale" else b""))
        app = dict(name="fixture", type="module", dependencies={"demo": "1.0.0", "parent": "1.0.0"})
        demo = _archive(cache, "demo", case["capture"])
        parent = dict(_archive(cache, "parent", "esm"), dependencies={"demo": "1.0.0"})
        packages = {"": app, "node_modules/demo": demo, "node_modules/parent": parent,
                    "node_modules/parent/node_modules/demo": demo}
        (root / "package.json").write_bytes(json.dumps(app).encode())
        (root / "package-lock.json").write_bytes(json.dumps(dict(lockfileVersion=3, packages=packages)).encode())
        target = dict(advisory="TEST-1", purl="pkg:npm/demo@1.0.0", relative_file="index.js",
                      qualified_name="parse", start_byte=7, source_sha256=sha256(_FUNCTION).hexdigest(),
                      module_source_sha256=sha256(_MODULE).hexdigest())
        review = dict(basis="Authored fixture", references=["https://example.invalid/fixture"])
        catalog = base / "targets.json"
        catalog.write_bytes(json.dumps(dict(schema_version=1, review=review, targets=[target])).encode())
        return express_package_calls.review(
            root, source=source, source_sha256=sha256(raw).hexdigest(), app="app", handler="submit",
            catalog=load_reviewed(catalog), target_index=1, component_ref=case["component_ref"],
            inventory_sha256=read_npm_inventory(root)["input_sha256"], archive_cache=cache, via=case["via"])


def _evidence(report):
    result = dict(status=report["status"], reasons=report["reasons"])
    if report.get("runtime_proven") is not False or report.get("is_reachable") is not None:
        result["invalid_runtime_claim"] = True
    if report["status"] != "path_found":
        if report.get("path") or report.get("calls"):
            result["unexpected_witness"] = True
        return result
    route, = report["routes"]
    installation = report["installation"]
    target = report["target"]
    ref = report["component_ref"]
    if (installation["status"] != "resolved" or installation["component_ref"] != ref
            or report["path"][-1].get("component_ref") != ref or report["calls"][-1].get("component_ref") != ref
            or installation["steps"][-1]["purl"] != target["purl"]
            or (route["handler"], route["verb"], route["route"]) != ("submit", "POST", "/items")):
        result["inconsistent_binding"] = True
    return dict(result, component_ref=ref, installation=[step["to"] for step in installation["steps"]],
                purl=target["purl"], advisory=target["advisory"], import_local=report["import_site"]["local"],
                path=[[p["source"], p["name"], p["start_byte"]] for p in report["path"]],
                calls=[[c["source"], c["caller"], c["local"], c["callee"], c["start_byte"]]
                       for c in report["calls"]])


def _counts():
    return dict(denominator=0, correct_decisions=0, incorrect_conclusions=0,
                abstentions=0, expected_uncertainty=0, skips=0)


def evaluate(manifest):
    cases = manifest["cases"]
    if (type(manifest["version"]) is not int or manifest["version"] != 1
            or not isinstance(cases, list) or not 1 <= len(cases) <= 128):
        raise ValueError("Expected an Express v1 corpus")
    counts, languages = _counts(), {name: _counts() for name in _FILES}
    seen, results = set(), []
    for case in cases:
        name, language, expected = case["id"], case["language"], case["expected"]
        if (not isinstance(name, str) or not name or name in seen or language not in _FILES
                or case["capture"] not in {"esm", "missing", "stale", "commonjs"}
                or not isinstance(case["source"], str) or not 1 <= len(case["source"].encode()) <= 262144
                or case["via"] not in (None, "prepare") or not isinstance(case["component_ref"], str)
                or expected["status"] not in {"path_found", "unknown", "unsupported"}):
            raise ValueError("Invalid Express case")
        seen.add(name)
        try:
            report = _run(case)
        except OSError:
            outcome, actual = "skips", None
        else:
            try:
                actual = _evidence(report)
            except (KeyError, IndexError, TypeError, ValueError):
                actual = {"status": "invalid_evidence"}
            if json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True):
                outcome = "correct_decisions" if expected["status"] == "path_found" else "expected_uncertainty"
            elif expected["status"] == "path_found" and actual["status"] in {"unknown", "unsupported"}:
                outcome = "abstentions"
            else:
                outcome = "incorrect_conclusions"
        for totals in (counts, languages[language]):
            totals["denominator"] += 1
            totals[outcome] += 1
        results.append(dict(id=name, language=language, outcome=outcome, expected=expected, actual=actual))
    return dict(version=1, counts=counts, languages=languages, results=results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    args = parser.parse_args(argv)
    try:
        with args.cases.open("rb") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError
        report = evaluate(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant))
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        parser.error("Cannot load a valid Express corpus")
    print(json.dumps(report, sort_keys=True))
    return int(any(report["counts"][key] for key in ("incorrect_conclusions", "abstentions", "skips")))


if __name__ == "__main__":
    raise SystemExit(main())
