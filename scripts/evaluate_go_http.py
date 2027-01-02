"""Source-checkout regression harness for an explicitly trusted Go HTTP parser."""
from argparse import ArgumentParser, Namespace
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile

from scripts import ci, go_http_review
from tests.test_ci_go_calls import _save
from tests.test_ci_go_list import _APP
from tests.test_go_capture import _fixture


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(root, kind):
    records, calls, catalog = _fixture()
    app = root / "application"
    app.mkdir()
    prefix = 'package main\nimport "net/http"\n'
    registration = 'http.HandleFunc("/hidden", Handle)'
    if kind == "inline":
        registration = 'http.Handle("/hidden", http.HandlerFunc(Handle))'
    if kind == "shadow":
        registration = 'http := other\n' + registration
    if kind == "dynamic":
        registration = registration.replace("Handle)", "wrap(Handle))")
    if kind == "custom":
        registration = 'mux := http.NewServeMux()\n' + registration.replace("http.", "mux.")
    body = prefix + "func main() {\n" + registration + "\n}\n"
    separate = kind == "sibling"
    definition = "views.go" if separate else "app.go"
    handler = 'import "example.org/application/internal/helper"\n'
    code = "func Handle(w http.ResponseWriter, r *http.Request) {\nhelper.Run()\n}\n"
    if kind == "indirect":
        code = code.replace("helper.Run()", "callback := helper.Run\ncallback()")
    files = {"app.go": body}
    if separate:
        files[definition] = prefix + handler + code
    else:
        files[definition] = body.replace(prefix, prefix + handler) + code
    records[0]["ImportPath"] = "net/http"
    records[-1]["Imports"][0] = "net/http"
    records[-1]["GoFiles"] = list(files)
    calls["files"] = [s for s in calls["files"] if s["package"] != _APP]
    for name, text in files.items():
        path = app / name
        path.write_bytes(text.encode())
        calls["files"].append(dict(package=_APP, file=name, sha256=_digest(path)))
    main = calls["functions"][0]
    line = files[definition].splitlines().index(code.splitlines()[0]) + 1
    edges = [dict(main["calls"][0], line=line + 1)]
    main.update(file="app.go", calls=[], line=3 if separate else 4)
    calls["functions"].append(dict(main, symbol="Handle", file=definition, line=line,
                                   calls=[] if kind == "indirect" else edges,
                                   gaps=["indirect_call"] if kind == "indirect" else []))
    options = _save(root, records, calls, catalog)
    if kind == "batch":
        from tests.test_ci_go_list import _API, _BRIDGE, _advisory

        source, = [s for s in calls["files"] if s["package"] == _API]
        catalog["targets"].append(dict(source, symbol="Forward", line=3, purl=_BRIDGE, advisory="TEST-GO-2"))
        (root / "review.json").write_text(json.dumps(catalog))
        second = _advisory()
        second.update(id="TEST-GO-2", aliases=[])
        second["affected"][0]["package"]["name"] = "example.org/bridge"
        second["affected"][0]["versions"] = ["1.0.0"]
        (root / "osv.json").write_text(json.dumps([_advisory(), second]))
    with redirect_stdout(io.StringIO()):
        if ci.main(options) != 0:
            raise ValueError("Invalid fixture")
    report = root / "report"
    finding = json.loads((report / "findings.json").read_bytes())[0]
    return Namespace(application=app, report=report, inventory=root / "inventory/go-deps.json",
                     go_calls=root / "calls.json", go_reviewed_targets=root / "review.json",
                     discovery=root / "http.json", fingerprint=finding["fingerprint"],
                     summary_sha256=_digest(report / "summary.json"))


def _measure(helper, root, kind):
    args = prepare(root, kind)
    if kind == "stale":
        (args.application / "app.go").write_bytes(b"package main")
    run = subprocess.run([helper, args.go_calls, args.application, "app.go"], cwd=root,
                         capture_output=True, timeout=15)
    if run.returncode == 2 and kind == "stale" and not run.stdout:
        return "rejected"
    if run.returncode or b"/hidden" in run.stdout:
        raise ValueError
    args.discovery.write_bytes(run.stdout)
    args.discovery_sha256 = _digest(args.discovery)
    if kind == "missing_module":
        args.inventory.write_bytes(b"[]")
        try:
            go_http_review.evaluate(args)
        except ValueError:
            return "rejected"
        return "unexpected_join"
    if kind == "batch":
        from scripts.go_http_batch import evaluate as batch

        report = batch(args)
        paths = {i["target"]["symbol"] for i in report["findings"] if i["results"][0]["status"] == "path_found"}
        return "two_paths" if paths == {"Forward", "Writer.Encode"} else "missing"
    report = go_http_review.evaluate(args)
    if not report["results"]:
        return "unresolved" if "unresolved_registration" in report["reasons"] else "missing"
    item, = report["results"]
    if item["registrations"][0]["mux"] != ("custom" if kind == "custom" else "default"):
        return "wrong_mux"
    return item["status"]


def evaluate(helper):
    path = Path(__file__).resolve().parents[1] / "tests/go_http_corpus/cases.json"
    corpus = json.loads(path.read_bytes())
    cases = corpus["cases"]
    if corpus["version"] != 1 or not cases:
        raise ValueError
    result = dict(version=1, denominator=len(cases), correct=0, extraction_errors=[], false_conclusions=[],
                  expected_uncertainty=0, unknown_paths=0, skips=[])
    for key, expected in cases.items():
        result["expected_uncertainty"] += expected in {"unknown", "unresolved"}
        try:
            with tempfile.TemporaryDirectory() as folder:
                actual = _measure(helper, Path(folder), key)
            result["unknown_paths"] += actual == "unknown"
            if actual == expected:
                result["correct"] += 1
            else:
                result["false_conclusions"].append(key)
        except (ValueError, KeyError, OSError, subprocess.SubprocessError):
            result["extraction_errors"].append(key)
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    args = parser.parse_args()
    data = evaluate(args.helper.resolve(strict=True))
    print(json.dumps(data, sort_keys=True))
    raise SystemExit(int(data["denominator"] != data["correct"]))
