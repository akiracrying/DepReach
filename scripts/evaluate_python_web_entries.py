"""Evaluate the bundled synthetic registration corpus without imports or execution."""
import hashlib
import json
from pathlib import Path
import tempfile

from scripts import django_entries, flask_entries


def evaluate():
    path = Path(__file__).resolve().parents[1] / "tests/python_web_entry_corpus/cases.json"
    corpus = json.loads(path.read_bytes())
    cases = corpus["cases"]
    if corpus["version"] != 1 or not cases or len({c["id"] for c in cases}) != len(cases):
        raise ValueError("Invalid corpus")
    stats = dict(version=1, denominator=len(cases), false_conclusions=[], expected_uncertainty=0,
                 abstentions=0, skips=[], errors=[], correct=0, decisions={})
    for case in cases:
        key = case["id"]
        stats["expected_uncertainty"] += case["status"] != "candidates"
        try:
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                hashes = {}
                for name, body in case["files"].items():
                    if name not in {"urls.py", "views.py", "app.py", "web.py"}:
                        raise ValueError
                    (root / name).write_bytes(body.encode())
                    hashes[name] = hashlib.sha256(body.encode()).hexdigest()
                source = case.get("source", "app.py")
                if source not in {"app.py", "web.py"}:
                    raise ValueError
                result = (flask_entries.discover(root, source, case.get("app", "app"))
                          if source in hashes
                          else django_entries.discover(root, "urls.py"))
            rows = result["entries"]
            actual = [[r["function"], r["source"], r["line"], r["verb"]] for r in rows]
            stats["decisions"][key] = dict(status=result["status"], registrations=len(rows), gaps=result["reasons"])
            stats["abstentions"] += not rows
            if (actual != case["expected"] or result["status"] != case["status"]
                    or ("gap" in case and case["gap"] not in result["reasons"])
                    or bool(result["reasons"]) != (case["status"] != "candidates")
                    or any(hashes[r["source"]] != r["sha256"] for r in rows)
                    or result["registration_proven"] or result["is_reachable"] is not None):
                stats["false_conclusions"].append(key)
            else:
                stats["correct"] += 1
        except (OSError, ValueError, LookupError, TypeError):
            stats["errors"].append(key)
    return stats


if __name__ == "__main__":
    report = evaluate()
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(int(report["correct"] != report["denominator"]))
