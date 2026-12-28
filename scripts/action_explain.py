"""Silent, optional GitHub Action step for a completed scan in a separate process."""
import hashlib
import html
import json
import os
import re
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scripts import ai_review, ci_explain
from scripts.ci_data import _unique
from scripts.discovery import MAX_INPUTS, check_path, declaration_bytes


_STATUS = {0: ("scanned", "observed"), 1: ("policy_failed",), 3: ("incomplete",)}
_OUTPUTS = ("ai-review.json", "ai-review.html")
_GITHUB_KEYS = ("GITHUB_TOKEN", "GH_TOKEN", "DEPREACH_GITHUB_TOKEN", "DRAFT_TOKEN",
                "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
_PROVIDER_KEYS = tuple(variable for _, variable in ai_review.PROVIDERS.values())
_GITHUB_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")
_MIB = 1024 * 1024


def _require(condition):
    if not condition:
        raise ValueError


def _trusted_event():
    env = os.environ
    branch = env.get("GITHUB_REF_NAME", "")
    return (env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_SERVER_URL") == "https://github.com"
            and env.get("GITHUB_EVENT_NAME") in ("schedule", "workflow_dispatch")
            and env.get("GITHUB_REF_TYPE") == "branch" and branch and branch.isprintable()
            and not any(ch.isspace() for ch in branch) and branch == env.get("DEPREACH_DEFAULT_BRANCH"))


def _read(path, limit):
    check_path(path)
    before = path.lstat()
    _require(before.st_nlink == 1 and before.st_size > 0)
    data = declaration_bytes(path, limit)
    after = path.lstat()
    _require(os.path.samestat(before, after) and after.st_nlink == 1
             and before.st_size == len(data) == after.st_size and before.st_mtime_ns == after.st_mtime_ns)
    return data


def _clean(text, secrets):
    _require(all(secret not in text for secret in secrets))


def _document(text, secrets):
    _clean(text, secrets)
    data = json.loads(text, object_pairs_hook=_unique)
    _require(type(data) is dict and type(data["schema_version"]) is int and data["schema_version"] == 1)
    # Also check decoded values, including keys escaped as JSON Unicode sequences.
    canonical = json.dumps(data, ensure_ascii=False, allow_nan=False)
    _require(all(json.dumps(secret, ensure_ascii=False)[1:-1] not in canonical for secret in secrets))
    return data


def _select_scope(data):
    """Choose one reader before any provider request. Never retry a rejected review under a weaker scope."""
    projects = data["projects"]
    if any("static_evidence" in p for p in projects):
        return "reachability"
    if ("delivery" in data or "verification" in data or data.get("applied")
            or any(p.get("update", "not_requested") != "not_requested" for p in projects)):
        return "updates"
    return "dependencies"


def _summary(root, secrets, requested):
    raw = _read(root / "summary.json", 32 * _MIB)
    data = _document(raw.decode("utf-8"), secrets)
    code = data["exit_code"]
    _require(data["format"] == "depreach.ci" and type(code) is int and code in _STATUS
             and data["status"] in _STATUS[code] and data["errors"] == []
             and type(data["projects"]) is list and len(data["projects"]) <= MAX_INPUTS
             and all(type(project) is dict for project in data["projects"]))
    scope = _select_scope(data) if requested == "auto" else requested
    return code, hashlib.sha256(raw).digest(), scope


def _invoke(root, directory, preview, scope, provider, model, key, automatic):
    argv = [str(root), "--scope", scope, "--provider", provider, "--model", model,
            "--output", str(directory / _OUTPUTS[0]), "--html", str(directory / _OUTPUTS[1]),
            "--limit", "3", "--max-input-chars", "24000", "--max-tokens", "500",
            "--max-total-tokens", "1500", "--timeout", "20"]
    variable = ai_review.PROVIDERS[provider][1]
    if preview:
        argv.append("--dry-run")
    else:
        os.environ[variable] = key
    try:
        result = ci_explain.main(argv, automatic=True) if automatic else ci_explain.main(argv)
        _require(type(result) is int and result == 0)
    except SystemExit:
        # Ensure the output reservation is rolled back on CLI argument errors.
        raise ValueError from None
    finally:
        os.environ.pop(variable, None)


def _run(args, key, secrets):
    _require(type(args) in (tuple, list) and len(args) == 1 and type(args[0]) is str
             and args[0] and args[0].isprintable() and not args[0].startswith("-"))
    root = Path(args[0]).absolute()
    _require(".." not in root.parts and not str(root).startswith(("\\\\", "//"))
             and not any(":" in part for part in root.parts[1:]))
    mode, requested, provider, model = (os.environ.pop("DEPREACH_AI_" + name, "")
                                        for name in ("MODE", "SCOPE", "PROVIDER", "MODEL"))
    _require(mode in ("preview", "review")
             and requested in ("auto", "updates", "supply-chain", "reachability", "dependencies")
             and provider in ("openai", "deepseek", "claude"))
    preview = mode == "preview"
    if preview:
        model = model or "offline-preview"
    else:
        _require(_trusted_event() and re.fullmatch(r"[!-~]{8,4096}", key)
                 and not key.lower().startswith(_GITHUB_PREFIXES))
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", model)
             and not model.lower().startswith(("sk-", *_GITHUB_PREFIXES)))
    _clean(model, secrets)
    code, fingerprint, scope = _summary(root, secrets, requested)
    base = Path(tempfile.gettempdir()).resolve(strict=True)
    _require(not base.is_relative_to(root.resolve(strict=True)))
    # Reserve both new names before charging any provider budget. Only expose
    # content after both staged documents and the original scan are checked.
    with ci_explain._outputs(*(root / name for name in _OUTPUTS)) as streams:
        with tempfile.TemporaryDirectory(prefix="depreach-explain-", dir=base) as folder:
            stage = Path(folder)
            _invoke(root, stage, preview, scope, provider, model, key, requested == "auto")
            text, page = (_read(stage / name, _MIB).decode("utf-8") for name in _OUTPUTS)
        report = _document(text, secrets)
        _clean(page, secrets)
        _clean(html.unescape(page), secrets)
        status = report["status"]
        _require(report["format"] == "depreach.explain" and report["model"] == model
                 and report["provider"] == provider and report["scope"] == scope
                 and report["dry_run"] is preview and report["scan_unchanged"] is True
                 and report["includes_code"] is False and report["advisory_only"] is True
                 and type(report["scan_exit_code"]) is int and report["scan_exit_code"] == code
                 and status in ("partial", "preview" if preview else "completed")
                 and type(report["entries"]) is list and len(report["entries"]) <= 3
                 and type(report["input_chars"]) is int and 0 <= report["input_chars"] <= 24000
                 and type(report["reserved_output_tokens"]) is int
                 and report["reserved_output_tokens"] == 500 * len(report["entries"]))
        _require(_summary(root, secrets, requested) == (code, fingerprint, scope))
        streams[0].write(text)
        streams[1].write(page)
    return 3 if status == "partial" else 0


def main(argv=None):
    """Return an advisory step code. Never surface provider or scanner output."""
    key = os.environ.pop("DEPREACH_AI_KEY", "")
    ambient = [os.environ.pop(name, "") for name in (*_GITHUB_KEYS, *_PROVIDER_KEYS)]
    try:
        _require(not key or key not in ambient[:len(_GITHUB_KEYS)])
        secrets = {value for value in (key, *ambient) if len(value) >= 8}
        with open(os.devnull, "w", encoding="utf-8") as sink, redirect_stdout(sink), redirect_stderr(sink):
            return _run(sys.argv[1:] if argv is None else argv, key, secrets)
    except (Exception, SystemExit):
        return 4
    finally:
        for name in (*_GITHUB_KEYS, *_PROVIDER_KEYS, "DEPREACH_AI_KEY"):
            os.environ.pop(name, None)


if __name__ == "__main__":
    sys.exit(main())
