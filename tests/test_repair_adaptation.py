"""An offline CI export with simulated isolated runner and host pins."""
import json
import subprocess

import pytest

from scripts import repair_adaptation as api
from tests.test_ci import read, repo, run, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_isolated_tests import IMAGE, docker
from tests.test_migration import RECIPE


SOURCE = b"import demo\n\ndef convert(text):\n    return demo.old(text)\n"
pytestmark = pytest.mark.usefixtures("offline")


def digest(path):
    return api._digest(path.read_bytes())


def attest(inputs, **fields):
    raw = json.dumps(dict(json.loads(inputs["failure"]), **fields)).encode()
    return dict(inputs, failure=raw, failure_sha256=api._digest(raw))


@pytest.fixture
def failed(repo, tmp_path, monkeypatch, request):
    source, codes = getattr(request, "param", (SOURCE, [0, 1]))
    (repo / "app.py").write_bytes(source)
    (repo / "test_app.py").write_bytes(b"# retained suite\n")
    with monkeypatch.context() as patch:
        docker.__wrapped__(patch)
        results = iter(codes)
        patch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, next(results)))
        flags = ["--verify-image", IMAGE]
        if codes == "builtin":
            from tests.test_ci_python_profile import _setup

            outcomes = iter([0, 1])

            def invoke(args, *_, stdout):
                code = next(outcomes)
                if not code:
                    stdout.write(json.dumps(dict(tests=3, suite_sha256="a" * 64)).encode())
                return code

            patch.setattr(api.isolated_tests, "_invoke", invoke)
            flags = ["--verify-python", "unittest", "--wheelhouse", str(_setup(repo))]
        _, report, _ = run(repo, "--releases", str(tmp_path / "releases.json"), *flags)
    rule = dict(RECIPE, sha256=digest(repo / "app.py"))
    path = write(tmp_path / "rule.json", rule)
    upgraded = tmp_path / "upgraded.txt"
    upgraded.write_bytes((repo / "requirements.txt").read_bytes().replace(b"1.2.0", b"1.3.0"))
    verification = read(report / "verification.json")
    inputs = dict(root=repo, run=report, upgraded=upgraded, recipe=path, rule_sha256=digest(path),
                  revision="a" * 40, failure=b"{}")
    return attest(inputs, schema="depreach.rename-failure.v1", revision=inputs["revision"], diagnosis="after_failed",
                  summary_sha256=digest(report / "summary.json"), verification_sha256=digest(report / "verification.json"),
                  proposal_sha256=digest(report / "project-0001/proposal.json"), rule_sha256=digest(path),
                  source_sha256=rule["sha256"], baseline_sha256=verification["before"]["snapshot_sha256"],
                  failed_sha256=verification["after"]["snapshot_sha256"], purl=rule["purl"],
                  target_purl=rule["target_purl"])


def test_bind_only_one_failed_upgrade(failed, tmp_path):
    before = snapshot(tmp_path)
    assert api.eligible(**failed)
    assert snapshot(tmp_path) == before
    for changes in (dict(revision="b" * 40), dict(rule_sha256="b" * 64), dict(failure_sha256="b" * 64)):
        assert not api.eligible(**dict(failed, **changes))
    for changes in (dict(command="private"), dict(verification_sha256="b" * 64), dict(source_sha256="b" * 64)):
        assert not api.eligible(**attest(failed, **changes))
    for path in (failed["root"] / "app.py", failed["upgraded"], failed["run"] / "verification.json"):
        path.write_bytes(before[path] + b" ")
        assert not api.eligible(**failed)
        path.write_bytes(before[path])
    for key, value in (("module", "other"), ("purl", "pkg:pypi/demo@1.2"),
                       ("target_purl", "pkg:pypi/demo@1.4.0")):
        path = write(failed["recipe"], dict(RECIPE, sha256=api._digest(SOURCE), **{key: value}))
        inputs = dict(failed, rule_sha256=digest(path))
        fields = {key: value} if key != "module" else {}
        assert not api.eligible(**attest(inputs, rule_sha256=digest(path), **fields))


@pytest.mark.parametrize("failed", [(SOURCE, codes) for codes in ([1], [0, 125], [0, 0])], indirect=True)
def test_not_a_candidate_failure(failed):
    assert not api.eligible(**failed)


def refused(inputs, destination):
    with pytest.raises(ValueError, match="^Adaptation withheld$") as exc:
        api.export(destination=destination, **inputs)
    assert exc.value.__context__ is None and not destination.exists()


def test_single_edit_on_separate_candidate(failed, tmp_path):
    root, target = failed["root"], tmp_path / "output"
    before = snapshot(root)
    review = api.export(destination=target, **failed)
    assert snapshot(root) == before
    assert review == read(target / "review.json")
    assert review["status"] == "requires_isolated_checks"
    edit, = review["edits"]
    assert edit["start_byte"] == SOURCE.index(b"old")
    expected = {target / "candidate" / p.relative_to(root): data for p, data in before.items()}
    expected[target / "candidate/app.py"] = SOURCE.replace(b".old(", b".new(")
    expected[target / "candidate/requirements.txt"] = failed["upgraded"].read_bytes()
    assert snapshot(target / "candidate") == expected
    refused(failed, root / "inside")
    (root / "extra.py").write_bytes(b"pass")
    refused(failed, tmp_path / "extra")


@pytest.mark.parametrize("failed", [(src, [0, 1]) for src in (
    SOURCE.replace(b"(text):", b"(demo):"), SOURCE.replace(b"demo.old(text)", b"demo.old(demo.old(text))"),
    SOURCE + b"\nother = demo.old\n")], indirect=True)
def test_refuse_ambiguous_or_alternate_bindings(failed, tmp_path):
    assert api.eligible(**failed)
    refused(failed, tmp_path / "output")


def test_drift_while_staging(failed, tmp_path, monkeypatch):
    plan = api._plan

    def change(inputs, candidate=None):
        result = plan(inputs, candidate)
        if candidate:
            (candidate / "test_app.py").write_bytes(b"pass")
        return result

    monkeypatch.setattr(api, "_plan", change)
    refused(failed, tmp_path / "output")


@pytest.mark.parametrize("failed", [(SOURCE, [0, 1]), (SOURCE, [0, 125])], indirect=True)
def test_offline_operator(failed, tmp_path, capsys):
    receipt = tmp_path / "host.json"
    receipt.write_bytes(failed["failure"])
    target = tmp_path / "candidate-output"
    args = [arg for key, value in dict(failed, failure=receipt, destination=target).items()
            for arg in ("--" + key.replace("_", "-"), str(value))]
    capsys.readouterr()

    def withheld(argv):
        before = snapshot(tmp_path)
        assert api.main(argv) == 1
        assert capsys.readouterr() == ("", "Adaptation withheld.\n")
        assert snapshot(tmp_path) == before

    if read(failed["run"] / "verification.json")["status"] != "failed":
        withheld(args)
        assert not target.exists()
        return
    with pytest.raises(SystemExit) as exc:
        api.main(args + ["--recipe", "private-sentinel"])
    assert exc.value.code == 2 and capsys.readouterr() == ("", "Invalid adaptation arguments.\n")
    for key in ("--rule-sha256", "--failure-sha256", "--revision"):
        changed = args.copy()
        changed[changed.index(key) + 1] = "private-sentinel"
        withheld(changed)
    source = failed["root"] / "app.py"
    source.write_bytes(SOURCE + b"\n")
    withheld(args)
    assert not target.exists()
    source.write_bytes(SOURCE)
    assert api.main(args) == 0
    assert capsys.readouterr() == ("Candidate staged for isolated checks.\n", "")
    assert (target / "candidate/app.py").read_bytes() == SOURCE.replace(b".old(", b".new(")
    assert source.read_bytes() == SOURCE
    withheld(args)
