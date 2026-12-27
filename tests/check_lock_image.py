"""Check both lock snapshots against independent hashes in a networkless Linux image."""
import hashlib

from scripts import ci
from tests.test_ci import read


def check_patch(case, contract, image, mode):
    def files():
        return {p.name: p.read_bytes() for p in case.app.iterdir()}

    hashes = [hashlib.sha256(x).hexdigest() for x in (case.project.read_bytes(), case.lock.read_bytes(), case.updated)]
    (case.app / contract).write_bytes((" ".join([*hashes, mode]) + "\n").encode())
    (case.app / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    before = files()
    out = case.root / "out"
    args = [*case.args, "--apply", "--verify-image", image, "--verify-timeout", "30"]
    code = ci.main([*args, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == (0 if mode == "accept" else 3), summary["errors"]
    proposal = read(out / "project-0001/proposal.json")
    checks = read(out / "verification.json")
    assert checks["image"] == image
    assert checks["before"]["command"] == checks["after"]["command"]
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == summary["verification"] == proposal["project_tests"]
    assert checks["before"]["exit_code"] == (47 if mode == "baseline" else 0)
    if mode == "accept":
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert checks["verified_inputs"] == summary["verified_inputs"] and not checks["reasons"]
        assert proposal["apply_eligible"] and summary["applied"] == [case.lock.name]
        assert files() == {**before, case.lock.name: case.updated}
        again = case.root / "again"
        assert ci.main([*args, "-o", str(again)]) == 0
        assert not read(again / "findings.json") and not read(again / "summary.json")["applied"]
    else:
        assert not proposal["apply_eligible"] and not summary["applied"] and files() == before
        if mode == "baseline":
            assert checks["status"] == "blocked" and checks["after"]["status"] == "not_run"
            assert checks["reasons"] == ["before_failed"]
        else:
            assert checks["status"] == "failed" and checks["after"]["exit_code"] == 48
            assert checks["reasons"] == ["after_failed"]
