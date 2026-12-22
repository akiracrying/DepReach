"""Join a trusted temporary control to one current advisory and a checked file edit."""
import hashlib
from pathlib import Path
import stat

from scripts import flag_rule
from scripts.discovery import check_path, declaration_bytes
from scripts.mitigations import open_risks
from scripts.remediation import build_plan


def policy_digest(path: Path, root: Path) -> str:
    path = path.absolute()
    if str(path).startswith(("\\\\", "//")) or any(":" in part for part in path.parts[1:]):
        raise ValueError("An external trusted mitigation policy is required")
    check_path(path)
    info = path.lstat()
    if (path.resolve().is_relative_to(root.resolve()) or info.st_nlink != 1
            or not stat.S_ISREG(info.st_mode)):
        raise ValueError("An external trusted mitigation policy is required")
    return hashlib.sha256(declaration_bytes(path, 1024 * 1024)).hexdigest()


def _risks(rows, manifest, policy):
    selected = [row for row in rows if row["manifest"] == manifest]
    plan = build_plan([row for row in selected if row["purl"].startswith(("pkg:pypi/", "pkg:npm/", "pkg:cargo/"))])
    # A second advisory without a fix can obscure an explicit hint in a grouped plan.
    hints = {row["purl"] for row in selected if row.get("vdb_fix_versions") or row.get("osv_fix_versions")}
    return [{**risk, "has_fix_hint": risk["purl"] in hints}
            for risk in open_risks(selected, plan, policy=policy)]


class Control:
    def __init__(self, root, args, report, rows, policy):
        self.root, self.args, self.rows, self.policy = root, args, rows, policy
        self.rule = flag_rule.load(args.mitigation_rule.absolute(), root)
        if policy_digest(args.mitigations, root) != report.get("mitigations_sha256"):
            raise ValueError("Mitigation policy changed")
        self.evidence, self.proposal = self.evaluate(report)
        report["mitigation_control"] = self.evidence

    def evaluate(self, report):
        risks = _risks(self.rows, self.rule["manifest"], self.policy)
        return flag_rule.prepare(self.root, self.rule, report, risks)

    def confirm(self, report, proposals):
        """Recheck approval bytes, expiry, version hints and the precise tested edit."""
        try:
            if (self.rule != flag_rule.load(self.args.mitigation_rule.absolute(), self.root)
                    or policy_digest(self.args.mitigations, self.root) != report["mitigations_sha256"]):
                return False
            if self.args.advisories:
                data = declaration_bytes(self.args.advisories.absolute(), 128 * 1024 * 1024)
                if hashlib.sha256(data).hexdigest() != report["advisories"]["sha256"]:
                    return False
            current, edit = self.evaluate(report)
            return current["status"] == "proposed" and edit == self.proposal and tuple(proposals) == (edit,)
        except (OSError, ValueError, RuntimeError, KeyError):
            return False

    def record(self, report, proposals):
        status = report["verification"]
        self.evidence["project_tests"] = status
        if status != "passed":
            self.evidence.update(status="blocked", reason="project_tests_" + status)
        elif not self.confirm(report, proposals):
            self.evidence.update(status="blocked", reason="control_inputs_changed")
        else:
            self.evidence["status"] = "verified"
