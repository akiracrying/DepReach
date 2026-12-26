"""One verification gate for changes that span a declaration and a lock or checksum file."""
from scripts.scan_summary import write_json


class PairedUpdate:
    """Subclasses provide a fresh comparison of all original and candidate inputs."""

    prefix: str
    ecosystem: str

    def confirm(self, report, proposals):
        raise NotImplementedError

    def block(self, reason):
        self.evidence.update(status="blocked", reason=reason, apply_eligible=False)
        for item in self.evidence["actions"]:
            item.update(status="blocked", reasons=[reason])

    def record(self, report, proposals):
        status = report["verification"]
        self.evidence["project_tests"] = status
        if status != "passed":
            self.block(self.prefix + "_project_tests_" + status)
        elif not self.confirm(report, proposals):
            self.block(self.prefix + "_inputs_changed")
        else:
            self.evidence["apply_eligible"] = True
        self.save(report)

    def save(self, report):
        report["projects"][0]["update"] = self.evidence["status"]
        write_json(self.file, self.evidence)
