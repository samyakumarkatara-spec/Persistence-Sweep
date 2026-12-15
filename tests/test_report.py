import unittest

from sweep.report import build_report
from sweep.synth import generate


class ReportTests(unittest.TestCase):
    def test_report_names_every_planted_identity(self):
        before, after, _ = generate(7)
        html = build_report(before, after)
        for name in ("legacy-mail-archiver", "Backup Sync Service", "PDF Viewer Pro",
                     "Privileged Role Administrator"):
            self.assertIn(name, html)
        self.assertIn("T1098.001", html)

    def test_low_risk_identities_are_left_out(self):
        before, after, _ = generate(7)
        html = build_report(before, after)
        self.assertNotIn("expense-report-bot", html)

    def test_tenant_data_is_escaped(self):
        before, after, _ = generate(7)
        for snap in (before, after):
            for coll in ("applications", "servicePrincipals"):
                for obj in snap[coll]:
                    if obj["displayName"] == "legacy-mail-archiver":
                        obj["displayName"] = "<script>alert(1)</script>"
        html = build_report(before, after)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_clean_tenant_says_so(self):
        before, _, _ = generate(7)
        html = build_report(before, before)
        self.assertIn("No high-risk changes", html)


if __name__ == "__main__":
    unittest.main()
