import unittest

from sweep import diff as d
from sweep.evaluate import confusion
from sweep.score import HIGH, MEDIUM, is_high_impact, score_changes
from sweep.synth import generate


def run(seed):
    before, after, truth = generate(seed)
    return score_changes(d.diff_snapshots(before, after), before, after), truth


class ScoreTests(unittest.TestCase):
    def test_permission_classification(self):
        for p in ("Mail.Read", "Files.Read.All", "Directory.ReadWrite.All"):
            self.assertTrue(is_high_impact(p), p)
        for p in ("User.Read.All", "Calendars.Read", None):
            self.assertFalse(is_high_impact(p), p)

    def test_every_planted_attack_is_flagged_high(self):
        for seed in range(30):
            findings, truth = run(seed)
            c = confusion(findings, truth, HIGH)
            self.assertEqual(c["incidents_hit"], 4, f"seed {seed}")

    def test_removals_score_zero(self):
        findings, _ = run(3)
        for f in findings:
            if f.change.type.endswith(("_REMOVED", "_DELETED")):
                self.assertEqual(f.score, 0)

    def test_rotation_scores_below_net_new_credential(self):
        findings, truth = run(7)
        notes = {t["key"]: t["note"] for t in truth}
        added = [f for f in findings if f.change.type == d.CREDENTIAL_ADDED]
        attack = max(f.score for f in added if "dormant" in notes[f.change.key])
        rotations = [f.score for f in added if notes[f.change.key] == "secret rotation"]
        self.assertTrue(rotations)
        self.assertLess(max(rotations), attack)
        self.assertLess(max(rotations), HIGH)

    def test_low_privilege_new_app_is_not_flagged(self):
        findings, truth = run(7)
        notes = {t["key"]: t["note"] for t in truth}
        for f in findings:
            if notes[f.change.key] in ("new internal app", "low-privilege permission"):
                self.assertLess(f.score, MEDIUM)

    def test_scores_are_explained(self):
        findings, _ = run(7)
        for f in findings:
            self.assertTrue(f.reasons)
            self.assertLessEqual(f.score, 100)


if __name__ == "__main__":
    unittest.main()
