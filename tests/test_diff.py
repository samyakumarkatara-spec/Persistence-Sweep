import copy
import unittest

from sweep import diff as d
from sweep.synth import generate


def empty():
    return {"applications": [], "servicePrincipals": [], "oauth2PermissionGrants": [],
            "appRoleAssignments": [], "directoryRoleAssignments": []}


class DiffTests(unittest.TestCase):
    def test_identical_snapshots_have_no_changes(self):
        before, _, _ = generate(1)
        self.assertEqual(d.diff_snapshots(before, copy.deepcopy(before)), [])

    def test_diff_matches_ground_truth_exactly(self):
        for seed in range(20):
            before, after, truth = generate(seed)
            found = {c.key for c in d.diff_snapshots(before, after)}
            expected = {t["key"] for t in truth}
            self.assertEqual(found, expected, f"seed {seed}")

    def test_all_four_techniques_are_planted(self):
        _, _, truth = generate(7)
        techniques = {t["technique"] for t in truth if t["label"] == "malicious"}
        self.assertEqual(techniques, {"T1098.001", "T1098.003", "T1136.003", "T1528"})

    def test_credential_added_to_existing_app(self):
        app = {"id": "a1", "appId": "x", "displayName": "old-app",
               "passwordCredentials": [{"keyId": "k1"}], "keyCredentials": [], "owners": []}
        before, after = empty(), empty()
        before["applications"] = [app]
        changed = copy.deepcopy(app)
        changed["passwordCredentials"].append({"keyId": "k2"})
        after["applications"] = [changed]
        changes = d.diff_snapshots(before, after)
        self.assertEqual([c.key for c in changes], ["CREDENTIAL_ADDED:a1:k2"])
        self.assertEqual(changes[0].detail["credentialType"], "password")

    def test_scope_expansion_on_existing_grant(self):
        sp = {"id": "sp1", "appId": "x", "displayName": "saas",
              "passwordCredentials": [], "keyCredentials": [], "owners": []}
        g = {"id": "g1", "clientId": "sp1", "consentType": "AllPrincipals",
             "principalId": None, "resourceId": "r", "scope": "User.Read"}
        before, after = empty(), empty()
        before["servicePrincipals"] = after["servicePrincipals"] = [sp]
        before["oauth2PermissionGrants"] = [g]
        after["oauth2PermissionGrants"] = [{**g, "scope": "User.Read Mail.Read"}]
        changes = d.diff_snapshots(before, after)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].type, d.GRANT_SCOPE_EXPANDED)
        self.assertEqual(changes[0].detail["addedScopes"], ["Mail.Read"])


if __name__ == "__main__":
    unittest.main()
