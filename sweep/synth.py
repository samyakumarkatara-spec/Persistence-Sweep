"""Synthetic tenant generator.

Builds a `before` snapshot of a plausible tenant, then an `after` snapshot
that contains ordinary developer noise plus four planted persistence moves.
Every mutation is recorded in a ground-truth file so detection quality can
be measured later.

All ids are synthetic. Field names follow Microsoft Graph so a real
snapshotter can produce the same shape.
"""
from __future__ import annotations

import copy
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import diff as d

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
LOW_PERMS = ["User.Read.All", "Group.Read.All", "Calendars.Read", "Reports.Read.All"]
HIGH_PERMS = ["Mail.Read", "Mail.ReadWrite", "Files.Read.All", "Directory.ReadWrite.All",
              "Application.ReadWrite.All", "RoleManagement.ReadWrite.Directory"]
SYSTEMS = ["hr", "payroll", "crm", "billing", "ci", "backup", "monitoring", "helpdesk",
           "inventory", "analytics", "intranet", "ticketing", "procurement"]
ROLES = ["sync", "connector", "bot", "pipeline", "exporter"]
THIRD_PARTY = ["Contoso Meetings", "Fabrikam Chat", "Northwind eSign", "Tailspin Whiteboard"]

BEFORE_AT = datetime(2026, 12, 1, tzinfo=timezone.utc)
AFTER_AT = datetime(2026, 12, 15, tzinfo=timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class Tenant:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.tenant_id = self.uid()
        self.users = [self.uid() for _ in range(12)]
        self.graph_sp_id = self.uid()
        self.role_ids = {p: self.uid() for p in LOW_PERMS + HIGH_PERMS}
        self.dir_role_ids: dict[str, str] = {}
        self.snap = {
            "tenantId": self.tenant_id,
            "capturedAt": iso(BEFORE_AT),
            "applications": [],
            "servicePrincipals": [],
            "oauth2PermissionGrants": [],
            "appRoleAssignments": [],
            "directoryRoleAssignments": [],
        }
        self.truth: list[dict] = []

    # --- primitives -------------------------------------------------------
    def uid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def cred(self, kind: str, start: datetime, days: int, label: str) -> dict:
        c = {"keyId": self.uid(), "displayName": label,
             "startDateTime": iso(start), "endDateTime": iso(start + timedelta(days=days))}
        if kind == "certificate":
            c.update({"type": "AsymmetricX509Cert", "usage": "Verify"})
        return c

    def add_app(self, snap, name, created, owner=None, secrets=1, certs=0):
        app_id = self.uid()
        app = {
            "id": self.uid(), "appId": app_id, "displayName": name,
            "createdDateTime": iso(created),
            "passwordCredentials": [self.cred("password", created, 730, f"secret-{i+1}")
                                    for i in range(secrets)],
            "keyCredentials": [self.cred("certificate", created, 365, f"cert-{i+1}")
                               for i in range(certs)],
            "owners": [owner or self.rng.choice(self.users)],
        }
        sp = {
            "id": self.uid(), "appId": app_id, "displayName": name,
            "createdDateTime": iso(created), "servicePrincipalType": "Application",
            "appOwnerOrganizationId": self.tenant_id,
            "passwordCredentials": [], "keyCredentials": [], "owners": [],
        }
        snap["applications"].append(app)
        snap["servicePrincipals"].append(sp)
        return app, sp

    def add_third_party_sp(self, snap, name, created):
        sp = {
            "id": self.uid(), "appId": self.uid(), "displayName": name,
            "createdDateTime": iso(created), "servicePrincipalType": "Application",
            "appOwnerOrganizationId": self.uid(),  # a different tenant
            "passwordCredentials": [], "keyCredentials": [], "owners": [],
        }
        snap["servicePrincipals"].append(sp)
        return sp

    def assign_app_role(self, snap, sp, perm):
        a = {"id": self.uid(), "principalId": sp["id"], "principalDisplayName": sp["displayName"],
             "resourceId": self.graph_sp_id, "resourceDisplayName": "Microsoft Graph",
             "appRoleId": self.role_ids[perm], "appRoleValue": perm}
        snap["appRoleAssignments"].append(a)
        return a

    def assign_dir_role(self, snap, sp, role_name):
        rid = self.dir_role_ids.setdefault(role_name, self.uid())
        a = {"id": self.uid(), "principalId": sp["id"], "roleDefinitionId": rid,
             "roleName": role_name, "directoryScopeId": "/"}
        snap["directoryRoleAssignments"].append(a)
        return a

    def grant(self, snap, sp, scope, consent="AllPrincipals", principal=None):
        g = {"id": self.uid(), "clientId": sp["id"], "consentType": consent,
             "principalId": principal, "resourceId": self.graph_sp_id, "scope": scope}
        snap["oauth2PermissionGrants"].append(g)
        return g

    def label(self, ctype, object_id, detail_id, label, note, technique=None):
        self.truth.append({"key": f"{ctype}:{object_id}:{detail_id}", "label": label,
                           "technique": technique, "note": note})

    # --- baseline ---------------------------------------------------------
    def build_before(self) -> dict:
        s, rng = self.snap, self.rng
        # A deliberately old, forgotten, high-privilege app.
        _, sp = self.add_app(s, "legacy-mail-archiver", BEFORE_AT - timedelta(days=1900))
        self.assign_app_role(s, sp, "Mail.Read")

        names = [f"{a}-{b}" for a in SYSTEMS for b in ROLES]
        for name in rng.sample(names, 40):
            created = BEFORE_AT - timedelta(days=rng.randint(200, 1800))
            _, sp = self.add_app(s, name, created, certs=rng.choice([0, 0, 1]))
            for perm in rng.sample(LOW_PERMS, rng.randint(1, 2)):
                self.assign_app_role(s, sp, perm)
            if rng.random() < 0.2:
                self.assign_app_role(s, sp, rng.choice(HIGH_PERMS))

        internal = [sp for sp in s["servicePrincipals"]]
        for sp, role in zip(rng.sample(internal[1:], 3),
                            ["Directory Readers", "Directory Readers", "User Administrator"]):
            self.assign_dir_role(s, sp, role)

        for name in THIRD_PARTY:
            sp = self.add_third_party_sp(s, name, BEFORE_AT - timedelta(days=rng.randint(100, 900)))
            self.grant(s, sp, "User.Read openid profile")
        return copy.deepcopy(s)

    # --- mutations --------------------------------------------------------
    def build_after(self) -> dict:
        s, rng = self.snap, self.rng
        s["capturedAt"] = iso(AFTER_AT)

        def when():
            return BEFORE_AT + timedelta(days=rng.randint(1, 13), hours=rng.randint(0, 23))

        apps = s["applications"]
        sp_by_app = {sp["appId"]: sp for sp in s["servicePrincipals"]}
        legacy = apps[0]
        pool = rng.sample(apps[1:], 12)  # distinct targets, no collisions
        rotate, renew, reowner, to_delete, escalate = (
            pool[0:5], pool[5:7], pool[7:9], pool[9], pool[10])

        # ---- benign noise ----
        for app in rotate:  # secret rotation: new secret in, old secret out
            old = app["passwordCredentials"].pop(0)
            new = self.cred("password", when(), 180, "rotated-secret")
            app["passwordCredentials"].append(new)
            self.label(d.CREDENTIAL_REMOVED, app["id"], old["keyId"], "benign", "secret rotation")
            self.label(d.CREDENTIAL_ADDED, app["id"], new["keyId"], "benign", "secret rotation")

        for app in renew:  # cert added ahead of expiry, old one kept: a hard negative
            new = self.cred("certificate", when(), 365, "cert-renewal")
            app["keyCredentials"].append(new)
            self.label(d.CREDENTIAL_ADDED, app["id"], new["keyId"], "benign",
                       "certificate renewal with overlap (hard negative)")

        for name in ["expense-report-bot", "wiki-search-connector"]:  # new internal apps
            app, sp = self.add_app(s, name, when())
            a = self.assign_app_role(s, sp, "User.Read.All")
            self.label(d.APP_CREATED, app["id"], "-", "benign", "new internal app")
            self.label(d.SP_CREATED, sp["id"], "-", "benign", "new internal app")
            self.label(d.APP_ROLE_ASSIGNED, sp["id"], a["id"], "benign", "low-privilege permission")

        # An approved new app that legitimately needs mail access. From snapshots
        # alone it is indistinguishable from an attacker's app: a hard negative.
        app, sp = self.add_app(s, "mailroom-digest-bot", when())
        a = self.assign_app_role(s, sp, "Mail.Read")
        note = "approved new app with mail access (hard negative)"
        self.label(d.APP_CREATED, app["id"], "-", "benign", note)
        self.label(d.SP_CREATED, sp["id"], "-", "benign", note)
        self.label(d.APP_ROLE_ASSIGNED, sp["id"], a["id"], "benign", note)

        for app in reowner:  # team change
            old = app["owners"][0]
            new = rng.choice([u for u in self.users if u != old])
            app["owners"] = [new]
            self.label(d.OWNER_REMOVED, app["id"], old, "benign", "ownership handover")
            self.label(d.OWNER_ADDED, app["id"], new, "benign", "ownership handover")

        user = rng.choice(self.users)  # one user consents to a known SaaS app
        saas = next(sp for sp in s["servicePrincipals"] if sp["displayName"] == THIRD_PARTY[1])
        g = self.grant(s, saas, "Calendars.Read", consent="Principal", principal=user)
        self.label(d.GRANT_ADDED, saas["id"], g["id"], "benign", "single-user consent, low scope")

        # decommissioned app
        sp = sp_by_app[to_delete["appId"]]
        s["applications"].remove(to_delete)
        s["servicePrincipals"].remove(sp)
        self.label(d.APP_DELETED, to_delete["id"], "-", "benign", "decommissioned app")
        self.label(d.SP_DELETED, sp["id"], "-", "benign", "decommissioned app")
        for coll, ctype in (("appRoleAssignments", d.APP_ROLE_REMOVED),
                            ("directoryRoleAssignments", d.DIRECTORY_ROLE_REMOVED)):
            for a in [a for a in s[coll] if a["principalId"] == sp["id"]]:
                s[coll].remove(a)
                self.label(ctype, sp["id"], a["id"], "benign", "decommissioned app")

        # ---- planted persistence ----
        # 1. Extra secret on an old, trusted, mail-reading app.
        # The attacker sometimes mimics the tenant's naming and lifetimes.
        c = self.cred("password", when(), rng.choice([180, 730]),
                      rng.choice(["", "rotated-secret", "secret-2"]))
        legacy["passwordCredentials"].append(c)
        self.label(d.CREDENTIAL_ADDED, legacy["id"], c["keyId"], "malicious",
                   "second secret on dormant high-privilege app", "T1098.001")

        # 2. Privileged directory role handed to an existing service principal.
        sp = sp_by_app[escalate["appId"]]
        a = self.assign_dir_role(s, sp, "Privileged Role Administrator")
        self.label(d.DIRECTORY_ROLE_ASSIGNED, sp["id"], a["id"], "malicious",
                   "privileged directory role on a service principal", "T1098.003")

        # 3. New attacker-owned app with tenant-wide permissions.
        app, sp = self.add_app(s, "Backup Sync Service", when())
        self.label(d.APP_CREATED, app["id"], "-", "malicious",
                   "new app with tenant-wide permissions", "T1136.003")
        self.label(d.SP_CREATED, sp["id"], "-", "malicious",
                   "new app with tenant-wide permissions", "T1136.003")
        for perm in ["Directory.ReadWrite.All", "Mail.ReadWrite"]:
            a = self.assign_app_role(s, sp, perm)
            self.label(d.APP_ROLE_ASSIGNED, sp["id"], a["id"], "malicious",
                       f"{perm} granted to new app", "T1136.003")

        # 4. Tenant-wide consent to an unknown third-party app.
        sp = self.add_third_party_sp(s, "PDF Viewer Pro", when())
        g = self.grant(s, sp, "Mail.Read Files.Read.All offline_access")
        self.label(d.SP_CREATED, sp["id"], "-", "malicious",
                   "unknown multi-tenant app appears", "T1528")
        self.label(d.GRANT_ADDED, sp["id"], g["id"], "malicious",
                   "admin consent to mail and files for unknown app", "T1528")
        return s


def generate(seed: int = 7) -> tuple[dict, dict, list[dict]]:
    t = Tenant(seed)
    before = t.build_before()
    after = t.build_after()
    return before, after, t.truth


def write(out_dir: str | Path, seed: int = 7) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    before, after, truth = generate(seed)
    for name, obj in (("before", before), ("after", after), ("truth", truth)):
        (out / f"{name}.json").write_text(json.dumps(obj, indent=2))
    return out
