"""Risk scorer: turn raw changes into ranked findings.

Each rule encodes one attacker behaviour and maps to a MITRE ATT&CK
technique. Scores are additive so every point can be explained to the
person who has to act on the finding.

The scorer sees only what two snapshots can show: what changed and what
the identity is allowed to do. It does not know who made the change.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from . import diff as d
from .diff import Change

HIGH = 70
MEDIUM = 40

HIGH_IMPACT_EXACT = {
    "Directory.ReadWrite.All", "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All", "RoleManagement.ReadWrite.Directory",
    "User.ReadWrite.All", "Group.ReadWrite.All", "full_access_as_app",
}
HIGH_IMPACT_PREFIX = ("Mail.", "Files.", "Sites.")  # bulk access to content
PRIVILEGED_ROLES = {
    "Global Administrator", "Privileged Role Administrator",
    "Privileged Authentication Administrator", "Application Administrator",
    "Cloud Application Administrator", "Hybrid Identity Administrator",
    "User Administrator", "Exchange Administrator", "Security Administrator",
}

RECOMMEND = {
    d.CREDENTIAL_ADDED: "Confirm with the app owner. If unclaimed, check sign-in logs for this "
                        "keyId, then remove the credential.",
    d.DIRECTORY_ROLE_ASSIGNED: "Verify against an approved change. If none, remove the role "
                               "assignment and review what the identity did while it held it.",
    d.APP_ROLE_ASSIGNED: "Verify the permission was requested and approved. If not, revoke it.",
    d.APP_CREATED: "Identify who created the app. If unknown, disable its service principal "
                   "before deleting so evidence is kept.",
    d.SP_CREATED: "Identify who onboarded this app. If unknown, disable sign-in for it.",
    d.GRANT_ADDED: "Revoke the consent grant and check which mailboxes or files were accessed.",
    d.GRANT_SCOPE_EXPANDED: "Revoke the added scopes unless an approved request exists.",
    d.OWNER_ADDED: "Confirm the new owner is expected; owners can add credentials.",
}


def is_high_impact(permission: str | None) -> bool:
    if not permission:
        return False
    return permission in HIGH_IMPACT_EXACT or permission.startswith(HIGH_IMPACT_PREFIX)


def _parse(ts: str | None) -> datetime | None:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None


@dataclass
class Finding:
    change: Change
    score: int
    technique: str | None
    reasons: list[str]
    recommendation: str

    @property
    def severity(self) -> str:
        return "HIGH" if self.score >= HIGH else "MEDIUM" if self.score >= MEDIUM else "LOW"

    def to_dict(self) -> dict:
        return {"score": self.score, "severity": self.severity, "technique": self.technique,
                "reasons": self.reasons, "recommendation": self.recommendation,
                "change": self.change.to_dict()}


class Context:
    """Everything the rules need to know about the tenant around a change."""

    def __init__(self, before: dict, after: dict, changes: list[Change]):
        self.tenant_id = after.get("tenantId")
        self.captured = _parse(after.get("capturedAt"))
        self.before_sp_ids = {sp["id"] for sp in before["servicePrincipals"]}
        self.apps = {a["id"]: a for snap in (before, after) for a in snap["applications"]}
        self.sps = {s["id"]: s for snap in (before, after) for s in snap["servicePrincipals"]}
        self.sp_by_app_id = {s["appId"]: s for s in self.sps.values()}
        self.app_perms: dict[str, set[str]] = {}
        for r in after["appRoleAssignments"]:
            self.app_perms.setdefault(r["principalId"], set()).add(r.get("appRoleValue") or "")
        self.dir_roles: dict[str, set[str]] = {}
        for r in after["directoryRoleAssignments"]:
            self.dir_roles.setdefault(r["principalId"], set()).add(r["roleName"])
        self.grants: dict[str, list[dict]] = {}
        for g in after["oauth2PermissionGrants"]:
            self.grants.setdefault(g["clientId"], []).append(g)
        self.rotated = {c.object_id for c in changes if c.type == d.CREDENTIAL_REMOVED}

    def sp_for(self, change: Change) -> dict | None:
        if change.object_kind == "application":
            app = self.apps.get(change.object_id)
            return self.sp_by_app_id.get(app["appId"]) if app else None
        return self.sps.get(change.object_id)

    def privilege(self, sp: dict | None) -> tuple[list[str], list[str]]:
        """High-impact app permissions and privileged directory roles held now."""
        if not sp:
            return [], []
        perms = sorted(p for p in self.app_perms.get(sp["id"], ()) if is_high_impact(p))
        roles = sorted(r for r in self.dir_roles.get(sp["id"], ()) if r in PRIVILEGED_ROLES)
        return perms, roles

    def is_new(self, sp: dict | None) -> bool:
        return bool(sp) and sp["id"] not in self.before_sp_ids

    def is_third_party(self, sp: dict | None) -> bool:
        owner = (sp or {}).get("appOwnerOrganizationId")
        return bool(owner and self.tenant_id and owner != self.tenant_id)


# --- rules ---------------------------------------------------------------
# Each rule returns (technique, [(points, reason), ...]).

def _credential_added(c: Change, ctx: Context):
    sp = ctx.sp_for(c)
    perms, roles = ctx.privilege(sp)
    s = [(20, "new credential on an existing identity")]
    if c.object_id not in ctx.rotated:
        s.append((25, "net-new: no credential was removed, so this is not a rotation"))
    if perms or roles:
        s.append((30, "identity is highly privileged: " + ", ".join(perms + roles)))
    created = _parse(c.detail.get("objectCreatedDateTime"))
    if created and ctx.captured and (ctx.captured - created).days > 730:
        s.append((10, "identity is over two years old, so changes to it draw little attention"))
    start, end = _parse(c.detail.get("startDateTime")), _parse(c.detail.get("endDateTime"))
    if start and end and (end - start).days > 365:
        s.append((5, "credential is valid for more than a year"))
    if not c.detail.get("displayName"):
        s.append((5, "credential has no description"))
    if c.object_kind == "servicePrincipal":
        s.append((10, "credential sits on the service principal, not the app registration"))
    return "T1098.001", s


def _directory_role_assigned(c: Change, ctx: Context):
    s = [(30, "directory role assigned to a non-human identity")]
    if c.detail.get("roleName") in PRIVILEGED_ROLES:
        s.append((50, f"{c.detail['roleName']} is a privileged role"))
    if not ctx.is_new(ctx.sp_for(c)):
        s.append((10, "existing identity was escalated"))
    return "T1098.003", s


def _app_role_assigned(c: Change, ctx: Context):
    sp, perm = ctx.sp_for(c), c.detail.get("permission")
    new = ctx.is_new(sp)
    s = [(10, "application permission granted")]
    if is_high_impact(perm):
        s.append((45, f"{perm} is tenant-wide and needs no signed-in user"))
        if "ReadWrite" in perm:
            s.append((10, "permission allows writes"))
    if new:
        s.append((20, "identity was created in this window"))
    return ("T1136.003" if new else "T1098.003"), s


def _identity_created(c: Change, ctx: Context):
    sp = ctx.sp_for(c)
    perms, roles = ctx.privilege(sp)
    s = [(15, "new non-human identity")]
    if perms:
        s.append((50, "created with high-impact permissions: " + ", ".join(perms)))
        if len(perms) > 1:
            s.append((10, "holds more than one high-impact permission"))
    if roles:
        s.append((25, "created with privileged role: " + ", ".join(roles)))
    if c.type == d.SP_CREATED and ctx.is_third_party(sp):
        s.append((15, "app is owned by another tenant"))
        wide = [g for g in ctx.grants.get(sp["id"], ()) if g["consentType"] == "AllPrincipals"
                and any(is_high_impact(x) for x in g["scope"].split())]
        if wide:
            s.append((40, "already holds tenant-wide consent to sensitive data"))
            return "T1528", s
    return "T1136.003", s


def _grant(c: Change, ctx: Context):
    sp = ctx.sp_for(c)
    scopes = c.detail.get("scopes") or c.detail.get("addedScopes") or []
    sensitive = [x for x in scopes if is_high_impact(x)]
    s = [(10, "delegated permission consent")]
    if c.detail.get("consentType") == "AllPrincipals":
        s.append((30, "consent covers every user in the tenant"))
    if sensitive:
        s.append((30, "scopes reach sensitive data: " + ", ".join(sensitive)))
    if "offline_access" in scopes:
        s.append((10, "offline_access lets the app keep access via refresh tokens"))
    if ctx.is_new(sp):
        s.append((15, "app first appeared in this window"))
    if ctx.is_third_party(sp):
        s.append((5, "app is owned by another tenant"))
    return "T1528", s


def _owner_added(c: Change, ctx: Context):
    perms, roles = ctx.privilege(ctx.sp_for(c))
    s = [(10, "new owner can add credentials to this identity")]
    if perms or roles:
        s.append((30, "identity is highly privileged: " + ", ".join(perms + roles)))
    return "T1098", s


RULES = {
    d.CREDENTIAL_ADDED: _credential_added,
    d.DIRECTORY_ROLE_ASSIGNED: _directory_role_assigned,
    d.APP_ROLE_ASSIGNED: _app_role_assigned,
    d.APP_CREATED: _identity_created,
    d.SP_CREATED: _identity_created,
    d.GRANT_ADDED: _grant,
    d.GRANT_SCOPE_EXPANDED: _grant,
    d.OWNER_ADDED: _owner_added,
}


def score_changes(changes: list[Change], before: dict, after: dict) -> list[Finding]:
    ctx = Context(before, after, changes)
    findings = []
    for c in changes:
        rule = RULES.get(c.type)
        if rule is None:  # removals and deletions reduce access; not persistence
            findings.append(Finding(c, 0, None, ["removal: reduces access"], "No action."))
            continue
        technique, signals = rule(c, ctx)
        total = min(100, sum(p for p, _ in signals))
        findings.append(Finding(c, total, technique, [f"+{p} {r}" for p, r in signals],
                                RECOMMEND[c.type]))
    findings.sort(key=lambda f: (-f.score, f.change.object_name, f.change.type))
    return findings
