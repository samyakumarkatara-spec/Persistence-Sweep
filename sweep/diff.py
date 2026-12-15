"""Diff engine: compare two tenant snapshots and emit typed changes.

Every change has a stable `key` so later stages (risk scoring, evaluation
against ground truth) can refer to it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

# Change types
APP_CREATED = "APP_CREATED"
APP_DELETED = "APP_DELETED"
SP_CREATED = "SP_CREATED"
SP_DELETED = "SP_DELETED"
CREDENTIAL_ADDED = "CREDENTIAL_ADDED"
CREDENTIAL_REMOVED = "CREDENTIAL_REMOVED"
OWNER_ADDED = "OWNER_ADDED"
OWNER_REMOVED = "OWNER_REMOVED"
GRANT_ADDED = "GRANT_ADDED"
GRANT_REMOVED = "GRANT_REMOVED"
GRANT_SCOPE_EXPANDED = "GRANT_SCOPE_EXPANDED"
GRANT_SCOPE_REDUCED = "GRANT_SCOPE_REDUCED"
APP_ROLE_ASSIGNED = "APP_ROLE_ASSIGNED"
APP_ROLE_REMOVED = "APP_ROLE_REMOVED"
DIRECTORY_ROLE_ASSIGNED = "DIRECTORY_ROLE_ASSIGNED"
DIRECTORY_ROLE_REMOVED = "DIRECTORY_ROLE_REMOVED"


@dataclass(frozen=True)
class Change:
    type: str
    object_kind: str   # application | servicePrincipal
    object_id: str     # the identity the change happened to
    object_name: str
    detail_id: str     # credential keyId, grant id, owner id... ("-" if none)
    detail: dict = field(default_factory=dict, compare=False)

    @property
    def key(self) -> str:
        return f"{self.type}:{self.object_id}:{self.detail_id}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key"] = self.key
        return d


def _by_id(items: list[dict]) -> dict[str, dict]:
    return {i["id"]: i for i in items}


def _credentials(obj: dict) -> dict[str, dict]:
    """All credentials on an object keyed by keyId, tagged with their kind."""
    out = {}
    for c in obj.get("passwordCredentials", []):
        out[c["keyId"]] = {**c, "credentialType": "password"}
    for c in obj.get("keyCredentials", []):
        out[c["keyId"]] = {**c, "credentialType": "certificate"}
    return out


def _diff_identities(before, after, kind, created, deleted) -> list[Change]:
    changes: list[Change] = []
    b, a = _by_id(before), _by_id(after)

    for oid in a.keys() - b.keys():
        o = a[oid]
        changes.append(Change(created, kind, oid, o["displayName"], "-", {
            "appId": o.get("appId"),
            "createdDateTime": o.get("createdDateTime"),
            "appOwnerOrganizationId": o.get("appOwnerOrganizationId"),
            "credentialCount": len(_credentials(o)),
            "owners": o.get("owners", []),
        }))
    for oid in b.keys() - a.keys():
        o = b[oid]
        changes.append(Change(deleted, kind, oid, o["displayName"], "-",
                              {"appId": o.get("appId")}))

    # Objects present in both snapshots: compare credentials and owners.
    for oid in a.keys() & b.keys():
        ob, oa = b[oid], a[oid]
        cb, ca = _credentials(ob), _credentials(oa)
        for kid in ca.keys() - cb.keys():
            changes.append(Change(CREDENTIAL_ADDED, kind, oid, oa["displayName"], kid, {
                **ca[kid],
                "objectCreatedDateTime": oa.get("createdDateTime"),
                "credentialCountAfter": len(ca),
            }))
        for kid in cb.keys() - ca.keys():
            changes.append(Change(CREDENTIAL_REMOVED, kind, oid, oa["displayName"],
                                  kid, cb[kid]))
        owb, owa = set(ob.get("owners", [])), set(oa.get("owners", []))
        for owner in owa - owb:
            changes.append(Change(OWNER_ADDED, kind, oid, oa["displayName"], owner))
        for owner in owb - owa:
            changes.append(Change(OWNER_REMOVED, kind, oid, oa["displayName"], owner))
    return changes


def diff_snapshots(before: dict, after: dict) -> list[Change]:
    changes: list[Change] = []
    changes += _diff_identities(before["applications"], after["applications"],
                                "application", APP_CREATED, APP_DELETED)
    changes += _diff_identities(before["servicePrincipals"], after["servicePrincipals"],
                                "servicePrincipal", SP_CREATED, SP_DELETED)

    # Names for principals referenced by grants and assignments.
    names = {sp["id"]: sp["displayName"]
             for snap in (before, after) for sp in snap["servicePrincipals"]}

    def name(pid: str) -> str:
        return names.get(pid, pid)

    # Delegated permission grants (user or admin consent).
    gb, ga = _by_id(before["oauth2PermissionGrants"]), _by_id(after["oauth2PermissionGrants"])
    for gid in ga.keys() - gb.keys():
        g = ga[gid]
        changes.append(Change(GRANT_ADDED, "servicePrincipal", g["clientId"],
                              name(g["clientId"]), gid, {
                                  "consentType": g["consentType"],
                                  "principalId": g.get("principalId"),
                                  "scopes": g["scope"].split(),
                              }))
    for gid in gb.keys() - ga.keys():
        g = gb[gid]
        changes.append(Change(GRANT_REMOVED, "servicePrincipal", g["clientId"],
                              name(g["clientId"]), gid, {"scopes": g["scope"].split()}))
    for gid in ga.keys() & gb.keys():
        sb, sa = set(gb[gid]["scope"].split()), set(ga[gid]["scope"].split())
        g = ga[gid]
        if sa - sb:
            changes.append(Change(GRANT_SCOPE_EXPANDED, "servicePrincipal", g["clientId"],
                                  name(g["clientId"]), gid, {
                                      "consentType": g["consentType"],
                                      "addedScopes": sorted(sa - sb),
                                  }))
        if sb - sa:
            changes.append(Change(GRANT_SCOPE_REDUCED, "servicePrincipal", g["clientId"],
                                  name(g["clientId"]), gid,
                                  {"removedScopes": sorted(sb - sa)}))

    # Application permissions (app role assignments).
    rb, ra = _by_id(before["appRoleAssignments"]), _by_id(after["appRoleAssignments"])
    for rid in ra.keys() - rb.keys():
        r = ra[rid]
        changes.append(Change(APP_ROLE_ASSIGNED, "servicePrincipal", r["principalId"],
                              name(r["principalId"]), rid, {
                                  "permission": r.get("appRoleValue"),
                                  "resource": r.get("resourceDisplayName"),
                              }))
    for rid in rb.keys() - ra.keys():
        r = rb[rid]
        changes.append(Change(APP_ROLE_REMOVED, "servicePrincipal", r["principalId"],
                              name(r["principalId"]), rid,
                              {"permission": r.get("appRoleValue")}))

    # Directory roles held by service principals.
    db, da = _by_id(before["directoryRoleAssignments"]), _by_id(after["directoryRoleAssignments"])
    for did in da.keys() - db.keys():
        d = da[did]
        changes.append(Change(DIRECTORY_ROLE_ASSIGNED, "servicePrincipal", d["principalId"],
                              name(d["principalId"]), did, {"roleName": d["roleName"]}))
    for did in db.keys() - da.keys():
        d = db[did]
        changes.append(Change(DIRECTORY_ROLE_REMOVED, "servicePrincipal", d["principalId"],
                              name(d["principalId"]), did, {"roleName": d["roleName"]}))

    changes.sort(key=lambda c: (c.type, c.object_name, c.detail_id))
    return changes
