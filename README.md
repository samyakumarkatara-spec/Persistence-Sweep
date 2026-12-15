# Persistence Sweep

Find attacker backdoors in Entra ID **non-human identities** (app registrations
and service principals) by diffing two point-in-time snapshots of a tenant.

## Why

After an identity compromise, responders reset user passwords and revoke
sessions. Credentials added to apps survive all of that. Audit logs help, but
their retention is often shorter than the attacker's dwell time. A backup
already knows the "before" state, so a snapshot diff can answer:

> What changed on our apps while the attacker was inside, and which of those
> changes are dangerous?

## Status

| Stage | State |
|---|---|
| Snapshot format (Microsoft Graph field names) | done |
| Synthetic tenant with planted attacks and ground truth | done |
| Diff engine | done |
| Risk scorer mapped to MITRE ATT&CK | done |
| Precision / recall evaluation | done |
| Report for the security lead | done |
| Live snapshotter against a real test tenant | later |

## Quick start

No dependencies beyond Python 3.10+.

```bash
python -m sweep synth --out data --seed 7      # generate before / after / truth
python -m sweep diff data/before.json data/after.json
python -m sweep eval data/before.json data/after.json data/truth.json
python -m sweep scan data/before.json data/after.json   # ranked findings with reasons
python -m sweep report data/before.json data/after.json --out data/report.html
python -m sweep benchmark --seeds 200                   # precision / recall
python -m unittest discover tests
```

## Snapshot format

One JSON document per capture:

| Collection | What it holds |
|---|---|
| `applications` | App registrations, with credential **metadata** and owners |
| `servicePrincipals` | The app's identity in this tenant; `appOwnerOrganizationId` shows whether it is home-grown or third-party |
| `oauth2PermissionGrants` | Delegated permissions (user or admin consent) |
| `appRoleAssignments` | Application permissions, e.g. `Mail.Read` on Microsoft Graph |
| `directoryRoleAssignments` | Directory roles held by service principals |

Secret values are never stored. Only `keyId`, display name and validity dates
are needed to see that a credential appeared.

Two fields are conveniences the live snapshotter will have to resolve itself:
`appRoleValue` (Graph returns only `appRoleId`) and `roleName`.

## What the synthetic tenant plants

Four persistence moves, hidden among routine developer activity:

| # | Move | ATT&CK |
|---|---|---|
| 1 | Second secret on a five-year-old app that can read all mail | T1098.001 Additional Cloud Credentials |
| 2 | Privileged directory role assigned to an existing service principal | T1098.003 Additional Cloud Roles |
| 3 | New app granted `Directory.ReadWrite.All` and `Mail.ReadWrite` | T1136.003 Create Cloud Account |
| 4 | Tenant-wide consent for an unknown third-party app to read mail and files | T1528 Steal Application Access Token |

Benign noise: secret rotations, certificate renewals that overlap the old cert
(a deliberate hard negative, since it looks just like move 1), new low-privilege
internal apps, ownership handovers, a single-user consent, a decommissioned app.

## How scoring works

Each change type has a rule. A rule adds points for independent signals, and
every point is printed with its reason, so a responder can see why a finding
ranks where it does. Scores cap at 100; 70+ is high, 40 to 69 is medium.

The signals fall into three groups:

- **What changed.** A net-new credential (nothing removed, so not a rotation),
  a directory role on a non-human identity, tenant-wide consent.
- **How much the identity can do.** High-impact application permissions
  (mail, files, directory write) and privileged directory roles.
- **How likely anyone is to notice.** Identities over two years old, apps
  owned by another tenant, credentials with no description.

Removals and deletions score zero: they reduce access.

## Results

200 synthetic tenants, 1,600 malicious changes, 5,965 benign changes.

| Flag at | Precision | Recall | Attacks caught |
|---|---|---|---|
| High (70+) | 85% | 100% | 800 / 800 |
| Medium (40+) | 55% | 100% | 800 / 800 |

All false positives at the high threshold come from two cases:

1. **An approved new app with mail access** (200). From two snapshots it looks
   the same as an attacker's app. Only knowing who created it, or matching it
   to a change ticket, separates them.
2. **A certificate renewed without removing the old one, on a privileged
   app** (83). Structurally identical to the backdoor in move 1.

### How far to trust these numbers

The same person wrote the attacks and the detector, so 100% recall is an
upper bound, not a prediction. The benchmark shows the rules behave as
designed and where they are blind. It says nothing about attacks outside the
four planted moves, such as federated identity credentials or changes made
and reverted between two snapshots. Real validation needs a test tenant and
someone else planting the changes.

## The report

`sweep report` writes one self-contained HTML page for the person who signs
off that the tenant is clean. A sample is in `data/report.html`.

- Findings are grouped by identity, because the decision is per app ("is this
  one compromised?"), not per change.
- Each finding shows the evidence, the points behind its score, the ATT&CK
  technique and a recommended action.
- Low-scoring changes and removals are counted but left off the page.
- Tenant data is HTML-escaped. App display names are attacker-controlled.

## Design choices

- **Read-only.** The tool recommends; it never removes a credential. Deleting
  one that a production workload uses causes an outage.
- **Snapshots over audit logs.** Works even when logs have aged out.
  Trade-off: anything added and removed between two captures is invisible.
- **Stable change keys** (`TYPE:objectId:detailId`) so scoring and evaluation
  can refer to the same change.
