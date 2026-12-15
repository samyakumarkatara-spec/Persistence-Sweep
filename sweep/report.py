"""One-page HTML report for the person who signs off that a tenant is clean.

Findings are grouped by identity, because the decision a responder makes is
per app ("is this one compromised?"), not per change. The page is a single
self-contained file with no scripts or external assets, so it can be
attached to an incident ticket or printed.

Everything that comes from the tenant is HTML-escaped: display names are
attacker-controlled input.
"""
from __future__ import annotations

from html import escape

from .diff import Change, diff_snapshots
from .score import HIGH, MEDIUM, Context, Finding, score_changes

TECHNIQUES = {
    "T1098": "Account Manipulation",
    "T1098.001": "Additional Cloud Credentials",
    "T1098.003": "Additional Cloud Roles",
    "T1136.003": "Create Cloud Account",
    "T1528": "Steal Application Access Token",
}
LABELS = {
    "APP_CREATED": "App registration created",
    "SP_CREATED": "Service principal created",
    "CREDENTIAL_ADDED": "Credential added",
    "OWNER_ADDED": "Owner added",
    "GRANT_ADDED": "Consent granted",
    "GRANT_SCOPE_EXPANDED": "Consent scopes expanded",
    "APP_ROLE_ASSIGNED": "Application permission granted",
    "DIRECTORY_ROLE_ASSIGNED": "Directory role assigned",
}
EVIDENCE_KEYS = [
    ("credentialType", "type"), ("displayName", "description"), ("keyId", "keyId"),
    ("startDateTime", "valid from"), ("endDateTime", "valid to"),
    ("permission", "permission"), ("roleName", "role"), ("consentType", "consent"),
    ("scopes", "scopes"), ("addedScopes", "added scopes"),
]

CSS = """
:root { --ink:#1c2330; --muted:#5d6878; --line:#dfe3ea; --bg:#f6f7f9;
        --high:#b3261e; --high-bg:#fcebe9; --med:#8a5a00; --med-bg:#fdf3dc; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink);
       font:15px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width:980px; margin:0 auto; padding:40px 24px 64px; }
h1 { font-size:26px; margin:0 0 4px; }
h2 { font-size:17px; margin:36px 0 12px; }
.meta { color:var(--muted); font-size:13px; }
.meta code, td code { font:12px ui-monospace, Menlo, Consolas, monospace; }
.verdict { margin:24px 0 0; padding:14px 18px; border-left:4px solid var(--high);
           background:#fff; font-size:16px; }
.verdict.clear { border-color:#2e7d4f; }
.tiles { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-top:16px; }
.tile { background:#fff; border:1px solid var(--line); border-radius:8px; padding:14px 16px; }
.tile b { display:block; font-size:26px; line-height:1.2; }
.tile span { color:var(--muted); font-size:13px; }
.card { background:#fff; border:1px solid var(--line); border-radius:8px;
        margin-bottom:16px; overflow:hidden; break-inside:avoid; }
.card header { display:flex; gap:14px; align-items:center; padding:14px 18px;
               border-bottom:1px solid var(--line); }
.card h3 { margin:0; font-size:16px; }
.card .sub { color:var(--muted); font-size:13px; }
.badge { flex:none; min-width:46px; text-align:center; font-weight:700; border-radius:6px;
         padding:6px 8px; }
.HIGH { color:var(--high); background:var(--high-bg); }
.MEDIUM { color:var(--med); background:var(--med-bg); }
table { width:100%; border-collapse:collapse; table-layout:fixed; }
th:nth-child(1) { width:76px; }
th:nth-child(2) { width:44%; }
th { text-align:left; font-size:12px; color:var(--muted); font-weight:600;
     text-transform:uppercase; letter-spacing:.04em; padding:8px 18px; }
td { vertical-align:top; padding:12px 18px; border-top:1px solid var(--line); }
td.score { width:64px; font-weight:700; }
td ul { margin:0; padding-left:18px; }
td .ev { color:var(--muted); font-size:13px; margin-top:4px; overflow-wrap:anywhere; }
.action { margin-top:8px; font-size:14px; }
.tech { display:inline-block; font-size:12px; border:1px solid var(--line); border-radius:4px;
        padding:1px 6px; margin-left:6px; color:var(--muted); white-space:nowrap; }
.notes li { margin-bottom:6px; }
.signoff { display:grid; grid-template-columns:2fr 1fr; gap:32px; margin-top:28px; }
.signoff div { border-top:1px solid var(--ink); padding-top:6px; color:var(--muted);
               font-size:13px; }
@media (max-width:640px) { .tiles { grid-template-columns:repeat(2,1fr); } }
@media print { body { background:#fff; } main { padding:0; } }
"""


def _evidence(c: Change) -> str:
    parts = []
    for key, label in EVIDENCE_KEYS:
        value = c.detail.get(key) if key != "keyId" else (
            c.detail_id if c.type == "CREDENTIAL_ADDED" else None)
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            value = ", ".join(value)
        parts.append(f"{escape(label)}: <code>{escape(str(value))}</code>")
    return " &middot; ".join(parts)


def _group(findings: list[Finding], ctx: Context) -> list[dict]:
    """Group findings by identity (app registration and its service principal)."""
    groups: dict[str, dict] = {}
    for f in findings:
        sp = ctx.sp_for(f.change)
        key = sp["appId"] if sp else f.change.object_id
        g = groups.setdefault(key, {"name": f.change.object_name, "sp": sp, "findings": []})
        g["findings"].append(f)
    out = list(groups.values())
    for g in out:
        g["top"] = max(f.score for f in g["findings"])
    out.sort(key=lambda g: (-g["top"], g["name"]))
    return out


def _card(g: dict, ctx: Context) -> str:
    sp = g["sp"]
    perms, roles = ctx.privilege(sp)
    facts = ["third-party app" if ctx.is_third_party(sp) else "home-tenant app",
             "created in this window" if ctx.is_new(sp) else "existed before the window"]
    if perms or roles:
        facts.append("holds " + ", ".join(perms + roles))
    severity = "HIGH" if g["top"] >= HIGH else "MEDIUM"
    rows = []
    for f in g["findings"]:
        reasons = "".join(f"<li>{escape(r)}</li>" for r in f.reasons)
        tech = (f'<span class="tech">{escape(f.technique)} '
                f'{escape(TECHNIQUES.get(f.technique, ""))}</span>') if f.technique else ""
        ev = _evidence(f.change)
        rows.append(
            f'<tr><td class="score">{f.score}</td>'
            f'<td><strong>{escape(LABELS.get(f.change.type, f.change.type))}</strong>{tech}'
            + (f'<div class="ev">{ev}</div>' if ev else "")
            + f'</td><td><ul>{reasons}</ul>'
            f'<div class="action"><strong>Action:</strong> {escape(f.recommendation)}</div>'
            f'</td></tr>')
    return (
        f'<section class="card"><header><div class="badge {severity}">{g["top"]}</div>'
        f'<div><h3>{escape(g["name"])}</h3>'
        f'<div class="sub">{escape(" · ".join(facts))}</div></div></header>'
        f'<table><thead><tr><th>Score</th><th>Change and evidence</th>'
        f'<th>Why it ranks here</th></tr></thead><tbody>{"".join(rows)}</tbody></table>'
        f'</section>')


def build_report(before: dict, after: dict, min_score: int = MEDIUM) -> str:
    changes = diff_snapshots(before, after)
    findings = score_changes(changes, before, after)
    ctx = Context(before, after, changes)
    shown = [f for f in findings if f.score >= min_score]
    groups = _group(shown, ctx)
    high_groups = [g for g in groups if g["top"] >= HIGH]
    n_high = sum(f.score >= HIGH for f in shown)
    hidden = len(findings) - len(shown)

    if high_groups:
        verdict = (f'<p class="verdict"><strong>{len(high_groups)} '
                   f'{"identity needs" if len(high_groups) == 1 else "identities need"} '
                   f'review</strong> before this tenant can be declared clean.</p>')
    else:
        verdict = ('<p class="verdict clear"><strong>No high-risk changes</strong> '
                   'to non-human identities in this window.</p>')

    tiles = "".join(f'<div class="tile"><b>{n}</b><span>{escape(label)}</span></div>'
                    for n, label in [
                        (len(high_groups), "identities at high risk"),
                        (n_high, "high-risk changes"),
                        (len(shown) - n_high, "medium-risk changes"),
                        (len(changes), "changes in total"),
                    ])
    cards = "".join(_card(g, ctx) for g in groups) or "<p>Nothing to review.</p>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Persistence sweep report</title><style>{CSS}</style></head>
<body><main>
<h1>Non-human identity persistence sweep</h1>
<div class="meta">Tenant <code>{escape(str(after.get("tenantId", "unknown")))}</code>
 &middot; window {escape(str(before.get("capturedAt", "?")))} to
 {escape(str(after.get("capturedAt", "?")))}</div>
{verdict}
<div class="tiles">{tiles}</div>

<h2>Identities to review</h2>
{cards}

<h2>Reading this report</h2>
<ul class="notes">
<li>Scores run from 0 to 100. {HIGH} and above is high, {MEDIUM} to {HIGH - 1} is medium.
 This page shows changes scoring {min_score} or more; {hidden} lower-scoring
 {"change is" if hidden == 1 else "changes are"} omitted, including all removals.</li>
<li>A high score means the change matches how attackers keep access. It is not proof
 of compromise. An approved new app with mail access, or a certificate renewed without
 retiring the old one, will also rank high. Confirm with the owner before acting.</li>
<li>The sweep compares two snapshots. A change made and reverted between them is not
 visible, and the snapshots do not record who made a change.</li>
<li>Nothing has been changed in the tenant. Every action here is a recommendation.</li>
</ul>

<div class="signoff"><div>Reviewed by</div><div>Date</div></div>
</main></body></html>
"""
