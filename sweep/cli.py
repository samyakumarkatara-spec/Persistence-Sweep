"""Command line entry point: python -m sweep <command>"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from . import evaluate, synth
from .diff import diff_snapshots
from .report import build_report
from .score import score_changes


def _load(path: str):
    return json.loads(Path(path).read_text())


def _summarise(detail: dict) -> str:
    keep = ("credentialType", "displayName", "endDateTime", "permission", "roleName",
            "consentType", "scopes", "addedScopes", "removedScopes")
    return ", ".join(f"{k}={detail[k]}" for k in keep if detail.get(k) not in (None, ""))


def cmd_synth(args):
    out = synth.write(args.out, args.seed)
    print(f"Wrote before.json, after.json, truth.json to {out}/")


def cmd_diff(args):
    changes = diff_snapshots(_load(args.before), _load(args.after))
    if args.json:
        print(json.dumps([c.to_dict() for c in changes], indent=2))
        return
    current = None
    for c in changes:
        if c.type != current:
            current = c.type
            print(f"\n{current}")
        print(f"  {c.object_name:<28} {_summarise(c.detail)}")
    counts = Counter(c.type for c in changes)
    print(f"\n{len(changes)} changes across {len(counts)} types")


def cmd_eval(args):
    """Check the diff against ground truth: did we see every planted change?"""
    found = {c.key for c in diff_snapshots(_load(args.before), _load(args.after))}
    truth = {t["key"]: t for t in _load(args.truth)}
    missed = truth.keys() - found
    unexplained = found - truth.keys()
    malicious = [k for k, t in truth.items() if t["label"] == "malicious"]
    print(f"Ground-truth changes : {len(truth)} "
          f"({len(malicious)} malicious, {len(truth) - len(malicious)} benign)")
    print(f"Captured by diff     : {len(truth) - len(missed)}/{len(truth)}")
    print(f"Malicious captured   : {len(set(malicious) & found)}/{len(malicious)}")
    print(f"Unexplained changes  : {len(unexplained)}")
    for k in sorted(missed):
        print(f"  MISSED      {k}  ({truth[k]['note']})")
    for k in sorted(unexplained):
        print(f"  UNEXPLAINED {k}")
    raise SystemExit(1 if missed or unexplained else 0)


def cmd_scan(args):
    """Diff two snapshots and print findings ranked by risk."""
    before, after = _load(args.before), _load(args.after)
    findings = [f for f in score_changes(diff_snapshots(before, after), before, after)
                if f.score >= args.min_score]
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        return
    for f in findings:
        c = f.change
        print(f"\n[{f.score:>3} {f.severity}] {c.type}  {c.object_name}  ({f.technique})")
        if _summarise(c.detail):
            print(f"    {_summarise(c.detail)}")
        for r in f.reasons:
            print(f"    {r}")
        print(f"    -> {f.recommendation}")
    sev = Counter(f.severity for f in findings)
    print(f"\n{len(findings)} findings: {sev['HIGH']} high, {sev['MEDIUM']} medium, "
          f"{sev['LOW']} low")


def cmd_report(args):
    """Write the one-page HTML report."""
    html = build_report(_load(args.before), _load(args.after), args.min_score)
    Path(args.out).write_text(html, encoding="utf-8")
    print(f"Wrote {args.out}")


def cmd_benchmark(args):
    """Precision and recall over many synthetic tenants."""
    results = evaluate.benchmark(args.seeds)
    print(f"{args.seeds} synthetic tenants\n")
    for name, r in results.items():
        print(f"Flag at {name} (score >= {r['threshold']})")
        print(f"  precision {r['precision']:.0%}   recall {r['recall']:.0%}   "
              f"(TP {r['tp']}, FP {r['fp']}, FN {r['fn']})")
        print(f"  attacks with at least one flagged change: "
              f"{r['incidents_hit']}/{r['incidents']}")
        for label, causes in (("false positives", r["fp_causes"]), ("missed", r["miss_causes"])):
            for note, n in causes.most_common():
                print(f"    {label}: {n:>4}  {note}")
        print()


def main(argv=None):
    p = argparse.ArgumentParser(prog="sweep", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("synth", help="generate a synthetic before/after tenant")
    s.add_argument("--out", default="data")
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(fn=cmd_synth)

    s = sub.add_parser("diff", help="show what changed between two snapshots")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_diff)

    s = sub.add_parser("eval", help="compare the diff against ground truth")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("truth")
    s.set_defaults(fn=cmd_eval)

    s = sub.add_parser("scan", help="rank changes between two snapshots by risk")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("--min-score", type=int, default=40)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("report", help="write a one-page HTML report")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("--out", default="report.html")
    s.add_argument("--min-score", type=int, default=40)
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("benchmark", help="precision/recall over many synthetic tenants")
    s.add_argument("--seeds", type=int, default=50)
    s.set_defaults(fn=cmd_benchmark)

    args = p.parse_args(argv)
    args.fn(args)
