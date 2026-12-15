"""Measure the scorer against ground truth."""
from __future__ import annotations

from collections import Counter

from .diff import diff_snapshots
from .score import HIGH, MEDIUM, score_changes
from .synth import generate


def confusion(findings, truth: list[dict], threshold: int) -> dict:
    labels = {t["key"]: t for t in truth}
    tp = fp = fn = 0
    false_positives, missed = [], []
    hit_techniques, all_techniques = set(), set()
    for f in findings:
        t = labels.get(f.change.key)
        malicious = bool(t and t["label"] == "malicious")
        flagged = f.score >= threshold
        if malicious:
            all_techniques.add(t["technique"])
        if flagged and malicious:
            tp += 1
            hit_techniques.add(t["technique"])
        elif flagged:
            fp += 1
            false_positives.append((f, t["note"] if t else "unlabelled"))
        elif malicious:
            fn += 1
            missed.append((f, t["note"]))
    return {"tp": tp, "fp": fp, "fn": fn, "false_positives": false_positives,
            "missed": missed, "incidents_hit": len(hit_techniques),
            "incidents": len(all_techniques)}


def ratios(tp: int, fp: int, fn: int) -> tuple[float, float]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return precision, recall


def benchmark(seeds: int = 50) -> dict:
    """Run the full pipeline on many synthetic tenants and aggregate."""
    out = {}
    for name, threshold in (("high", HIGH), ("medium", MEDIUM)):
        tot = Counter()
        fp_causes, miss_causes = Counter(), Counter()
        for seed in range(seeds):
            before, after, truth = generate(seed)
            findings = score_changes(diff_snapshots(before, after), before, after)
            c = confusion(findings, truth, threshold)
            for k in ("tp", "fp", "fn", "incidents_hit", "incidents"):
                tot[k] += c[k]
            fp_causes.update(note for _, note in c["false_positives"])
            miss_causes.update(note for _, note in c["missed"])
        precision, recall = ratios(tot["tp"], tot["fp"], tot["fn"])
        out[name] = {"threshold": threshold, "precision": precision, "recall": recall,
                     **tot, "fp_causes": fp_causes, "miss_causes": miss_causes}
    return out
