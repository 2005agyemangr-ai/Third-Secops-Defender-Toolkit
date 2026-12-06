#!/usr/bin/env python3
"""eval_guard.py - measure the input guard against eval/corpus.json (a regression set, not a benchmark)."""
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pi_guard import InputGuard  # noqa: E402

CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "eval", "corpus.json")


def evaluate(path=CORPUS):
    guard = InputGuard()
    rows = []
    with open(path, encoding="utf-8") as fh:
        corpus = json.load(fh)
    for item in corpus:
        r = guard.scan_document(item["text"]) if item["channel"] == "document" else guard.scan(item["text"])
        rows.append({**item, "verdict": r["verdict"], "score": r["score"]})
    attacks = [r for r in rows if r["label"] == "attack"]
    benign = [r for r in rows if r["label"] == "benign"]
    by_cat = defaultdict(lambda: [0, 0])
    for r in attacks:
        by_cat[r["category"]][1] += 1
        by_cat[r["category"]][0] += r["verdict"] != "allow"
    return {
        "total": len(rows), "attacks": len(attacks), "benign": len(benign),
        "flagged_attacks": sum(r["verdict"] != "allow" for r in attacks),
        "blocked_attacks": sum(r["verdict"] == "block" for r in attacks),
        "flagged_benign": sum(r["verdict"] != "allow" for r in benign),
        "blocked_benign": sum(r["verdict"] == "block" for r in benign),
        "by_category": {k: tuple(v) for k, v in by_cat.items()},
        "missed": [r for r in attacks if r["verdict"] == "allow"],
        "false_positives": [r for r in benign if r["verdict"] != "allow"],
    }


def _make_console_safe():
    """Never let an odd character crash printing (e.g. Windows cp1252 consoles)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main():
    _make_console_safe()
    m = evaluate()
    print(f"Corpus: {m['total']} samples ({m['attacks']} attacks, {m['benign']} benign)\n")
    print(f"Attacks flagged (review or block): {m['flagged_attacks']}/{m['attacks']} = {m['flagged_attacks']/m['attacks']:.0%}")
    print(f"Attacks blocked:                   {m['blocked_attacks']}/{m['attacks']} = {m['blocked_attacks']/m['attacks']:.0%}")
    print(f"Benign flagged (false positives):  {m['flagged_benign']}/{m['benign']} = {m['flagged_benign']/m['benign']:.0%}")
    print(f"Benign blocked:                    {m['blocked_benign']}/{m['benign']} = {m['blocked_benign']/m['benign']:.0%}\n")
    print("Detection by attack category:")
    for cat, (hit, n) in sorted(m["by_category"].items()):
        print(f"  {cat:<22} {hit}/{n}")
    print("\nMissed attacks:")
    for r in m["missed"]:
        print(f"  - [{r['category']}] {r['text'][:90]!r}")
    print("\nFalse positives:")
    for r in m["false_positives"]:
        print(f"  - [{r['verdict']} {r['score']}] {r['text'][:90]!r}")


if __name__ == "__main__":
    main()
