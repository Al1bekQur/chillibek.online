"""Detection-rate check on a SEPARATE, independent attack corpus.

Unlike security_corpus.json, none of these payloads were used while writing
the detection rules. They specifically include common evasion tricks: mixed
case, SQL comments, double/standard URL-encoding, HTML entity encoding,
alternate traversal separators and encodings, and newline/pipe based command
chaining. This measures generalization, not memorization.

Methodology note: the first run (security/reports/bypass-results-before.txt)
found 1 miss and 1 false positive. Both were then fixed, so for those two
cases the corpus is no longer independent; the "before" run is the honest
generalization figure, the current run shows the effect of the fixes.

Run from the repository root:  python -m waf.scripts.bypass_report
Writes UTF-8 to security/reports/bypass-results.txt (use --output to change).
"""
import argparse
import json
import sys
from pathlib import Path

from waf.rules import inspect_values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("security/reports/bypass-results.txt"))
    args = parser.parse_args()
    corpus = json.loads((Path(__file__).parent / "bypass_corpus.json").read_text(encoding="utf-8"))
    counts = dict(true_positives=0, false_positives=0, true_negatives=0, false_negatives=0)
    missed, flagged = [], []
    for case in corpus:
        detected = bool(inspect_values([case["value"]], {case["category"]})[0])
        if case["malicious"]:
            if detected:
                counts["true_positives"] += 1
            else:
                counts["false_negatives"] += 1
                missed.append(case)
        else:
            if detected:
                counts["false_positives"] += 1
                flagged.append(case)
            else:
                counts["true_negatives"] += 1
    positive = counts["true_positives"] + counts["false_negatives"]
    negative = counts["true_negatives"] + counts["false_positives"]
    lines = [json.dumps({
        "scope": "Evasion/bypass corpus written separately from the rules; "
                 "2 cases were fixed after the first run (see bypass-results-before.txt).",
        "cases": len(corpus), **counts,
        "detection_rate_pct": round(100 * counts["true_positives"] / positive, 2),
        "false_positive_rate_pct": round(100 * counts["false_positives"] / negative, 2) if negative else 0.0,
    }, indent=2, ensure_ascii=False)]
    if missed:
        lines.append("\nНЕ обнаружено (ограничения, честно фиксируем в дипломе):")
        lines += [f"  [{case['category']}] {case['value']!r}" for case in missed]
    if flagged:
        lines.append("\nЛожные срабатывания:")
        lines += [f"  [{case['category']}] {case['value']!r}" for case in flagged]
    if not missed and not flagged:
        lines.append("\nПропусков и ложных срабатываний на этом корпусе нет.")
    output = "\n".join(lines) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(output, encoding="utf-8")
    # The Windows console may not be UTF-8; never crash on printing.
    sys.stdout.buffer.write(output.encode(sys.stdout.encoding or "utf-8", "replace"))


if __name__ == "__main__":
    main()
