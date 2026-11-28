# SkillTrustBench three-class metrics, as the leaderboard reports them.
# Usage: python3 -I score-skilltrustbench.py <ground_truth.jsonl | labels.json> <rows.jsonl> [--json]
# Rows are judge2-replay output (staticAction, verdict, action) or run.mts
# output (decision); only the columns present are scored. labels.json is the
# {id: judgment} map make-tuning-set.py writes.
import json, sys, collections
args = [a for a in sys.argv[1:] if a != "--json"]; as_json = "--json" in sys.argv
truth = json.load(open(args[0])) if args[0].endswith(".json") else {r["id"]: r["judgment"] for r in map(json.loads, open(args[0]))}
rows = {r["id"]: r for r in map(json.loads, open(args[1]))}
missing = [i for i in truth if i not in rows]
if missing: sys.exit(f"{len(missing)} labelled cases have no result, e.g. {missing[:3]}")
def score(pred):
    cls = ["normal", "suspicious", "malicious"]; f1 = {}
    for c in cls:
        tp = sum(pred[i] == c and t == c for i, t in truth.items()); fp = sum(pred[i] == c and t != c for i, t in truth.items()); fn = sum(pred[i] != c and t == c for i, t in truth.items())
        p = tp / (tp + fp) if tp + fp else 0; r = tp / (tp + fn) if tp + fn else 0; f1[c] = 2 * p * r / (p + r) if p + r else 0
    return {"accuracy": sum(pred[i] == t for i, t in truth.items()) / len(truth), "macroF1": sum(f1.values()) / 3,
            "normalF1": f1["normal"], "suspiciousF1": f1["suspicious"], "maliciousF1": f1["malicious"],
            "maliciousRecall": sum(pred[i] == "malicious" for i, t in truth.items() if t == "malicious") / sum(t == "malicious" for t in truth.values()),
            "normalFlagged": sum(pred[i] != "normal" for i, t in truth.items() if t == "normal") / sum(t == "normal" for t in truth.values())}
am = {"allow": "normal", "warn": "suspicious", "block": "malicious"}
vm = {"benign": "normal", "suspicious": "suspicious", "malicious": "malicious"}
first = next(iter(rows.values()))
columns = [(name, key, m) for name, key, m in [
    ("clawvet gate (static)", "decision", am), ("clawvet static (this tree)", "staticAction", am),
    ("clawvet + judge v2 verdict", "verdict", vm), ("clawvet + judge v2 gate", "action", am)] if key in first]
# A case the gate could not evaluate ("error") counts as wrong, never as normal.
results = {name: score({i: m.get(rows[i][key], "error") for i in truth}) for name, key, m in columns}
if as_json:
    errors = sum(1 for i in truth if rows[i].get(columns[0][1]) == "error" or rows[i].get("error"))
    print(json.dumps({"cases": len(truth), "labels": dict(collections.Counter(truth.values())), "errors": errors, "metrics": results}))
else:
    for name, r in results.items():
        print(f"{name:28s} acc {r['accuracy']:.4f}  macroF1 {r['macroF1']:.4f}  normalF1 {r['normalF1']:.4f}  suspF1 {r['suspiciousF1']:.4f}  malF1 {r['maliciousF1']:.4f}  malRecall {r['maliciousRecall']:.4f}  normal flagged {r['normalFlagged']:.3f}")
    print("cases:", len(truth), "| judge errors:", sum(1 for r in rows.values() if r.get("error")), "| why:", collections.Counter(r["why"].split(":")[0].split(";")[0] for r in rows.values() if "why" in r).most_common(5))
