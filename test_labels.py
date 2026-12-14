"""Offline self-check for labels.py. Run: python test_labels.py"""
import csv, json, os, tempfile
import labels as L

assert L.kappa(list("AACC"), list("AACC")) == 1.0
assert L.kappa(list("AC"), list("CA")) == -1.0
assert L.kappa(list("AAAC"), list("AACC")) == 0.5  # po .75, pe .5

recs = [{"id": f"r{i:03d}", "actor": f"acct{i}", "priority": p, "gate": {"prs_24h": 9, "distinct_owners": 8},
         "account_age_days": 3, "signals": {"R1_new_account": "3"}, "sample_prs": ["https://github.com/o/r/pull/1"],
         "actor_type": 3, "confidence": 0.6}
        for i, p in enumerate(["P1"] * 2 + ["P2"] * 3 + ["P3"] * 40)]
s = L.sample(recs)
assert len(s) == 30 and sum(r["priority"] == "P3" for r in s) == 25 and L.sample(recs) == s  # fixed seed

d = tempfile.mkdtemp()
flags = os.path.join(d, "f.jsonl")
open(flags, "w").write(json.dumps({"canary": L.CANARY}) + "\n" + "".join(json.dumps(r) + "\n" for r in recs))
a, b = os.path.join(d, "a.csv"), os.path.join(d, "b.csv")
assert L.sheet(flags, a) == 30 and L.sheet(flags, b) == 30
head = open(a, encoding="utf-8").read().splitlines()[1]
assert "priority" not in head and "actor_type" not in head and "confidence" in head  # only the labeller's own confidence

try:
    L.agree(a, b)
    raise AssertionError("blank sheets accepted")
except SystemExit:
    pass


def fill(path, f):
    lines = open(path, encoding="utf-8").read().splitlines()
    rows = list(csv.DictReader(lines[1:]))
    for r in rows:
        r["class"], r["harmful"] = f(r)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        fh.write(lines[0] + "\n")
        w = csv.DictWriter(fh, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


fill(a, lambda r: ("A", "no"))
fill(b, lambda r: ("A" if int(r["id"][1:]) % 2 else "c", "no"))
res = L.agree(a, b)
assert res["n"] == 30 and 0 < res["class_agreement"] < 1 and len(res["disagreements"]) == 30 - round(res["class_agreement"] * 30)

# guided fill: rejects bad answers, saves each row, resumes, redoes one row, opens github.com only
import builtins
c = os.path.join(d, "c.csv")
L.sheet(flags, c)
opened, answers = [], iter(["x", "a", "y", "1.5", "0.7", "spam run", "q"])
L.webbrowser.open = opened.append
builtins.input = lambda prompt="": next(answers)
L.fill(c)
rows = list(L.read(c).values())
assert (rows[0]["class"], rows[0]["harmful"], rows[0]["confidence"], rows[0]["evidence"]) == ("A", "yes", "0.7", "spam run")
assert not rows[1]["class"] and float(rows[0]["minutes"]) >= 0 and all(u.startswith("https://github.com/") for u in opened)
answers = iter(["C", "n", "1", "human", "q"])
L.fill(c)
answers = iter(["U", "u", "0", "changed"])
L.fill(c, redo=1)
rows = list(L.read(c).values())
assert [r["class"] for r in rows[:3]] == ["U", "C", ""] and len(rows) == 30

# removed accounts: prefilled in every sheet, never overwriting a label, and left out of agreement
e, g = os.path.join(d, "e.csv"), os.path.join(d, "g.csv")
L.sheet(flags, e), L.sheet(flags, g)
lost = [r["account"] for r in L.read(e).values()][:2]
assert L.mark_gone([e, g], lambda login: None if login in lost else {}) == 2
fill(e, lambda r: (r["class"] or "A", r["harmful"] or "no")), fill(g, lambda r: (r["class"] or "A", r["harmful"] or "no"))
assert L.mark_gone([e], lambda login: None) == 0
res = L.agree(e, g)
assert res["n"] == 28 and res["removed_before_labelling"] == 2
print("all label checks passed")
