"""E19 extra checks, fixed in PREREG.md before the test half was scored. Usage: python hidden_checks.py <dir>"""
import json, sys
import numpy as np
import hidden as m
EDITOR = [14, 15, 18, 19]   # visualeditor, mobile, wikieditor, discussiontools in the rhythm + place + ... row
K = "0.01"
names = [None] * 8 + ["ns0", "ns1", "ns2", "ns3", "draft", "newpage", "visualeditor", "mobile", "newcomer", "reverted", "wikieditor", "discussiontools"]
assert [names[i] for i in EDITOR] == ["visualeditor", "mobile", "wikieditor", "discussiontools"]
d = sys.argv[1]; R = [r for r in m.load(d) if not r["says"]]
src = lambda r: np.mean([any("wikieditor" in t for t in e["tags"]) for e in r["e"]])
g = lambda k, late: [r for r in R if r["g"] == k and (r["reg"] >= m.SPLIT) == late]
X = lambda G, kill=(): np.delete(m.mat(G, m.FAM), list(kill), 1)
out = {}
for n in "OS":
    tr, y = g("H", 0) + g(n, 0), [1] * len(g("H", 0)) + [0] * len(g(n, 0)); h, o = g("H", 1), g(n, 1); r = out["H_vs_" + n] = {}
    r["one_rule_source_editor"] = m.auc_ci([src(a) for a in h], [src(a) for a in o])
    r["one_rule_flags"] = {"H": round(float(np.mean([src(a) > 0 for a in h])), 3), n: round(float(np.mean([src(a) > 0 for a in o])), 3)}
    f = lambda kill, a, b: m.auc_ci(*[m.model(K).fit(X(tr, kill), y).predict_proba(X(t, kill))[:, 1] for t in (a, b)])
    r["without_editor_marks"] = f(EDITOR, h, o)
    h2, o2 = [a for a in h if src(a) > 0], [a for a in o if src(a) > 0]; r["source_editor_users_only"] = [len(h2), len(o2)] + list(f(EDITOR, h2, o2))
json.dump(out, open(d + "/checks.json", "w"), indent=1); print(json.dumps(out, indent=1))
