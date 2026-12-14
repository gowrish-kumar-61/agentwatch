"""E19: can accounts that hide their use of AI be told apart by their first three edits? Rules in PREREG.md (13 Dec 2026, 02:32 UTC).

  python e19.py dev  <dir>            choose the model on the development half only
  python e19.py test <dir> <C or gbm> score the test half once; writes <dir>/result.json and <dir>/scores.json
  python e19.py demo                  self-check of the feature code
"""
import collections, datetime as dt, json, math, re, sys
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

SPLIT, SEED = "2026-11-16", 20261213
ts = lambda s: dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
URL = re.compile(r"https?://([^/\s|\]}<>\"']+)", re.I)
# same idea as our E13 rules: an account that says it is an AI is not "hidden" and is taken out of every group
SAYS = re.compile(r"\b(?:I am|I'm|this is|as) an? (?:AI|LLM|autonomous|artificial)[ -]|\bAI[- ](?:agent|assistant)\b|\b(?:chatgpt|claude|gemini|copilot|grok)\b|\bAI[- ](?:assist|generat|draft|written)|\bLLM\b|\blarge language model", re.I)


def added(old, new):
    """Words of `new` that are not in `old`, in order, and the same at line level for layout marks."""
    seen = collections.Counter(old.split("\n"))
    out = []
    for line in new.split("\n"):
        if seen[line] > 0: seen[line] -= 1
        else: out.append(line)
    # ponytail: line diff; a small change in a long line counts the whole line, so trim what the closest old line shares
    if len(out) == 1 and old:
        a = out[0]; best = max(seen.elements(), key=lambda o: len(set(o.split()) & set(a.split())), default="")
        i = 0
        while i < min(len(a), len(best)) and a[i] == best[i]: i += 1
        j = 0
        while j < min(len(a), len(best)) - i and a[-1 - j] == best[-1 - j]: j += 1
        out = [a[i:len(a) - j]]
    return "\n".join(out)


def per_k(pattern, text, words, flags=0):
    return 100 * len(re.findall(pattern, text, flags)) / max(words, 20)


def features(a, texts):
    """Families of numbers from the first three edits only."""
    E, t0 = a["e"], ts(a["reg"])
    T = [ts(e["timestamp"]) for e in E]
    gaps = [(y - x).total_seconds() for x, y in zip(T, T[1:])]
    f = {}
    lg = lambda s: math.log10(max(s, 1))
    f["rhythm"] = [len(E), lg((T[0] - t0).total_seconds()), lg((T[-1] - T[0]).total_seconds()),
                   lg(min(gaps)) if gaps else -1, lg(max(gaps)) if gaps else -1,
                   math.sin(T[0].hour * math.pi / 12), math.cos(T[0].hour * math.pi / 12), float(T[0].weekday() >= 5)]
    n = len(E); tag = lambda *k: sum(any(x in t for t in e["tags"] for x in k) for e in E) / n
    f["place"] = [sum(e["ns"] == k for e in E) / n for k in (0, 1, 2, 3, 118)] + [
        sum(not e["parentid"] for e in E) / n, tag("visualeditor"), tag("mobile"), tag("newcomer task", "newcomer"),
        tag("mw-reverted"), tag("wikieditor"), tag("discussiontools"), len({e["pageid"] for e in E}) / n,
        lg(abs(max((e["sizediff"] or 0 for e in E), key=abs, default=0))), float(np.mean([(e["sizediff"] or 0) > 0 for e in E]))]
    C = [re.sub(r"/\*.*?\*/", "", e.get("comment") or "").strip() for e in E]
    cw = " ".join(C)
    f["summary"] = [np.mean([bool(c) for c in C]), np.mean([len(c) for c in C]), max(len(c) for c in C), np.mean([c[:1].isupper() for c in C]),
                    np.mean([c.endswith(".") for c in C]), np.mean([";" in c for c in C]), np.mean([bool(re.match(r"(?:Add|Creat|Updat|Expand|Remov|Correct|Fix|Clarif|Improv|Replac)", c)) for c in C]),
                    np.mean([bool(re.search(r"sourc|cit|referenc|neutral|notab|verif", c, re.I)) for c in C])]
    A = [added(texts.get(str(e["parentid"]), "") if e["parentid"] else "", texts.get(str(e["revid"]), "")) for e in E]
    x = "\n".join(A); bare = re.sub(r"<ref[^>]*/>|<ref.*?</ref>|\{\{.*?\}\}|\[https?://\S+|https?://\S+", " ", x, flags=re.S)
    w = re.findall(r"[^\W\d_]+", bare); nw = len(w)
    S = [s for s in re.split(r"[.!?]\s+", bare) if len(s.split()) > 2]; L = [len(s.split()) for s in S] or [0]
    f["text"] = [lg(nw + 1), len(set(v.lower() for v in w[:200])) / max(len(w[:200]), 1), np.mean(L), np.std(L), np.mean([len(v) for v in w]) if w else 0,
                 per_k(r"<ref", x, nw), per_k(r"\{\{\s*cite", x, nw, re.I), per_k(r"https?://", x, nw), len({u.lower() for u in URL.findall(x)}),
                 per_k(r"^=+[^=].*=+\s*$", x, nw, re.M), per_k(r"^[*#]", x, nw, re.M), per_k(r"'''", x, nw), per_k(r"\[\[", x, nw),
                 per_k(r"\*\*|^#{2,}\s|```|\[[^\]]+\]\(http", x, nw, re.M), per_k("—", x, nw), per_k("[“”’]", x, nw), per_k(r"\{\{\s*Infobox", x, nw, re.I),
                 per_k(r"access-?date", x, nw, re.I), per_k(r"utm_source|oaicite|turn\d+search|contentReference", x, nw, re.I), per_k(r"\b(?:including|such as|notable|prominent|renowned|widely|significant|recognized|known for)\b", bare, nw, re.I)]
    return f, x + "\n" + cw


FAM = ["rhythm", "place", "summary", "text"]   # links are measured apart, PREREG 02:42 UTC


def load(d):
    acc, texts = (json.load(open(f"{d}/{n}.json", encoding="utf-8")) for n in ("acc", "texts"))
    rows = []
    for n, a in sorted(acc.items()):
        if any(str(e["revid"]) not in texts for e in a["e"]): a["e"] = [e for e in a["e"] if str(e["revid"]) in texts]
        if not a["e"]: continue
        f, x = features(a, texts)
        rows.append(dict(n=n, g=a["g"], reg=a["reg"], block=(a["block"] or [None])[0], last=a["e"][-1]["timestamp"], f=f, x=x, says=bool(SAYS.search(x) or SAYS.search(n)), e=a["e"]))
    return rows


def mat(R, fam): return np.array([sum((r["f"][k] for k in fam), []) for r in R], float)


def model(kind):
    if kind == "gbm": return HistGradientBoostingClassifier(max_iter=150, learning_rate=.05, max_leaf_nodes=8, min_samples_leaf=15, l2_regularization=1, class_weight="balanced", random_state=SEED)
    return make_pipeline(StandardScaler(), LogisticRegression(C=float(kind), max_iter=5000, class_weight="balanced"))


def words():
    return make_pipeline(TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=3, max_features=30000, sublinear_tf=True, token_pattern=r"(?u)\b[^\W\d_]{2,}\b"), LogisticRegression(C=5, max_iter=5000, class_weight="balanced"))


def boot(fn, n, reps=2000):
    rng = np.random.default_rng(SEED); v = []
    for _ in range(reps):
        z = fn(rng.integers(0, n[0], n[0]), rng.integers(0, n[1], n[1])); v.append(z)
    return [round(float(q), 3) for q in np.percentile(v, [2.5, 97.5])]


def auc(p, q): return roc_auc_score([1] * len(p) + [0] * len(q), np.r_[p, q])


def auc_ci(p, q): p, q = np.array(p), np.array(q); return round(float(auc(p, q)), 3), boot(lambda i, j: auc(p[i], q[j]), (len(p), len(q)))


def catch(p, q, rate):
    """Share of p at or above the score that flags at most `rate` of q."""
    c = np.sort(q)[::-1]; k = int(rate * len(q)); cut = c[k]
    return round(float((p > cut).mean()), 3), float(cut)


def demo():
    assert added("a\nb", "a\nb\nc") == "c" and added("one two four", "one two three four") == "three "
    e = dict(revid=2, parentid=1, pageid=9, ns=0, timestamp="2026-11-01T10:05:00Z", sizediff=50, tags=["visualeditor"], comment="/* X */ Added source")
    a = dict(reg="2026-11-01T10:00:00Z", uid=100, e=[e])
    f, x = features(a, {"1": "old", "2": "old\n**New** text <ref>{{cite web|url=https://a.org/x}}</ref>"})
    assert f["place"][0] == 1 and f["summary"][0] == 1 and abs(f["rhythm"][1] - math.log10(300)) < 1e-9 and "New" in x and "old" not in x
    assert SAYS.search("I'm an AI agent") and not SAYS.search("He is the main author")
    assert catch(np.array([.9, .1]), np.linspace(0, .8, 100), .01)[0] == .5
    print("demo ok")


def dev(d):
    R = [r for r in load(d) if r["reg"] < SPLIT and not r["says"]]
    H, O, S = ([r for r in R if r["g"] == g] for g in "HOS"); print("development half:", len(H), "H", len(O), "O", len(S), "S")
    for name, N in (("O", O), ("S", S)):
        X, y = mat(H + N, FAM), np.array([1] * len(H) + [0] * len(N))
        for kind in ("0.01", "0.1", "1", "gbm"):
            v = []
            for s in range(3):
                for i, j in StratifiedKFold(5, shuffle=True, random_state=s).split(X, y):
                    m = model(kind).fit(X[i], y[i]); v.append(roc_auc_score(y[j], m.predict_proba(X[j])[:, 1]))
            print("H vs", name, kind, round(np.mean(v), 3), "+-", round(np.std(v), 3))


def test(d, kind):
    R = load(d); out = {"model": kind, "says_removed": dict(collections.Counter(r["g"] for r in R if r["says"]))}
    full, R = R, [r for r in R if not r["says"]]
    g = lambda k, late: [r for r in R if r["g"] == k and (r["reg"] >= SPLIT) == late]
    out["n"] = {k: [len(g(k, False)), len(g(k, True))] for k in "HOS"}; scores = {}
    for name in "OS":
        tr, te = g("H", False) + g(name, False), (g("H", True), g(name, True)); y = [1] * len(g("H", False)) + [0] * len(g(name, False))
        def run(fam):
            m = model(kind).fit(mat(tr, fam), y); return m, [m.predict_proba(mat(t, fam))[:, 1] for t in te]
        m, (p, q) = run(FAM); r = out["H_vs_" + name] = {"all": auc_ci(p, q)}
        r["caught_at_1pct"], cut = catch(p, q, .01); r["caught_at_5pct"] = catch(p, q, .05)[0]; r["cut"] = cut
        r["alone"] = {k: auc_ci(*run([k])[1]) for k in FAM}; r["without"] = {k: auc_ci(*run([z for z in FAM if z != k])[1]) for k in FAM}
        w = words().fit([t["x"] for t in tr], y); wp, wq = (w.predict_proba([t["x"] for t in z])[:, 1] for z in te); r["words"] = auc_ci(wp, wq)
        r["all_plus_words"] = auc_ci(p + wp, q + wq)   # ponytail: plain sum of the two scores, no third model to fit
        others = {k: [z for z in full if z["g"] == k] for k in "ALG"}
        r["transfer"] = {k: dict(n=len(z), auc=auc_ci(m.predict_proba(mat(z, FAM))[:, 1], q), over_cut=round(float((m.predict_proba(mat(z, FAM))[:, 1] > cut).mean()), 3)) for k, z in others.items() if len(z) > 4}
        scores[name] = {t["n"]: [t["g"], round(float(s), 4)] for z, v in zip(te, (p, q)) for t, s in zip(z, v)}
        hit = [(ts(t["block"]) - ts(t["last"])).total_seconds() / 86400 for t, s in zip(te[0], p) if s > cut and t["block"]]
        r["days_before_block_for_caught"] = [len(hit)] + ([round(float(np.median(hit)), 1), round(min(hit), 1), round(max(hit), 1)] if hit else [])
    json.dump(out, open(f"{d}/result.json", "w"), indent=1); json.dump(scores, open(f"{d}/scores.json", "w")); print(json.dumps(out, indent=1))


if __name__ == "__main__":
    demo() if sys.argv[1] == "demo" else dev(sys.argv[2]) if sys.argv[1] == "dev" else test(*sys.argv[2:4])
