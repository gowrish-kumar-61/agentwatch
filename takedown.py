#!/usr/bin/env python3
"""E7 (PREREG §8): are flagged accounts gone from GitHub more often than comparable ones? Read only.

  python takedown.py --db data/live.db --s1 e6_s1_hits.jsonl --cohort e7_cohort.json --out e7.json   # run again later: same cohort

The cohort file holds account ids and stays on the collector host; the output holds counts only.
"""
import argparse, collections, datetime as dt, json, os, random
import agentwatch as aw
from aisi import NEW, id_on
from e5 import wilson

WINDOW = ("2026-12-11T02:10:00Z", "2026-12-11T18:00:00Z")


def cohort(db, s1_logins, cut, n=300):
    prs, ids, outsiders = collections.defaultdict(list), {}, set()
    q = "SELECT login,user_id,user_type,owner,assoc,app,created_at FROM prs WHERE created_at>=? AND created_at<? ORDER BY id"
    for login, uid, utype, owner, assoc, app, created in db.execute(q, WINDOW):
        if aw.is_excluded(login, utype, app):
            continue
        prs[login].append((login, owner, assoc, created))
        ids[login] = uid
        if assoc in aw.OUTSIDER:
            outsiders.add(login)
    g1 = {l for l, p in prs.items() if len(p) >= 8 and aw.first_gate_fire(p)}
    s1, rng = {l for l in s1_logins if l in ids}, random.Random(20261212)
    draw = lambda pool: rng.sample(pool, min(n, len(pool)))
    new = draw(sorted(l for l in outsiders - g1 - s1 if ids[l] >= cut))
    old = draw(sorted(l for l in outsiders - g1 - s1 if ids[l] < cut))
    return {"G1_new": [ids[l] for l in sorted(g1) if ids[l] >= cut], "G1_old": [ids[l] for l in sorted(g1) if ids[l] < cut],
            "S1": [ids[l] for l in sorted(s1)], "new": [ids[l] for l in new], "old": [ids[l] for l in old]}


def check(groups, lookup):
    out = {}
    for name, ids in groups.items():
        gone = sum(lookup(i) is None for i in ids)
        out[name] = {"n": len(ids), "gone": gone, "share": wilson(gone, len(ids))}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for f in ("--db", "--s1", "--cohort", "--out"):
        ap.add_argument(f, required=True)
    a = ap.parse_args()
    if not os.path.exists(a.cohort):
        db = aw.db_open(a.db)
        cut = id_on(aw.parse_ts(WINDOW[0]) - NEW, db.execute("SELECT MAX(user_id) FROM prs").fetchone()[0])
        json.dump(cohort(db, [json.loads(l)["author"] for l in open(a.s1, encoding="utf-8")], cut), open(a.cohort, "w"))
    res = {"checked_utc": aw.iso(dt.datetime.now(aw.UTC)), "groups": check(json.load(open(a.cohort)), lambda i: aw.gh(f"/user/{i}"))}
    runs = json.load(open(a.out))["checks"] if os.path.exists(a.out) else []
    json.dump({"canary": aw.CANARY, "window": WINDOW, "checks": runs + [res]}, open(a.out, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
