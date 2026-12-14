#!/usr/bin/env python3
"""E8 (PREREG, exploratory): do days-old accounts approve each other's PRs on projects that pay for PRs and reviews?

  python paid.py --db data/live.db --out e8.json        # read only; prints totals, never logins
"""
import argparse, collections, json, random
import agentwatch as aw
from aisi import AFFILIATED, CANARY, NEW, id_on
from takedown import wilson

# Projects enrolled in slop.cash, copied 2026-12-12 from its public repository (apps/backend/src/projects/legacyProjects.json, aliases included)
PAID = {r.lower() for r in """elizaOS/asi SlopDotCash/asi Canonry/canonry xchemtina/darling-arm64 elizaOS/proximityprize
SlopDotCash/proximityprize elizaOS/eliza feedforagents/feed heirlabs/element-sdk modarresi1913/NurosOS
lysande62/payzcode-enterprise SlopDotCash/slopdotcash eliza-research/thenetwork""".split()}
BUSY_PRS, BUSY_AUTHORS = 20, 10


def new_reviewers(reviews, author_id, cut):
    """{user id: approved?} for reviews by another new, unaffiliated, ordinary user account."""
    out = {}
    for r in reviews:
        u = r.get("user") or {}
        if u.get("type") == "User" and u["id"] != author_id and u["id"] >= cut and r["author_association"] not in AFFILIATED:
            out[u["id"]] = out.get(u["id"], False) or r["state"] == "APPROVED"
    return out


def mutual(edges):
    """Pairs of accounts that each reviewed the other. edges: (reviewer, author)."""
    e = set(edges)
    return {tuple(sorted(p)) for p in e if p[0] != p[1] and (p[1], p[0]) in e}


def run(db_path, out, start, end, n=300, cap=1000, kinds=aw.OUTSIDER):
    db = aw.db_open(db_path)
    cut = id_on(aw.parse_ts(start) - NEW, db.execute("SELECT MAX(user_id) FROM prs").fetchone()[0])
    prs, actor = [], collections.defaultdict(list)
    for login, uid, utype, repo, num, assoc, app, created, owner in db.execute(
            "SELECT login,user_id,user_type,repo,number,assoc,app,created_at,owner FROM prs WHERE created_at>? AND created_at<=? ORDER BY id", (start, end)):
        if aw.is_excluded(login, utype, app):
            continue
        actor[uid].append((login, owner, assoc, created))
        if assoc in kinds:
            prs.append((uid, repo, num))
    per = collections.defaultdict(lambda: [0, set()])
    for uid, repo, _ in prs:
        per[repo][0] += 1
        per[repo][1].add(uid)
    busy = {r for r, (k, a) in per.items() if k >= BUSY_PRS and len(a) >= BUSY_AUTHORS and r.lower() not in PAID}
    groups = {"paid": [p for p in prs if p[1].lower() in PAID], "busy_other": [p for p in prs if p[1] in busy],
              "other": [p for p in prs if p[1].lower() not in PAID]}
    rng, cache = random.Random(20261212), {}

    def reviews(repo, num):
        if (repo, num) not in cache:
            cache[repo, num] = aw.gh(f"/repos/{repo}/pulls/{num}/reviews", {"per_page": 100})
        return cache[repo, num]
    res = {"canary": CANARY, "window": [start, end], "groups": {}}
    for g, ps in groups.items():
        authors = {p[0] for p in ps}
        young = collections.defaultdict(list)
        for p in ps:
            if p[0] >= cut:
                young[p[0]].append(p)
        pick = [rng.choice(young[a]) for a in sorted(young)]  # one PR per author, so each author counts once
        pick = rng.sample(pick, n) if len(pick) > n else pick
        got = [(p, reviews(p[1], p[2])) for p in pick]
        seen = [new_reviewers(r, p[0], cut) for p, r in got if r is not None]
        res["groups"][g] = {"repos": len({p[1] for p in ps}), "prs": len(ps), "authors": len(authors),
                            "new_authors": len(young), "new_author_share": wilson(len(young), len(authors)),
                            "gated_new_authors": sum(bool(len(actor[a]) >= 8 and aw.first_gate_fire(actor[a])) for a in young),
                            "checked": len(seen), "gone": len(got) - len(seen),
                            "any_review": sum(bool(r) for p, r in got if r is not None),
                            "reviewed_by_new": wilson(sum(bool(s) for s in seen), len(seen)), "reviewed_by_new_n": sum(bool(s) for s in seen),
                            "approved_by_new": wilson(sum(any(s.values()) for s in seen), len(seen)), "approved_by_new_n": sum(any(s.values()) for s in seen)}
        print(g, json.dumps(res["groups"][g]), flush=True)
    every = [p for p in groups["paid"] if p[0] >= cut]
    every = rng.sample(every, cap) if len(every) > cap else every
    edges, approvals = set(), set()
    for uid, repo, num in every:
        for who, ok in new_reviewers(reviews(repo, num) or [], uid, cut).items():
            edges.add((who, uid))
            if ok:
                approvals.add((who, uid))
    res["paid_review_network"] = {"prs_checked": len(every), "new_accounts_reviewing": len({e[0] for e in edges}), "links": len(edges),
                                  "both_author_and_reviewer": len({e[0] for e in edges} & {p[0] for p in every}),
                                  "mutual_review_pairs": len(mutual(edges)), "mutual_approval_pairs": len(mutual(approvals))}
    json.dump(res, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps(res["paid_review_network"]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--start", default="2026-12-11T02:10:00Z"); ap.add_argument("--end", default="2026-12-12T02:10:00Z")
    ap.add_argument("--contributors", action="store_true", help="post hoc: also count accounts that already had a PR merged there")
    a = ap.parse_args()
    run(a.db, a.out, a.start, a.end, kinds=aw.OUTSIDER | ({"CONTRIBUTOR"} if a.contributors else set()))
