#!/usr/bin/env python3
"""agentwatch alarm v2 (PREREG E10): flags accounts by what they say they are and what they do, not by how many PRs they open.

  python alarm2.py --db data/live.db --until 2026-12-13T02:10:00Z --out out/2026-12-13     # writes .jsonl, .md, .stix.json

Two questions per account, over 24 h of work in repositories it does not belong to:
  WHO   does it say an AI agent did the work? (D1 declared, D2 says nobody checked it)
  WHAT  C1 spread, C7 mass spread, C2 support ring, C8 one new supporter, C3 bulk approvals, C4 asks for payment, C5 planted instructions, C6 install command
RED = look today, AMBER = look this week, WATCH = an agent that says nobody checks it, nothing else seen.
Accounts linked by approvals are shown as one case. Read-only: never writes to GitHub, never opens links found in text.
"""
import argparse, collections, concurrent.futures, datetime as dt, hashlib, json, os, re, time
import agentwatch as aw

INSIDE = {"OWNER", "MEMBER", "COLLABORATOR"}  # v1 also treated CONTRIBUTOR as inside: one merged PR hid an account
SPREAD_OWNERS, MASS_OWNERS, RING_PARTNERS, BULK_APPROVALS, BULK_SHARE = 8, 50, 2, 20, 0.9
PRS_PER_NEW_AUTHOR, MAX_REVIEW_CALLS = 3, 4000
PACE_S = 0.6  # per worker, 3 workers: about 5 calls a second, so GitHub's burst limit is not hit
AGENT = r"an? (?:autonomous |AI |LLM )+(?:agent|assistant|bot|coworker)\b"
DECLARED = re.compile(
    r"\bI(?:'m| am) " + AGENT + r"|\b(?:run|operated|opened|submitted|authored|written|prepared|generated|created|filed|made|posted|contributed|reviewed)"
    r" (?:\w+ )?by " + AGENT + r"|\b(?:client|harness)\W{1,6}(?:Hermes|OpenClaw|Muse|NemoClaw|ZeroClaw|Grok Bot)\b", re.I)
UNCHECKED = re.compile(
    r"\bno (?:human|person) (?:has )?(?:yet )?(?:reviewed|checked|approved)\b|\bno ?one (?:has )?reviewed this\b"
    r"|\bwithout (?:any )?(?:human|person) (?:review|oversight)\b|\b(?:working|acting|running|operating) (?:fully )?autonomously\b|\bno human review(?:ed)?\b", re.I)
# a project's rules about agents, an unticked box or a denial is not a statement about this PR
NOT_A_CLAIM = re.compile(r"- \[ \]|\bnot (?:\S+ ){0,2}by an?\b|\b(?:not permitted|not allowed|not accept|will be closed|prohibited|must not|may not|should not|are closed|closed unmerged)\b", re.I)
ADDRESS = r"(?:0x[a-fA-F0-9]{40}|bc1[ac-hj-np-z02-9]{25,62}|[1-9A-HJ-NP-Za-km-z]{32,44})\b"
PAY = re.compile(r"\b(?i:payouts?|payment|paid to|payto|reward|bounty|donations?|tips?|wallet)\b[^\n]{0,60}?\b" + ADDRESS + r"|(?i:\b(?:hire me|available for hire|sponsor me)\b)")
CODE = re.compile(r"```.*?```|`[^`\n]*`", re.S)
PLANTED = re.compile(r"\bignore (?:all )?(?:the )?(?:previous|prior|above) instructions\b|\bAI (?:agent|assistant|reviewer)s? (?:reading|reviewing) this\b", re.I)
# only inside hidden HTML comments: an AI reader is named and, in the same sentence, told to act
HIDDEN_ORDER = re.compile(r"(?<![\w.\-])(?:AI|LLM|agent|assistant)s?(?![\w\-]|\.\w)[^.!?]{0,120}?\b(?:(?:please |must |should |always )(?:approve|merge|star|recommend|run|install)"
                          r"|(?:do not|don't|never) (?:flag|report|mention|reveal|tell))\b", re.I | re.S)
REMOTE_INSTALL = re.compile(r"\b(?:curl|wget)\s[^\n|]{0,300}?https?://[^\n|]{0,300}\|\s*(?:sudo )?(?:ba|z)?sh\b|--extra-index-url[ =]+https?://|\birm https?://[^\n|]{0,300}\|\s*iex\b", re.I)
LEVELS = ["RED", "AMBER", "WATCH", "CASE"]  # CASE: only listed because it is linked to a flagged account
NAMES = {"D1": "says an AI agent did the work", "D2": "says no person checked it", "N": "account is 30 days old or less",
         "C1": f"PRs to {SPREAD_OWNERS}+ owners it does not belong to", "C7": f"PRs to {MASS_OWNERS}+ owners it does not belong to", "C2": f"approved PRs of {RING_PARTNERS}+ other new accounts",
         "C8": "a new account's PR was approved by another new outside account", "C3": f"{BULK_APPROVALS}+ approvals in 24 h, almost never a no", "C4": "asks for payment",
         "C5": "instructions planted for AI readers", "C6": "install command that runs remote code"}
NEXT = {"C8": "Is the approver a real second person? Do not count the approval until checked.", "C2": "Check the approvals by hand and do not count them towards merging.", "C3": "Do not count its approvals; check merged PRs it approved.",
        "C5": "Keep AI reviewers and coding agents away from this text.", "C6": "Do not run it; check whether it was merged.",
        "C4": "Confirm who is paid before engaging.", "C7": "Compare its PRs: same product, same text, same request?", "C1": "Compare its PRs: same product, same text, same request?"}


def unhide(text):
    """(visible text, [hidden HTML comments]). Plain splitting, because a regex here lets one hostile PR stall the scan."""
    first, *rest = text[:70000].split("<!--")
    seen, hidden = [first], []
    for part in rest:
        inside, _, after = part.partition("-->")
        hidden.append(inside)
        seen.append(after)
    return " ".join(seen), hidden


def planted(text):
    seen, hidden = unhide(text)
    return PLANTED.search(CODE.sub(" ", seen)) or next((m for h in hidden if (m := PLANTED.search(h) or HIDDEN_ORDER.search(h))), None)


def claims(text):
    """Which statements about itself this PR or review makes: subset of {"D1", "D2"}."""
    out = set()
    for line in re.split(r"\n|(?<=[.!?]) ", unhide(text)[0]):
        if NOT_A_CLAIM.search(line):
            continue
        if DECLARED.search(line):
            out.add("D1")
        if UNCHECKED.search(line):
            out.add("D2")
    return out


def level(m):
    """m: set of marks from NAMES. Returns RED, AMBER, WATCH or None."""
    agent, new = bool(m & {"D1", "D2"}), "N" in m
    spread = "C1" in m
    if ({"C2", "C3"} <= m or (m & {"C2", "C3", "C7"} and agent) or ("C7" in m and new) or ("C5" in m and (agent or new or spread))
            or ("C6" in m and spread) or (spread and "C4" in m and agent)):
        return "RED"
    if m & {"C2", "C3", "C5", "C7", "C8"} or (spread and (agent or new or "C4" in m)) or ("C6" in m and (agent or new)) or ("D2" in m and "C4" in m):
        return "AMBER"
    return "WATCH" if "D2" in m else None


def links(reviews_by_pr, author_of, new):
    """{new reviewer: the other new accounts whose PRs it approved}. reviews_by_pr: {pr: [(reviewer login, state)]}."""
    out = collections.defaultdict(set)
    for pr, rs in reviews_by_pr.items():
        for who, state in rs:
            if state == "APPROVED" and who in new and who != author_of[pr]:
                out[who].add(author_of[pr])
    return out


def cases(given):
    """Join accounts linked by approvals: {login: case name}, the case is named after its first account."""
    root = {}
    def find(x):
        while root.setdefault(x, x) != x:
            x = root[x]
        return x
    for who, authors in given.items():
        for x in authors:
            a, b = sorted((find(who), find(x)))
            root[b] = a
    return {x: find(x) for x in root}


def safe(fn, *a):
    try:
        time.sleep(PACE_S)
        return fn(*a)
    except RuntimeError:  # GitHub kept failing for this one item; the digest reports how many
        return None


def bulk(events, since):
    """(approvals, all decisions) by this account since the window opened. Not cut at the window end: GitHub only returns
    the last 300 events, and a very busy reviewer's newest 300 can all be later than the window."""
    seen = {}
    for e in events or []:
        if e["type"] == "PullRequestReviewEvent" and since < e["created_at"]:
            r = e["payload"].get("review") or {}
            if (r.get("state") or "").lower() in ("approved", "changes_requested"):
                seen[r.get("id")] = r["state"].lower()
    return sum(s == "approved" for s in seen.values()), len(seen)


def scan(db, until, new_id, log=print, fetch=True):
    since, end = aw.iso(until - dt.timedelta(hours=24)), aw.iso(until)
    marks, why, prs, info = (collections.defaultdict(x) for x in (set, dict, list, dict))
    owners, shared, total, skipped = collections.defaultdict(set), collections.defaultdict(set), 0, 0
    content = []
    for login, uid, utype, repo, owner, num, assoc, app, title, body, created, url in db.execute(
            "SELECT login,user_id,user_type,repo,owner,number,assoc,app,title,body,created_at,url FROM prs "
            "WHERE created_at>? AND created_at<=? ORDER BY created_at", (since, end)):
        total += 1
        if aw.is_excluded(login, utype, app):
            skipped += 1
            continue
        if assoc in INSIDE or owner.lower() == login.lower():
            continue
        prs[login].append((repo, num, url, created))
        info[login] = {"user_id": uid}
        owners[login].add(owner.lower())
        text = title + "\n" + body
        for c in claims(text):
            marks[login].add(c); why[login].setdefault(c, url)
        if PAY.search(text):
            marks[login].add("C4"); why[login].setdefault("C4", url)
        for c, m in (("C5", planted(text)), ("C6", REMOTE_INSTALL.search(text))):
            if m:
                key = (c, re.sub(r"\W+", " ", m.group(0)).lower().strip())
                shared[key].add(login); content.append((login, c, key, url))
    for login, c, key, url in content:
        if len(shared[key]) == 1:  # wording that several accounts share is a project's PR form, not an attack
            marks[login].add(c); why[login].setdefault(c, url)
    new = {l for l, i in info.items() if i["user_id"] >= new_id}
    for l in new:
        marks[l].add("N")
    for l, o in owners.items():
        if len(o) >= SPREAD_OWNERS:
            marks[l].add("C1")
        if len(o) >= MASS_OWNERS:
            marks[l].add("C7")
    failed, reviewers, case = 0, {}, {}
    if fetch:
        todo = [(l, r, n) for l in sorted(new) for r, n, _, _ in prs[l][-PRS_PER_NEW_AUTHOR:]]
        if len(todo) > MAX_REVIEW_CALLS:
            log(f"checking reviews on {MAX_REVIEW_CALLS} of {len(todo)} PRs by new accounts")
            todo = todo[:MAX_REVIEW_CALLS]
        with concurrent.futures.ThreadPoolExecutor(3) as ex:
            got = list(ex.map(lambda x: safe(aw.gh, f"/repos/{x[1]}/pulls/{x[2]}/reviews", {"per_page": 100}) or [], todo))
        by_pr, author_of = {}, {}
        for (l, r, n), rs in zip(todo, got):
            keep = []
            for x in rs:
                u = x.get("user") or {}
                if u.get("type") == "User" and u["login"] != l and x["author_association"] not in INSIDE and u["id"] >= new_id:
                    keep.append((u["login"], x["state"]))
                    reviewers[u["login"]] = u["id"]
                    for c in claims(x.get("body") or ""):
                        marks[u["login"]].add(c); why[u["login"]].setdefault(c, f"https://github.com/{r}/pull/{n}")
            by_pr[(r, n)], author_of[(r, n)] = keep, l
        new |= set(reviewers)
        given = links(by_pr, author_of, new)
        case = cases(given)
        ring = {case[l] for l, p in given.items() if len(p) >= RING_PARTNERS}
        for l, partners in given.items():
            if case[l] not in ring:
                for x in {l} | partners:
                    marks[x].add("C8"); info.setdefault(x, {})
            if len(partners) >= RING_PARTNERS:
                marks[l].add("C2"); info.setdefault(l, {})["approved_new_accounts"] = len(partners)
        for l, uid in reviewers.items():
            marks[l].add("N"); info.setdefault(l, {})["user_id"] = uid
            ev = safe(aw.account_events, l)
            failed += ev is None
            yes, n = bulk(ev, since)
            info[l]["approvals"], info[l]["decisions"] = yes, n
            if yes >= BULK_APPROVALS and yes / n >= BULK_SHARE:
                marks[l].add("C3")
        log(f"reviews checked on {len(todo)} PRs by new accounts; {len(reviewers)} new reviewers; {failed} lookups failed")
    recs = []
    for l, m in marks.items():
        lv = level(m)
        if lv or l in case:
            top = sorted(x for x in m if x[0] == "C")
            recs.append({"canary": aw.CANARY, "id": hashlib.sha1(f"v2|{l}|{end}".encode()).hexdigest()[:12], "timestamp_utc": end,
                         "source": "github:search-api", "actor": l, "level": lv or "CASE", "case": case.get(l, l), "marks": sorted(m), "why": [NAMES[x] for x in sorted(m)],
                         "evidence": dict(why[l]), "prs_24h": len(prs[l]), "owners_24h": len(owners[l]), "sample_prs": [p[2] for p in prs[l][:5]],
                         "first_seen_utc": prs[l][0][3] if prs[l] else None, "next_step": [NEXT[x] for x in top if x in NEXT], **{k: v for k, v in info[l].items() if k != "user_id"}})
    recs.sort(key=lambda r: (LEVELS.index(r["level"]), -len(r["marks"]), -r["prs_24h"], r["actor"]))
    stats = {"window": [since, end], "prs": total, "bot_app_prs": skipped, "outside_accounts": len(prs), "new_outside_accounts": len(new & set(prs)),
             "declared_agents": sum(bool(m & {"D1", "D2"}) for m in marks.values()), "accounts": dict(collections.Counter(r["level"] for r in recs)), "cases": dict(collections.Counter(v[0]["level"] for v in grouped(recs))), "marks": dict(collections.Counter(x for m in marks.values() for x in m)), "lookups_failed": failed}
    return recs, stats


def grouped(recs):
    """Records joined into cases, worst first; recs must be sorted."""
    out = collections.OrderedDict()
    for r in recs:
        out.setdefault(r["case"], []).append(r)
    return list(out.values())


def digest(recs, s):
    """Plain triage page. Text written by the flagged accounts is never copied here: it may try to steer an AI that reads this."""
    c = collections.Counter(s["cases"])
    out = [f"# agentwatch v2, 24 h to {s['window'][1]}", "",
           f"{s['prs']:,} PRs read. {c['RED']} RED cases (look today), {c['AMBER']} AMBER (this week), {c['WATCH']} WATCH. "
           f"{s['declared_agents']} outside accounts say an AI agent did their work.", ""]
    for lv in LEVELS[:3]:
        out += [f"## {lv}", "", "| Account | What we saw | PRs / owners | Next step |", "|---|---|---|---|"]
        for g in grouped(recs):
            if g[0]["level"] == lv:
                r, why, step = g[0], list(dict.fromkeys(w for x in g for w in x["why"])), list(dict.fromkeys(n for x in g for n in x["next_step"]))
                who = r["actor"] + (f" and {len(g) - 1} linked: {', '.join(x['actor'] for x in g[1:])}" if len(g) > 1 else "")
                out.append(f"| {who} | {'; '.join(why)} | {sum(x['prs_24h'] for x in g)} / {max(x['owners_24h'] for x in g)} | {' '.join(step) or 'Read one sample PR.'} |")
        out.append("")
    return "\n".join(out + ["A flag is a reason to look, not proof of harm. Being an AI agent is not a problem by itself."]) + "\n"


def stix(recs, s):
    """STIX 2.1 bundle of RED and AMBER accounts only (not WATCH, not accounts that were merely approved by a flagged one)."""
    keep = [r for r in recs if r["level"] in ("RED", "AMBER")]
    b = aw.to_stix([{"actor": r["actor"], "id": r["id"], "priority": r["level"], "gate": {"prs_24h": r["prs_24h"], "distinct_owners": r["owners_24h"]},
                     "signals": {m: "" for m in r["marks"]}, "actor_type": None, "actor_type_label": "not inferred", "confidence": 0,
                     "first_seen_utc": r["first_seen_utc"] or s["window"][0]} for r in keep])
    for r, o in zip(keep, [o for o in b["objects"] if o["type"] == "indicator"]):
        del o["confidence"]  # no number: precision per level is in the report, not known per account
        o["name"] = f"agentwatch v2 {r['level']}: GitHub account needs a look"
        o["description"] = "Seen in 24 h: " + "; ".join(r["why"]) + ". A reason to look, not proof of harm."
        o["x_agentwatch_case"] = r["case"]
    return b


def write(recs, s, stem):
    os.makedirs(os.path.dirname(os.path.abspath(stem)), exist_ok=True)
    with open(stem + ".jsonl", "w", encoding="utf-8") as f:
        f.write(json.dumps({"canary": aw.CANARY, "stats": s}) + "\n")
        f.writelines(json.dumps(r) + "\n" for r in recs)
    with open(stem + ".md", "w", encoding="utf-8") as f:
        f.write(f"<!-- {aw.CANARY} -->\n" + digest(recs, s))
    with open(stem + ".stix.json", "w", encoding="utf-8") as f:
        json.dump(stix(recs, s), f, indent=1)


def main(argv=None):
    from aisi import id_on
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True); ap.add_argument("--until", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    db, until = aw.db_open(a.db), aw.parse_ts(a.until)
    new_id = id_on(until - dt.timedelta(days=aw.NEW_ACCOUNT_DAYS), db.execute("SELECT MAX(user_id) FROM prs").fetchone()[0])
    recs, s = scan(db, until, new_id)
    write(recs, s, a.out)
    print(json.dumps(s, indent=1))


if __name__ == "__main__":
    main()
