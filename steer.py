"""Who is steering this pull request? Four questions, answered only from the public page.

  python steer.py owner/repo#12

Every answer carries how we know it:
  recorded  GitHub wrote the line itself (who started the agent, who merged). The agent cannot write it.
  stated    the pull request text says so. Anyone who can edit the text can make it false.
  unknown   nothing public answers it.
It names accounts, not people, and it does not say whether anyone meant harm.
Only reads the GitHub API. Needs agentwatch.py next to it.
"""
import re, sys

BOT = "Bot"
CALL = re.compile(r"(?<![\w/])@(copilot|claude|cursor|cursoragent|devin-ai-integration|devin|codex|jules)\b", re.I)
SAID = re.compile(r"^\W*requested by:?\W*@([A-Za-z0-9-]{1,39})", re.I | re.M)
STARTED = re.compile(r"^([a-z]+)_work_(?:started|finished_failure)$")  # a failed run still shows who asked for it


def who(x):
    return (x.get("actor") or x.get("user") or {})


def answer(how, accounts=(), note=""):
    return {"how": how, "accounts": list(dict.fromkeys(a for a in accounts if a)), "note": note}


def read(pr, events):
    """pr: the pull request, events: its timeline, both as the GitHub API returns them."""
    u = pr.get("user") or {}
    out = {"did_it": answer("recorded", [u.get("login")], "app" if u.get("type") == BOT else "user account"),
           "started": answer("unknown"), "steered": answer("unknown"), "approved": answer("unknown")}
    starts = [e for e in events if STARTED.match(e.get("event") or "")]
    name = (u.get("login") or "").lower()
    if starts and u.get("type") == BOT and STARTED.match(starts[0]["event"])[1] not in name:
        starts = [None] + starts  # another agent was called in later: that does not tell who started the author
    if starts and starts[0] and who(starts[0]).get("login"):
        a = who(starts[0])
        out["started"] = answer("recorded", [a["login"]], "an app, no person shown" if a.get("type") == BOT else "pressed start" if u.get("type") == BOT else "called the agent in")
        out["started"]["ids"] = [a.get("id")]
    elif u.get("type") == BOT and (m := SAID.search(pr.get("body") or "")):
        out["started"] = answer("stated", [m[1]], "written in the description")
    later = [who(e)["login"] for e in starts[1:] if not e["event"].endswith("failure") and who(e).get("login") and who(e).get("type") != BOT]
    for e in events:
        if e.get("event") in ("commented", "reviewed") and who(e).get("type") == "User" and who(e).get("login") != u.get("login") \
                and CALL.search(e.get("body") or ""):
            later.append(who(e)["login"])
    if later:
        out["steered"] = answer("recorded", later, f"{len(later)} later instruction(s)")
    ok = [who(e).get("login") for e in events if who(e).get("type") == "User" and who(e).get("login") != u.get("login")
          and (e.get("event") == "merged" or (e.get("event") == "reviewed" and (e.get("state") or "").lower() == "approved"))]
    if ok:
        out["approved"] = answer("recorded", ok, "merged or approved it")
    elif pr.get("merged"):
        out["approved"] = answer("recorded", [], "merged with no other person shown")
    return out


def fetch(repo, number):
    import agentwatch as aw
    pr = aw.gh(f"/repos/{repo}/pulls/{number}")
    if not pr:
        return None
    ev = []
    for page in range(1, 6):  # ponytail: 500 events; longer pages are cut, raise if a real case needs it
        r = aw.gh(f"/repos/{repo}/issues/{number}/timeline", {"per_page": 100, "page": page}) or []
        ev += r
        if len(r) < 100:
            break
    return read(pr, ev)


def show(r):
    for k, q in (("did_it", "Who carried it out?"), ("started", "Who started it?"),
                 ("steered", "Who gave it more instructions?"), ("approved", "Who approved it?")):
        a = r[k]
        print(f"{q:32}{a['how']:10}{', '.join(a['accounts']) or '-':30}{a['note']}")


if __name__ == "__main__":
    m = re.fullmatch(r"(?:https://github\.com/)?([\w.-]+/[\w.-]+)(?:#|/pull/)(\d+)/?", sys.argv[1]) if len(sys.argv) == 2 else None
    if not m:
        sys.exit(__doc__)
    r = fetch(m[1], m[2])
    show(r) if r else sys.exit("could not be read")
