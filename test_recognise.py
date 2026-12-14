import datetime as dt
import agentwatch as aw, recognise as r

T0 = dt.datetime(2026, 12, 8, 0, 0, tzinfo=aw.UTC)


def ev(minutes, repo="o/r", body=None):
    e = {"type": "IssueCommentEvent" if body else "PushEvent", "created_at": aw.iso(T0 + dt.timedelta(minutes=minutes)), "repo": {"name": repo}, "payload": {}}
    if body:
        e["payload"] = {"action": "created", "comment": {"body": body}}
    return e


# agent: acts every 20 minutes for three days, writes 900 characters within 20 seconds, hops between owners
agent = []
for i in range(216):
    agent += [ev(i * 20, f"o{i % 9}/r"), ev(i * 20 + 0.33, f"p{i % 9}/r", "x" * 900)]
# person: 10:00 to 18:00, one repository, long comments take half an hour
human = [ev(d * 1440 + 600 + i * 30, "me/app", "y" * 400 if i % 3 == 0 else None) for d in range(3) for i in range(16)]
a, h = r.measures(agent, [[20, 5]] * 3), r.measures(human, [[5400, 5]] * 3)
assert a["M1_longest_pause_h"] < 1 and h["M1_longest_pause_h"] > 15, (a, h)
assert a["M2_hour_bins"] == 24 and h["M2_hour_bins"] == 8
assert a["M3_other_repo_within_30s"] == 1 and h["M3_other_repo_within_30s"] == 0
assert a["M4_fast_writing"] == 1 and h["M4_fast_writing"] == 0
assert r.measures(human[:10]) is None and r.measures(human[:24])["M1_longest_pause_h"] is None
assert r.auc([2, 3], [1, 1]) == 1 and r.auc([1], [1]) == 0.5
assert all(v["auc"][0] == 1 for v in r.report({"a": a}, {"h": h})["measures"].values())
print("ok")
