"""Offline self-check for e5.py (synthetic sessions). Run: python test_e5.py"""
import datetime as dt, random
import e5

U = dt.timezone.utc
assert e5.session_class("api_call_received", {}) == "prog"
assert e5.session_class("issue_assignment", {"automation_id": "a1"}) == "prog"
assert e5.session_class("issue_assignment", {"custom_agent": {"is_automation": True}}) == "prog"
assert e5.session_class("unknown_graphql_event", {}) is None and e5.session_class(None, {}) is None
assert e5.session_class("pull_request_comment", {}) == "human"
assert e5.wilson(0, 0) is None and e5.wilson(5, 10)[0] == 0.5

tasks, sessions = {}, []
start = dt.datetime(2026, 3, 2, tzinfo=U)
# 40 people asking at irregular times during the day only, 6 sessions/day for 5 days, one task each -> sleep gap
rng = random.Random(1)
for u in range(40):
    tasks[f"h{u}"] = {"creator_id": u}
    for d in range(5):
        for k in range(6):
            t = start + dt.timedelta(days=d, hours=9 + k * 1.5 + rng.uniform(0, 1.2))
            idx = d * 6 + k
            sessions.append({"task_id": f"h{u}", "session_index": idx, "event_type": "pull_request_comment",
                             "created_at": t, "completed_at": t + dt.timedelta(minutes=20)})
# 35 automations firing every hour, 24/7, for 4 days -> no_sleep and ticks
for a in range(35):
    tasks[f"p{a}"] = {"creator_id": 1000 + a, "automation_id": f"auto{a}"}
    for h in range(96):
        t = start + dt.timedelta(hours=h, minutes=a)
        sessions.append({"task_id": f"p{a}", "session_index": h, "event_type": "api_call_received",
                         "created_at": t.replace(tzinfo=None), "completed_at": None})  # naive -> treated as UTC
sessions.append({"task_id": "missing", "session_index": 0, "event_type": "chat", "created_at": start, "completed_at": None})

r = e5.analyse(tasks, sessions)
a, b = r["E5a_activity_timing"], r["E5b_steering_latency"]
assert a["human"]["eligible_streams"] == 40 and a["human"]["human_paced"][0] >= 0.9  # ticks rule is loose (±10%): a few jittered humans trip it
assert a["prog"]["eligible_streams"] == 35 and a["prog"]["machine_paced"][0] == 1.0 and not a["prog"]["underpowered"]
assert r["dropped"]["excluded_or_no_task"] == 1
# human gaps: 70 min within a day, overnight across days; prog has no completed_at -> no gaps
assert b["human"]["n"] == 40 * 29 and b["human"]["under_60s"][0] <= 0.01 and b["human"]["at_least_120s"][0] >= 0.95
assert b["prog"]["n"] == 0
print("all e5 checks passed")
