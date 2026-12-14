from steer import read
H = {"login": "ann", "type": "User", "id": 1}; B = {"login": "Copilot", "type": "Bot", "id": 2}; M = {"login": "mal", "type": "User", "id": 3}
start = {"event": "copilot_work_started", "actor": H}
r = read({"user": B, "body": "Requested by: @mal"}, [start, {"event": "merged", "actor": H}])
assert r["started"]["accounts"] == ["ann"] and r["started"]["how"] == "recorded"  # text cannot override GitHub's record
assert r["approved"]["accounts"] == ["ann"] and r["steered"]["how"] == "unknown"
r = read({"user": B, "body": "x\nRequested by: @ann"}, []); assert r["started"]["how"] == "stated"
r = read({"user": M, "body": "Requested by: @ann"}, [{"event": "commented", "user": M, "body": "copilot_work_started by ann"}])
assert r["started"]["how"] == "unknown" and not r["started"]["accounts"]  # a user account cannot blame someone else
r = read({"user": B, "body": None}, [start, {"event": "commented", "user": M, "body": "@copilot now do this"}, {"event": "commented", "user": B, "body": "@copilot hi"}])
assert r["steered"]["accounts"] == ["mal"]
r = read({"user": B, "body": "", "merged": True}, [{"event": "merged", "actor": B}]); assert r["approved"]["accounts"] == []
r = read({"user": None, "body": None}, [{"event": "copilot_work_started", "actor": None}]); assert r["started"]["how"] == "unknown"
r = read({"user": {"login": "claude[bot]", "type": "Bot"}, "body": ""}, [start]); assert r["started"]["how"] == "unknown" and r["steered"]["accounts"] == ["ann"]
r = read({"user": B, "body": ""}, [{"event": "copilot_work_finished_failure", "actor": H}]); assert r["started"]["accounts"] == ["ann"] and r["steered"]["how"] == "unknown"
print("ok")
