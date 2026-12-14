"""Offline self-check for takedown.py. Run: python test_takedown.py"""
import os, tempfile
import agentwatch as aw, takedown as T

db = aw.db_open(os.path.join(tempfile.mkdtemp(), "x.db"))
n = [0]


def add(login, uid, owner, assoc="NONE", utype="User"):
    n[0] += 1
    db.execute("INSERT INTO prs VALUES (" + ",".join("?" * 14) + ")",
               (n[0], "2026-12-11T05:00:00Z", login, uid, utype, owner + "/r", owner, n[0], assoc, None, "t", "", 0, "u"))


for login, uid in (("sprayA", 950), ("sprayB", 50)):
    for k in range(9):
        add(login, uid, f"o{k}")
add("puppet", 960, "o1"), add("newbie", 970, "o1"), add("vet", 60, "o1"), add("insider", 61, "o1", "OWNER"), add("bot", 62, "o1", utype="Bot")
g = T.cohort(db, ["puppet"], cut=900)
assert g == {"G1_new": [950], "G1_old": [50], "S1": [960], "new": [970], "old": [60]}, g
r = T.check(g, lambda i: None if i == 950 else {"id": i})
assert r["G1_new"]["gone"] == 1 and r["G1_old"]["gone"] == 0 and r["old"]["n"] == 1
print("all takedown checks passed")
