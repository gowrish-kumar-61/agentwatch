import builtins, json, os, tempfile, labels2 as l
d = tempfile.mkdtemp(); fl, a, b = (os.path.join(d, x) for x in ("f.jsonl", "a.csv", "b.csv"))
R = [{"actor": f"x{i}", "id": f"i{i:03}", "case": f"c{i}", "level": "RED" if i < 7 else "AMBER" if i < 40 else "WATCH", "sample_prs": [f"https://github.com/o/r/pull/{i}", "https://evil.invalid/x"]} for i in range(60)]
for i in range(30, 34): R[i]["marks"] = ["C8"]  # 4 AMBER link cases: each must be on the sheet once
R.insert(1, {"actor": "linked", "id": "zz", "case": "c0", "level": "CASE", "sample_prs": []})
open(fl, "w").write(json.dumps({"canary": 1}) + "\n" + "\n".join(map(json.dumps, R)))
assert l.sheet(fl, a) == (N := len(l.pick(fl))) and l.sheet(fl, b) == N and "RED" not in open(a).read() and "linked" not in open(a).read()
G = [r["group"] for r in l.pick(fl)]; assert G.count("RED") == 7 and G.count("AMBER") == 10 and sum(r["links"] for r in l.pick(fl)) == 4 and len(G) == 17 + G.count("AMBER links, extra")
assert [r["id"] for r in l.pick(fl)] == [r["id"] for r in l.pick(fl)]
try: l.sheet(fl, a); raise SystemExit("overwrote a sheet")
except FileExistsError: pass
def run(path, keys):
    it, opened = iter(keys), []
    builtins.input = lambda p: next(it)
    l.fill(path, opened.append); return opened
op = run(a, ["y", "y", "x", "u", "n", "05", "15", "saw it", "s", "n", "n", "n", "y", "0", "fine", "q"])
assert all(u.startswith("https://github.com/") for u in op)
rows = list(l.read(a).values()); assert [bool(r["worth_a_look"]) for r in rows[:4]] == [True, False, True, False] and rows[0]["rogue"] == "15"
run(b, ["y", "n", "u", "n", "u", "ok", "q"])
s = l.score(fl, [a, b]); assert s["labelled"][a] == 2 and s["agreement"]["n"] == 1 and s["agreement"]["worth_a_look"]["same"] == 1 and s["agreement"]["automated"]["same"] == 0
assert "links" not in open(a).readline() and set(s[a]["worth a look, by how it was found"]) == {"links between accounts", "no links"}
print("all label checks passed")
