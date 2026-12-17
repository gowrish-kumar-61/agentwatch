#!/usr/bin/env python3
"""Builds submission/ for the Drive folder: only the files listed here, with real names replaced. Stops if a name or key is left.
data/private_names.json (never shared): {"hide": {"real name": "replacement"}, "withhold": [["from", "to"]], "must_not_appear": ["word"]}"""
import glob, json, os, re, shutil, sys
OUT = sys.argv[1] if len(sys.argv) > 1 else "submission"
FILES = ["*.py", "Dockerfile", "README.md", "card.md", "PREREG.md", "deploy/*", "old/*.py", "release/*.*", "release/track*/*", "data/*.py", "data/e*/*.py", "data/live/*.py", "report/figures.py", "next/*.py", "next/checks/*.py", "next/checks/real/*.py"]
KEY = re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AIza[\w-]{30,}|webhook\.site/[0-9a-f]{8}-")
cfg, left, n = json.load(open("data/private_names.json", encoding="utf-8")), [], 0
shutil.rmtree(OUT, ignore_errors=True)
for f in sorted({f for g in FILES for f in glob.glob(g) if os.path.isfile(f)}):
    t = open(f, encoding="utf-8").read()
    for start, end in cfg["withhold"]:  # cut from start to end, and say that something was cut
        t = re.sub(re.escape(start) + r".*?" + re.escape(end), "[withheld: not cleared for sharing]", t, flags=re.S)
    for a, b in cfg["hide"].items():
        t = re.sub(re.escape(a), b, t, flags=re.I)
    left += [f"{f}: {m.group()[:12]}" for m in KEY.finditer(t)] + [f"{f}: {w}" for w in cfg["must_not_appear"] if w.lower() in t.lower()]
    os.makedirs(os.path.dirname(OUT + "/" + f), exist_ok=True)
    open(OUT + "/" + f, "w", encoding="utf-8", newline="\n").write(t)
    n += 1
print(n, "files;", "clean" if not left else "STOP, still inside:\n" + "\n".join(left))
raise SystemExit(bool(left))
