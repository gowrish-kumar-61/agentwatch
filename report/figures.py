"""Figures for the report. Numbers come from data/ files; run from the A3 folder: python report/figures.py"""
import json, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#8a8a86", "xtick.color": "#3d3d3a", "ytick.color": "#3d3d3a", "axes.titlesize": 9.5, "axes.titleweight": "bold", "axes.titlelocation": "left"})
BLUE, ORANGE, GREY, INK = "#2a78d6", "#eb6834", "#b9b8b2", "#1f1f1d"

# Figure 1: how the sensor works
fig, a = plt.subplots(figsize=(8.2, 1.55)); a.axis("off"); a.set_xlim(0, 100); a.set_ylim(0, 20)
steps = [("All new public\npull requests", "about 1.4 million\na day", GREY), ("Collect", "every minute, each\nslice checked", GREY), ("Read as text", "title, branch, file\nnames, added lines", GREY), ("Fixed rules", "no AI model,\nnothing is run", BLUE), ("RED or AMBER", "with the lines\nthat caused it", ORANGE), ("A person\ndecides", "looks at the\nevidence", GREY)]
for i, (h, t, col) in enumerate(steps):
    x = i * 17; a.add_patch(plt.Rectangle((x, 2), 14, 16, fc="white", ec=col, lw=1.8))
    a.text(x + 7, 13.2, h, ha="center", va="center", fontsize=8.6, fontweight="bold", color=INK); a.text(x + 7, 6.3, t, ha="center", va="center", fontsize=7.4, color="#3d3d3a")
    if i < 5:
        a.annotate("", (x + 16.8, 10), (x + 14.2, 10), arrowprops=dict(arrowstyle="-|>", color="#5f5f5b", lw=1.3))
fig.tight_layout(pad=.2); fig.savefig("report/figs/fig0.png", dpi=220); plt.close(fig)

# Figure 2: one account's 40 attacks
b = json.load(open("data/baltic.json", encoding="utf-8"))
mins = [x["mins"] for x in b if x["mins"] is not None]
fig, ax = plt.subplots(1, 3, figsize=(8.2, 2.3), gridspec_kw={"width_ratios": [.85, 1.25, 1]})
names, vals = ["Title", "Changed files", "Branch name"], [19, 17, 4]
ax[0].barh(names[::-1], vals[::-1], color=BLUE, height=.6)
for i, v in enumerate(vals[::-1]):
    ax[0].text(v + .5, i, v, va="center", color=INK)
ax[0].set_xlim(0, 23); ax[0].set_xticks([]); ax[0].spines["bottom"].set_visible(False); ax[0].set_title("A. Where the command hid")
bins = list(range(0, 12))
ax[1].hist(mins, bins=bins, color=BLUE, rwidth=.88)
ax[1].axvline(10, color=ORANGE, lw=1.6); ax[1].set_ylim(0, 41); ax[1].text(9.8, 39, "first\ncollector\nlooked", ha="right", va="top", color=ORANGE, fontsize=7.5); ax[1].axvline(2, color=INK, lw=1.4, ls="--"); ax[1].text(2.2, 39, "live\nsensor\nalerts", ha="left", va="top", color=INK, fontsize=7.5)
ax[1].set_xlabel("minutes until the account closed it"); ax[1].set_ylabel("attacks"); ax[1].set_title("B. How fast it vanished"); ax[1].set_xticks([0, 2, 4, 6, 8, 10])
t, c = ["Sensor v1\n(files only)", "Sensor v2*\n(names too)"], [12, 40]
ax[2].barh(t[::-1], c[::-1], color=[BLUE, GREY], height=.5)
for i, v in enumerate(c[::-1]):
    ax[2].text(v + 1, i, f"{v} of 40", va="center", color=INK)
ax[2].set_xlim(0, 56); ax[2].set_xticks([]); ax[2].spines["bottom"].set_visible(False); ax[2].set_title("C. Attacks flagged")
fig.tight_layout(w_pad=1.6); fig.savefig("report/figs/fig1.png", dpi=220); plt.close(fig)

# Figure 3: Wikipedia, score against ordinary new editors, first three edits
r = json.load(open("data/e19/result.json", encoding="utf-8"))["H_vs_O"]; k = json.load(open("data/e19/checks.json", encoding="utf-8"))["H_vs_O"]
rows = [("All signals, unseen accounts (95)", *r["all"], BLUE), ("Without the editor marks", *k["without_editor_marks"], BLUE), ("Only people using the same editor (71)", *k["source_editor_users_only"][2:], BLUE),
        ("One simple rule (which editor)", *k["one_rule_source_editor"], GREY), ("Work rhythm alone", *r["alone"]["rhythm"], GREY),
        ("Another agent group, never trained on (29)", .925, [.888, .957], ORANGE), ("People pasting AI text (30)", .71, [.62, .79], ORANGE)]
fig, a = plt.subplots(figsize=(6.6, 2.35))
for i, (n, v, (lo, hi), col) in enumerate(rows[::-1]):
    a.plot([lo, hi], [i, i], color=col, lw=2, solid_capstyle="round"); a.plot(v, i, "o", color=col, ms=6.5); a.text(1.005, i, f"{v:.2f}", va="center", color=INK)
a.axvline(.5, color="#8a8a86", lw=1, ls=":"); a.text(.503, len(rows) - .45, "guessing", color="#5f5f5b", fontsize=8, va="bottom")
a.set_yticks(range(len(rows)), [x[0] for x in rows[::-1]]); a.set_xlim(.48, 1.0); a.set_ylim(-.6, len(rows) - .1); a.set_xlabel("score (AUC) with 95% interval; 1.0 is perfect"); a.tick_params(axis="y", length=0); a.spines["left"].set_visible(False)
fig.tight_layout(); fig.savefig("report/figs/fig2.png", dpi=220, bbox_inches="tight"); plt.close(fig)
print(len(mins), sorted(mins)[len(mins)//2], sum(m < 10 for m in mins), r["all"], k["one_rule_source_editor"])
