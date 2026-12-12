"""Milestone 8 charts from metrics/*.csv (static PNGs for the repo).

Usage: python3 make_charts.py <folder with the CSVs> <output folder>
Needs matplotlib and the Inter font (falls back to the default font without it).
Chart 3 uses the panel counts recorded in docs/status.md (8.2 step 2), typed in below.
"""
import csv, sys, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.path import Path
from matplotlib.patches import PathPatch
from matplotlib.lines import Line2D
from matplotlib import font_manager

src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)

# palette roles (reference instance, light mode)
SURFACE, INK, INK2, GRID, AXIS = "#ffffff", "#191919", "#666666", "#e7e7e7", "#c2c2c2"
S1, S2, S3 = "#257de0", "#f47230", "#00b894"
GRAY_L, GRAY_M = "#d9d9d9", "#a6a6a6"
for f in font_manager.findSystemFonts():
    if "Inter" in os.path.basename(f) and "Display" not in f:
        font_manager.fontManager.addfont(f)
plt.rcParams.update({"font.family": "Inter", "font.size": 9, "text.color": INK,
                     "axes.edgecolor": AXIS, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "figure.facecolor": SURFACE,
                     "axes.facecolor": SURFACE})
DPI = 200

def header(fig, title, sub):
    H = fig.get_figheight()
    fig.text(0.012, 1 - 0.12 / H, title, ha="left", va="top", fontsize=12, fontweight="semibold", color=INK)
    fig.text(0.012, 1 - 0.42 / H, sub, ha="left", va="top", fontsize=8.5, color=INK2)

def footer(fig, txt):
    fig.text(0.012, 0.08 / fig.get_figheight(), txt, ha="left", va="bottom", fontsize=7.5, color=INK2)

def legend_y(fig, inches):
    return inches / fig.get_figheight()

def axes_box(fig, left, width, top_in, bottom_in):
    H = fig.get_figheight()
    return [left, bottom_in / H, width, 1 - top_in / H - bottom_in / H]

def hbar(ax, y, x0, w, h, color, round_end, r_px=4):
    """Horizontal bar segment; optional 4px rounded data end (right side)."""
    inv = ax.transData.inverted()
    p0 = inv.transform((0, 0)); p1 = inv.transform((r_px * DPI / 100, r_px * DPI / 100))
    rx, ry = abs(p1[0] - p0[0]), abs(p1[1] - p0[1])
    x1, yb, yt = x0 + w, y - h / 2, y + h / 2
    if not round_end or w < 2 * rx:
        verts = [(x0, yb), (x1, yb), (x1, yt), (x0, yt), (x0, yb)]
        codes = [Path.MOVETO] + [Path.LINETO] * 3 + [Path.CLOSEPOLY]
    else:
        verts = [(x0, yb), (x1 - rx, yb), (x1, yb), (x1, yb + ry), (x1, yt - ry), (x1, yt),
                 (x1 - rx, yt), (x0, yt), (x0, yb)]
        codes = [Path.MOVETO, Path.LINETO, Path.CURVE3, Path.CURVE3, Path.LINETO, Path.CURVE3,
                 Path.CURVE3, Path.LINETO, Path.CLOSEPOLY]
    ax.add_patch(PathPatch(Path(verts, codes), facecolor=color, edgecolor="none"))

def text_w_data(ax, fig, s, size):
    t = ax.text(0, 0, s, fontsize=size); fig.canvas.draw()
    bb = t.get_window_extent(renderer=fig.canvas.get_renderer()); t.remove()
    inv = ax.transData.inverted()
    return abs(inv.transform((bb.width, 0))[0] - inv.transform((0, 0))[0])

# ---------- chart 1: detection delay per stage (dot plot, log axis) ----------
det = list(csv.DictReader(open(f"{src}/detections.csv", encoding="utf-8")))
cls = {"auth.log": ("Host log, read in real time", S1),
       "file integrity monitoring": ("Host log, read in real time", S1),
       "Suricata + MISP": ("Network: Suricata alert + MISP", S2),
       "Suricata flows (correlation)": ("Network: built on Suricata flow records", S3)}
names = {"first alert (network)": "first alert, network", "brute force (host)": "brute force, host",
         "scan recognised": "scan recognised", "file in Downloads (host)": "file in Downloads, host",
         "download from a known-bad host (network)": "download, network",
         "successful login (host)": "successful login, host", "persistence (host)": "cron persistence, host",
         "C2 beacon (network)": "C2 beacon, network"}
fig = plt.figure(figsize=(8, 4.9), dpi=DPI)
ax = fig.add_axes(axes_box(fig, 0.33, 0.6, 1.0, 0.85))
n = len(det)
for i, r in enumerate(det):
    y = n - 1 - i
    label, col = cls[r["source"]]
    from_start = r["measured_from"].startswith(("attack start", "download start"))
    d = float(r["delay_s"])
    ax.plot([d], [y], marker="o", markersize=7.5, color=col if not from_start else SURFACE,
            markeredgecolor=col, markeredgewidth=2 if from_start else 0, zorder=3, clip_on=False)
    ax.text(-0.02, y, f"S{r['scenario']} · {names[r['stage']]} ({r['rule']})", transform=ax.get_yaxis_transform(),
            ha="right", va="center", fontsize=8, color=INK)
    if r["rule"] in ("100312", "40112", "100207"):
        txt = f"{d:.3f} s" if d < 1 else f"{d:.0f} s"
        ax.annotate(txt, (d, y), xytext=(8, 0), textcoords="offset points", va="center", fontsize=8, color=INK)
for y in range(n - 1):
    s_above, s_below = det[n - 2 - y]["scenario"], det[n - 1 - y]["scenario"]
    if s_above != s_below:
        ax.axhline(y + 0.5, color=GRID, linewidth=0.8, zorder=0)
ax.set_xscale("log"); ax.set_xlim(0.03, 400); ax.set_ylim(-0.7, n - 0.3)
ax.set_xticks([0.1, 1, 10, 100]); ax.set_xticklabels(["0.1 s", "1 s", "10 s", "100 s"])
ax.xaxis.grid(True, which="major", color=GRID, linewidth=0.8); ax.set_axisbelow(True)
ax.axvline(1, color=INK2, linewidth=1.1, linestyle=(0, (6, 4)), zorder=1)
ax.text(1, n - 0.35, " 1 second", fontsize=7.5, color=INK2, va="bottom")
ax.set_yticks([]); [ax.spines[s].set_visible(False) for s in ("top", "right", "left")]
ax.tick_params(axis="x", length=0, labelsize=8)
header(fig, "Detection delay per stage: seconds, except where Suricata waits for flows",
       "Time from the event to its Wazuh alert, log scale. Filled dot: measured from the event's own log line or record.\n"
       "Hollow dot: measured from the attack's start, so it includes the attacker's own time (e.g. 8 guesses before 5763 fires).")
hand = [Line2D([], [], marker="o", linestyle="", markersize=7, color=c, label=l)
        for l, c in [("Host log, read in real time", S1), ("Network: Suricata alert + MISP", S2),
                     ("Network: built on Suricata flow records", S3)]]
hand += [Line2D([], [], marker="o", linestyle="", markersize=7, color=SURFACE, markeredgecolor=INK2,
                markeredgewidth=1.6, label="from attack start")]
fig.legend(handles=hand, loc="lower left", bbox_to_anchor=(0.005, legend_y(fig, 0.27)), ncol=4, frameon=False, fontsize=7.8,
           handletextpad=0.3, columnspacing=1.2, labelcolor=INK)
footer(fig, "Source: metrics/detections.csv (Wazuh alert archive, attack-script UTC output, Suricata eve.json). Scenario 4 was merged into 3.")
fig.savefig(f"{out}/m8-detection-delays.png", dpi=DPI); plt.close(fig)

# ---------- chart 2: where the time went (stacked bars, minutes) ----------
sm = list(csv.DictReader(open(f"{src}/scenario-metrics.csv", encoding="utf-8")))
short = {"1": "S1 SSH brute force", "2": "S2 Port scan", "3": "S3 Malicious file", "5": "S5 Compromise + cron"}
segs = [("Attack → IRIS alert (lab replay gap)", GRAY_L, INK),
        ("IRIS alert → approved block (time to respond)", S1, "#ffffff"),
        ("Investigation, removal, write-up", S2, "#ffffff"),
        ("Lost to lab problems", GRAY_M, INK)]
rows = []
for r in sm:
    gap, ttr, ttc, lab = (int(r[k]) for k in ("phase_gap_s", "ttr_s", "ttc_s", "lab_delay_in_ttc_s"))
    vals = [gap / 60, ttr / 60, (ttc - ttr - lab) / 60, lab / 60]
    assert abs(sum(vals) - int(r["end_to_end_s"]) / 60) < 0.05, r["scenario"]
    rows.append((short[r["scenario"]], vals, int(r["end_to_end_s"]) / 60))
fig = plt.figure(figsize=(8, 3.9), dpi=DPI)
ax = fig.add_axes(axes_box(fig, 0.2, 0.72, 0.9, 1.05))
ax.set_xlim(0, 95); ax.set_ylim(-0.6, len(rows) - 0.4); fig.canvas.draw()
H = 0.42
for i, (name, vals, tot) in enumerate(rows):
    y = len(rows) - 1 - i; x = 0
    last = max(j for j, v in enumerate(vals) if v > 0)
    gap_d = abs(ax.transData.inverted().transform((2 * DPI / 100, 0))[0] - ax.transData.inverted().transform((0, 0))[0])
    for j, v in enumerate(vals):
        if v <= 0: continue
        hbar(ax, y, x, v - (gap_d if j != last else 0), H, segs[j][1], round_end=(j == last))
        lab_txt = f"{v:.0f}" if v >= 1.5 else f"{v:.1f}"
        if text_w_data(ax, fig, lab_txt, 7.5) + 1.6 < v - gap_d:
            ax.text(x + 0.7, y, lab_txt, ha="left", va="center", fontsize=7.5, color=segs[j][2])
        x += v
    ax.text(x + 0.8, y, f"{tot:.0f} min", ha="left", va="center", fontsize=8.5, color=INK, fontweight="semibold")
    ax.text(-1, y, name, ha="right", va="center", fontsize=8.5, color=INK)
ax.set_yticks([]); [ax.spines[s].set_visible(False) for s in ("top", "right", "left")]
ax.set_xticks(range(0, 91, 15)); ax.set_xticklabels([f"{t} min" if t == 90 else f"{t}" for t in range(0, 91, 15)])
ax.xaxis.grid(True, color=GRID, linewidth=0.8); ax.set_axisbelow(True); ax.tick_params(axis="x", length=0, labelsize=8)
header(fig, "Where the time went: detection took seconds, the case took the minutes",
       "Minutes from the first Wazuh alert to the closed IRIS case; detection itself (0.07–2.4 s) is too short to show.\n"
       "Grey segments are this laptop, not the SOC: the replay gap (attack VMs and tools VM can't run together) and lab outages.")
hand = [plt.Rectangle((0, 0), 1, 1, color=c, label=l) for l, c, _ in segs]
fig.legend(handles=hand, loc="lower left", bbox_to_anchor=(0.005, legend_y(fig, 0.27)), ncol=2, frameon=False, fontsize=7.8,
           handlelength=1.0, handleheight=0.9, labelcolor=INK)
footer(fig, "Source: metrics/scenario-metrics.csv (lab problems: S1 rootcheck alert storm, S3 Velociraptor FileFinder trap, S5 vCPU stalls and VM reset).")
fig.savefig(f"{out}/m8-time-breakdown.png", dpi=DPI); plt.close(fig)

# ---------- chart 3: where the high alerts came from (tall segmented bar) ----------
parts = [("Rule 521 on soc-tools: rootcheck false positive, fixed 10 Dec", 338, S1, "#ffffff"),
         ("Laptop Sysmon rules (agent 001, outside the lab scope)", 221, S2, "#ffffff"),
         ("Lab detections on aegis-victim", 97, S3, "#ffffff"),
         ("Other rules (beyond each agent's top 10)", 16, GRAY_M, INK)]
total = sum(p[1] for p in parts)
fig = plt.figure(figsize=(8, 2.2), dpi=DPI)
ax = fig.add_axes(axes_box(fig, 0.012, 0.976, 0.8, 0.85)); ax.set_xlim(0, total); ax.set_ylim(0, 1); ax.axis("off")
fig.canvas.draw()
inv = ax.transData.inverted()
gap_d = abs(inv.transform((2 * DPI / 100, 0))[0] - inv.transform((0, 0))[0])
px_h = 28 * DPI / 100; ax_h = ax.get_window_extent().height; h = px_h / ax_h
rx = abs(inv.transform((4 * DPI / 100, 0))[0] - inv.transform((0, 0))[0]); ry = (4 * DPI / 100) / ax_h
x = 0; legend_labels = []
for i, (name, v, col, ink) in enumerate(parts):
    w = v - (gap_d if i < len(parts) - 1 else 0); y0, y1 = 0.5 - h / 2, 0.5 + h / 2
    verts = [(x + rx, y0), (x + w - rx, y0), (x + w, y0), (x + w, y0 + ry), (x + w, y1 - ry), (x + w, y1), (x + w - rx, y1),
             (x + rx, y1), (x, y1), (x, y1 - ry), (x, y0 + ry), (x, y0), (x + rx, y0)]
    codes = [Path.MOVETO, Path.LINETO, Path.CURVE3, Path.CURVE3, Path.LINETO, Path.CURVE3, Path.CURVE3, Path.LINETO,
             Path.CURVE3, Path.CURVE3, Path.LINETO, Path.CURVE3, Path.CURVE3]
    ax.add_patch(PathPatch(Path(verts, codes), facecolor=col, edgecolor="none"))
    share = f"{100 * v / total:.0f}%"
    fits = text_w_data(ax, fig, share, 8) + 2 * rx + gap_d < w
    if fits:
        ax.text(x + rx + 2, 0.5, share, ha="left", va="center", fontsize=8, color=ink, fontweight="semibold")
    legend_labels.append((f"{name}: {v}" + ("" if fits else f" ({share})"), col))
    x += v
header(fig, "Where the 672 high alerts came from: half were one false positive",
       "All Wazuh alerts at level 10 or above, 10 Dec 00:00 → 12 Dec 02:00 UTC (milestone 7, step 0 included), by agent and rule.")
hand = [plt.Rectangle((0, 0), 1, 1, color=c, label=l) for l, c in legend_labels]
fig.legend(handles=hand, loc="lower left", bbox_to_anchor=(0.005, legend_y(fig, 0.27)), ncol=2, frameon=False, fontsize=7.8,
           handlelength=1.0, handleheight=0.9, labelcolor=INK)
footer(fig, "Source: Wazuh dashboard panel 'MiniSOC - High alerts by agent and rule' (wazuh/dashboard/), counts in docs/status.md 8.2 step 2.")
fig.savefig(f"{out}/m8-alert-volume.png", dpi=DPI); plt.close(fig)
print("ok")
