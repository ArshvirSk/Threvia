# Generate figures for the THREVIA BDA report (matplotlib only, no graphviz).
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Ellipse
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "images")
os.makedirs(OUT, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 9,
    "axes.linewidth": 0.8,
})

C_BLUE = "#2c5f8a"; C_LIGHT = "#dce8f2"; C_GREEN = "#3a7d44"; C_RED = "#a83c3c"
C_ORANGE = "#c07f2d"; C_PURPLE = "#6a4c93"; C_GRAY = "#555555"

def box(ax, x, y, w, h, text, fc=C_LIGHT, ec=C_BLUE, fs=8.5, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02",
                                fc=fc, ec=ec, lw=1.1))
    ax.text(x + w/2, y + h/2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", wrap=True)

def arrow(ax, x1, y1, x2, y2, color=C_GRAY, style="-|>", lw=1.1):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style,
                                 mutation_scale=11, color=color, lw=lw))

def canvas(w=10, h=6):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, 10); ax.set_ylim(0, 10); ax.axis("off")
    return fig, ax

def save(fig, name):
    fig.savefig(os.path.join(OUT, name), dpi=200, bbox_inches="tight",
                facecolor="white")
    plt.close(fig)
    print("saved", name)

# ---------------------------------------------------------------- architecture
fig, ax = canvas(11, 7)
ax.text(5, 9.7, "THREVIA System Architecture", ha="center", fontsize=12,
        fontweight="bold")
# Batch path (left)
box(ax, 0.3, 8.2, 2.2, 0.9, "CICIDS2017 CSVs\n(5 capture days, 60k flows)", fc="#f5e9d9", ec=C_ORANGE)
box(ax, 0.3, 6.7, 2.2, 0.9, "convert_cicids.py\n(clean + JSON)", fc="#f5e9d9", ec=C_ORANGE)
box(ax, 0.3, 5.2, 2.2, 0.9, "HDFS store\n(raw log files)", fc=C_LIGHT)
box(ax, 0.3, 3.7, 2.2, 0.9, "MapReduce\n(mapper / reducer)", fc=C_LIGHT)
box(ax, 0.3, 2.2, 2.2, 0.9, "Spark MLlib\nRF classify + k-means", fc=C_LIGHT)
arrow(ax, 1.4, 8.2, 1.4, 7.6); arrow(ax, 1.4, 6.7, 1.4, 6.1)
arrow(ax, 1.4, 5.2, 1.4, 4.6); arrow(ax, 1.4, 3.7, 1.4, 3.1)
# Stream path (right)
box(ax, 7.4, 8.2, 2.3, 0.9, "Event stream\n(JSON Lines replay)", fc="#f5e9d9", ec=C_ORANGE)
box(ax, 7.4, 6.7, 2.3, 0.9, "Bloom Filter\nknown-bad IP check", fc="#e8f0e6", ec=C_GREEN)
box(ax, 7.4, 5.2, 2.3, 0.9, "Decaying window\nspike detection", fc="#e8f0e6", ec=C_GREEN)
box(ax, 7.4, 3.7, 2.3, 0.9, "Flajolet-Martin\ndistinct attackers", fc="#e8f0e6", ec=C_GREEN)
arrow(ax, 8.55, 8.2, 8.55, 7.6); arrow(ax, 8.55, 6.7, 8.55, 6.1)
arrow(ax, 8.55, 5.2, 8.55, 4.6)
# Middle: storage + graph + dashboard
box(ax, 3.8, 1.0, 2.6, 0.9, "Event store\nMongoDB / local JSON", fc="#efe6f2", ec=C_PURPLE)
box(ax, 3.8, 2.6, 2.6, 0.9, "Graph builder\nattacker-host network", fc=C_LIGHT)
box(ax, 3.8, 4.2, 2.6, 0.9, "Louvain community\ndetection", fc=C_LIGHT)
box(ax, 3.6, 6.2, 3.0, 1.2, "Dashboard\noverview | alerts | network | model", fc="#e2ecf7", ec=C_BLUE, bold=True)
# learned risk score sits off the event store (features come from the store + graph)
box(ax, 7.4, 1.0, 2.3, 0.9, "Risk scoring\n34 features, learned", fc="#f7ece1", ec=C_ORANGE)
arrow(ax, 1.4, 2.2, 3.8, 1.55)                      # spark -> store
arrow(ax, 8.55, 3.7, 6.4, 1.55)                     # fm -> store
arrow(ax, 6.4, 1.3, 7.4, 1.45)                      # store -> risk
arrow(ax, 8.55, 1.9, 6.6, 6.4)                      # risk -> dashboard
arrow(ax, 5.1, 1.9, 5.1, 2.6)                       # store -> graph
arrow(ax, 5.1, 3.5, 5.1, 4.2)                       # graph -> louvain
arrow(ax, 5.1, 5.1, 5.1, 6.2)                       # louvain -> dashboard
arrow(ax, 2.5, 4.15, 3.8, 6.5)                      # spark -> dashboard (metrics)
arrow(ax, 8.55, 4.15, 6.6, 6.5)                     # stream -> dashboard (alerts)
ax.text(1.4, 0.35, "Batch path (Module 2/3)", ha="center", fontsize=8.5, color=C_BLUE, style="italic")
ax.text(8.55, 0.35, "Stream path (Module 4)", ha="center", fontsize=8.5, color=C_GREEN, style="italic")
save(fig, "fig_architecture.png")

# ------------------------------------------------------------------- use case
fig, ax = canvas(10, 6.5)
ax.text(5, 9.7, "Use-Case Diagram", ha="center", fontsize=12, fontweight="bold")
ax.add_patch(plt.Rectangle((2.0, 0.4), 7.0, 8.8, fc="#fbfcfe", ec=C_GRAY, lw=1.0))
ax.text(5.5, 8.9, "THREVIA Platform", ha="center", fontsize=9, color=C_GRAY, style="italic")
def actor(x, y, name):
    ax.add_patch(plt.Circle((x, y+0.55), 0.16, fc="white", ec="black", lw=1.1))
    ax.plot([x, x], [y+0.39, y-0.05], color="black", lw=1.1)
    ax.plot([x-0.25, x+0.25], [y+0.25, y+0.25], color="black", lw=1.1)
    ax.plot([x, x-0.2], [y-0.05, y-0.45], color="black", lw=1.1)
    ax.plot([x, x+0.2], [y-0.05, y-0.45], color="black", lw=1.1)
    ax.text(x, y-0.75, name, ha="center", fontsize=9)
def usecase(x, y, text, color=C_BLUE):
    e = Ellipse((x, y), 5.0, 0.8, fc="white", ec=color, lw=1.2)
    ax.add_patch(e); ax.text(x, y, text, ha="center", va="center", fontsize=9.5)
# two actors as in Section 4.1; use cases in a single middle column
actor(0.9, 4.7, "Security\nAnalyst")
actor(9.6, 4.7, "Data\nEngineer")
uc_left = [(8.15, "Run batch pipeline"),
           (5.95, "Monitor live stream"),
           (4.85, "View alerts feed"),
           (3.75, "Explore attack graph"),
           (1.55, "Investigate an IP")]
uc_right = [(7.05, "Train attack model"),
            (2.65, "Configure filters")]
for y, t in uc_left:
    usecase(5.5, y, t)
    arrow(ax, 1.35, 4.7, 3.0, y, style="-", color=C_GRAY, lw=0.8)
for y, t in uc_right:
    usecase(5.5, y, t)
    arrow(ax, 9.15, 4.7, 8.0, y, style="-", color=C_GRAY, lw=0.8)
save(fig, "fig_usecase.png")

# ----------------------------------------------------------------- class diagram
fig, ax = canvas(11, 7.5)
ax.text(5.5, 9.7, "Class Diagram (core components)", ha="center", fontsize=12,
        fontweight="bold")
def cls(x, y, w, title, methods, color=C_BLUE):
    h = 0.42 + 0.30 * len(methods)
    ax.add_patch(plt.Rectangle((x, y - h), w, h, fc="white", ec=color, lw=1.2))
    ax.add_patch(plt.Rectangle((x, y - 0.42), w, 0.42, fc=color, ec=color))
    ax.text(x + w/2, y - 0.21, title, ha="center", va="center", fontsize=9.5,
            color="white", fontweight="bold")
    for i, m in enumerate(methods):
        ax.text(x + 0.08, y - 0.62 - i * 0.30, m, fontsize=8.6, va="center",
                family="monospace")
    return h
h1 = cls(0.3, 8.6, 2.6, "Mapper", ["map(record)", "key = src_ip|date"])
cls(0.3, 6.4, 2.6, "Reducer", ["aggregate(groups)", "output_record(g)"])
cls(3.3, 8.6, 2.8, "SparkML", ["run_spark_ml()", "RandomForest(k=50)", "KMeans(k=4)"])
cls(3.3, 6.4, 2.8, "BloomFilter", ["add(item)", "check(item) -> bool", "m, k from n, p"])
cls(6.5, 8.6, 2.8, "DecayingWindow", ["add_event(host, ts)", "get_count(host, t)"])
cls(6.5, 6.4, 2.8, "FlajoletMartin", ["add(item)", "estimate() -> float"])
cls(9.6, 8.6, 2.6, "DBClient", ["insert_event(e)", "get_all_events()"])
cls(9.6, 5.9, 2.6, "GraphAnalytics", ["build_graph(events)", "detect_communities()"])
cls(3.3, 3.4, 2.8, "Simulator (stream)", ["run_simulator()", "spike_threshold=10.0"], color=C_GREEN)
cls(6.5, 3.4, 2.8, "Flask API", ["/api/metrics", "/api/investigate", "/api/graph", "/api/train"], color=C_PURPLE)
cls(0.3, 3.4, 2.6, "Dashboard", ["metrics cards", "charts", "alerts feed"], color=C_ORANGE)
for x1, y1, x2, y2 in [(1.6, 6.4, 1.6, 6.4), (4.7, 6.4, 4.7, 6.4)]:
    pass
arrow(ax, 1.6, 6.4 - 1.02, 1.6, 6.4 - 1.02 + 0.02)  # placeholder no-op
arrow(ax, 4.7, 6.4 - 1.24, 4.7, 6.4 - 1.24 + 0.02)
arrow(ax, 6.1, 7.3, 6.5, 7.3, style="-", color=C_GRAY)   # simulator uses decaying window
arrow(ax, 3.3, 7.3, 3.1, 7.3, style="-", color=C_GRAY)   # simulator uses bloom
arrow(ax, 9.3, 7.3, 9.6, 7.3, style="-", color=C_GRAY)   # graph -> db
arrow(ax, 7.9, 3.4 - 1.4, 7.9, 3.4 - 1.4 + 0.02)
save(fig, "fig_class.png")

# ---------------------------------------------------------------- activity diagram
# Tall single diagram filling page 11 after Figure 4.3 (class diagram) was
# removed. Shape sizes stay at the ORIGINAL proportions (the old stretched
# version looked broken); the vertical space is filled with the real
# intermediate steps of the THREVIA per-event stream path instead:
# parse -> bloom -> attack? -> decaying window -> FM update -> spike test
# -> dedupe -> alert -> persist -> dashboard push. The canvas is taller
# (11 x 11.6) but the data-unit scale is kept identical to the other
# chapter-4 canvases (1 y-unit = 0.65in) so drawn shapes keep their aspect.
fig_h = 12.8
fig, ax = canvas(11, fig_h)
ax.set_ylim(0, 10 * fig_h / 6.5)          # restore the 0.65in y-unit scale
y_top = 10 * fig_h / 6.5                  # ~= 19.7
ax.text(5, y_top - 0.3, "Streaming Detection Flow (per event)", ha="center",
        fontsize=12, fontweight="bold")
# node centres, top -> bottom (extra real steps fill the height);
# base positions rescaled for fig_h so density stays constant
ys = [18.70, 17.14, 15.51, 13.72, 12.16, 10.59, 9.03, 7.52, 6.07, 4.62, 3.17, 1.70]
def draw(x, y, text, shape, color, fs=9.5):
    if shape == "oval":
        ax.add_patch(Ellipse((x, y), 3.2, 0.7, fc="white", ec=color, lw=1.2))
    elif shape == "diamond":
        ax.add_patch(plt.Polygon([(x, y+0.62), (x+1.9, y), (x, y-0.62), (x-1.9, y)],
                                 fc="white", ec=color, lw=1.2))
    else:
        ax.add_patch(FancyBboxPatch((x-1.7, y-0.32), 3.4, 0.64,
                                    boxstyle="round,pad=0.02", fc="white", ec=color, lw=1.2))
    ax.text(x, y, text, ha="center", va="center", fontsize=fs)
steps = [
    (5, ys[0],  "Event from stream",                     "oval",    C_ORANGE),
    (5, ys[1],  "Parse & normalise\nflow record",        "rect",    C_BLUE),
    (5, ys[2],  "Bloom filter check:\nknown-bad IP?",     "diamond", C_GREEN),
    (5, ys[3],  "Attack event?\n(label != BENIGN)",       "diamond", C_GREEN),
    (5, ys[4],  "Update decaying window\ncount = c^dt x count + 1", "rect", C_BLUE),
    (5, ys[5],  "count > spike threshold?\n(rising edge only)", "diamond", C_RED),
    (5, ys[6],  "Update Flajolet--Martin\nbitmap (distinct IPs)", "rect", C_BLUE),
    (5, ys[7],  "Deduplicate alert\n(host, rule, window)", "rect",  C_ORANGE),
    (5, ys[8],  "Raise alert\n(severity by rate)",        "rect",   C_RED),
    (5, ys[9],  "Persist event\n(MongoDB / JSON fallback)", "rect", C_PURPLE),
    (5, ys[10], "Push to dashboard\nalerts feed",          "rect",   C_PURPLE),
    (5, ys[11], "End",                                     "oval",   C_GRAY),
]
for s in steps:
    draw(*s)
# spine arrows (shape edge to shape edge)
spine = [(ys[0]-0.35, ys[1]+0.32), (ys[1]-0.32, ys[2]+0.62),
         (ys[2]-0.62, ys[3]+0.62), (ys[3]-0.62, ys[4]+0.32),
         (ys[4]-0.32, ys[5]+0.32), (ys[5]-0.32, ys[6]+0.62),
         (ys[6]-0.62, ys[7]+0.32), (ys[7]-0.32, ys[8]+0.32),
         (ys[8]-0.32, ys[9]+0.32), (ys[9]-0.32, ys[10]+0.32),
         (ys[10]-0.32, ys[11]+0.35)]
for (y1, y2) in spine:
    arrow(ax, 5, y1, 5, y2)
ax.text(5.25, ys[2] - 0.85, "yes", fontsize=8.5, color=C_GRAY)
ax.text(5.25, ys[3] - 0.85, "yes", fontsize=8.5, color=C_GRAY)
ax.text(5.25, ys[5] - 0.85, "yes", fontsize=8.5, color=C_GRAY)
# Bloom "no" -> skip (right)
ax.annotate("", xy=(7.9, ys[2]), xytext=(6.9, ys[2]),
            arrowprops=dict(arrowstyle="-", color=C_GRAY, lw=1.1))
ax.text(7.15, ys[2] + 0.2, "no", fontsize=8.5, color=C_GRAY)
ax.text(8.15, ys[2], "skip event", fontsize=8.5, va="center", color=C_GRAY)
# Attack? "no" (benign) -> log & stop (left)
ax.annotate("", xy=(2.1, ys[3]), xytext=(3.1, ys[3]),
            arrowprops=dict(arrowstyle="-", color=C_GRAY, lw=1.1))
ax.text(2.9, ys[3] + 0.2, "no", fontsize=8.5, color=C_GRAY)
ax.text(1.95, ys[3], "log & stop", fontsize=8.5, va="center", ha="right", color=C_GRAY)
# Threshold "no" -> continue (left)
ax.annotate("", xy=(2.1, ys[5]), xytext=(3.1, ys[5]),
            arrowprops=dict(arrowstyle="-", color=C_GRAY, lw=1.1))
ax.text(2.9, ys[5] + 0.2, "no", fontsize=8.5, color=C_GRAY)
ax.text(1.95, ys[5], "continue", fontsize=8.5, va="center", ha="right", color=C_GRAY)
ax.text(5, 0.7, "Flajolet--Martin bitmap advances only on attack events",
        ha="center", fontsize=8.5, color=C_GRAY, style="italic")
save(fig, "fig_activity.png")

# ------------------------------------------------------------------- DFD level 1
fig, ax = canvas(11, 6.5)
ax.text(5.5, 9.7, "Data Flow Diagram (Level 1)", ha="center", fontsize=12,
        fontweight="bold")
def ext(x, y, t):   # external entity
    ax.add_patch(plt.Rectangle((x-0.9, y-0.4), 1.8, 0.8, fc="#f5e9d9", ec=C_ORANGE, lw=1.2))
    ax.text(x, y, t, ha="center", va="center", fontsize=9.5)
def proc(x, y, n, t):
    ax.add_patch(Ellipse((x, y), 2.6, 1.0, fc="white", ec=C_BLUE, lw=1.2))
    ax.text(x, y+0.20, n, ha="center", fontsize=9, color=C_GRAY)
    ax.text(x, y-0.15, t, ha="center", fontsize=9.5)
def store(x, y, t):
    ax.plot([x-1.4, x+1.4], [y, y], color=C_GREEN, lw=1.4)
    ax.plot([x-1.4, x+1.4], [y+0.55, y+0.55], color=C_GREEN, lw=1.4)
    for xx in (x-1.4, x+1.4):
        ax.plot([xx, xx], [y, y+0.55], color=C_GREEN, lw=1.4)
    ax.text(x, y+0.27, t, ha="center", va="center", fontsize=9.5)
ext(1.0, 8.8, "CICIDS2017\nflows")
proc(3.6, 8.8, "P1", "Ingest & clean")
store(3.6, 6.9, "D1  raw events (JSON/HDFS)")
proc(3.6, 5.2, "P2", "MapReduce aggregation")
store(3.6, 3.4, "D2  aggregated features")
proc(3.6, 1.7, "P3", "Spark RF + k-means")
proc(7.3, 5.2, "P4", "Streaming detection")
ext(9.9, 8.8, "Threat-intel\nIP list")
proc(7.3, 1.7, "P5", "Graph + communities")
store(7.3, 3.4, "D3  alerts + graph data")
ext(9.9, 0.9, "Security\nAnalyst")
proc(7.3, 8.8, "P6", "Dashboard API")
arrow(ax, 1.9, 8.8, 2.3, 8.8)
arrow(ax, 3.6, 8.3, 3.6, 7.45)
arrow(ax, 3.6, 6.9, 3.6, 5.7)
arrow(ax, 3.6, 4.7, 3.6, 3.95)
arrow(ax, 3.6, 3.4, 3.6, 2.2)
arrow(ax, 9.0, 8.8, 8.6, 8.8)
arrow(ax, 9.0, 5.2, 8.6, 5.2)
arrow(ax, 4.9, 5.2, 6.0, 5.2)
ax.text(5.45, 5.35, "events", fontsize=8.5, color=C_GRAY)
arrow(ax, 7.3, 4.7, 7.3, 3.95)
arrow(ax, 7.3, 3.4, 7.3, 2.2)
arrow(ax, 8.6, 1.7, 9.0, 1.3)
arrow(ax, 7.3, 8.3, 7.3, 5.7)
save(fig, "fig_dfd.png")

# ------------------------------------------------------------------- charts from real data
import json, math, collections
base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "THREVIA")

# attack distribution
types = collections.Counter()
for line in open(os.path.join(base, "data/raw/network_traffic.json"), encoding="utf-8"):
    types[json.loads(line).get("attack_type")] += 1
fig, ax = plt.subplots(figsize=(6.4, 3.6))
labels = list(types); vals = [types[l] for l in labels]
palette = [C_GREEN, C_RED, C_ORANGE, C_PURPLE, C_BLUE]
colors = [palette[i % len(palette)] for i in range(len(labels))]
bars = ax.bar(labels, vals, color=colors, edgecolor="black", lw=0.6)
for b, v in zip(bars, vals):
    ax.text(b.get_x() + b.get_width()/2, v + 400, f"{v:,}", ha="center",
            fontsize=8, rotation=30)
ax.set_ylabel("Events"); ax.set_ylim(0, max(vals) * 1.22)
plt.setp(ax.get_xticklabels(), rotation=30, ha="right", fontsize=8.5)
ax.spines[["top", "right"]].set_visible(False)
save(fig, "fig_attackdist.png")

# model metrics: cluster sizes + feature importance
m = json.load(open(os.path.join(base, "data/processed/model_metrics.json"), encoding="utf-8"))
fig, axs = plt.subplots(1, 2, figsize=(9.6, 3.6))
cc = m["cluster_counts"]
axs[0].bar([f"C{k}" for k in sorted(cc)], [cc[k] for k in sorted(cc)],
           color=[C_GREEN, C_ORANGE, C_BLUE, C_RED], edgecolor="black", lw=0.6)
for i, k in enumerate(sorted(cc)):
    axs[0].text(i, cc[k] + 15, str(cc[k]), ha="center", fontsize=8.5)
axs[0].set_title(f"k-means clusters (k={m['k']}), silhouette={m['silhouette_score']:.3f}",
                 fontsize=9.5)
axs[0].spines[["top", "right"]].set_visible(False)
fi = m["feature_importance"]
items = sorted(fi.items(), key=lambda kv: kv[1])
axs[1].barh([k for k, _ in items], [v for _, v in items], color=C_BLUE,
            edgecolor="black", lw=0.6)
axs[1].set_title("Random Forest feature importance", fontsize=9.5)
axs[1].spines[["top", "right"]].set_visible(False)
fig.tight_layout()
save(fig, "fig_metrics.png")

print("all figures done")
