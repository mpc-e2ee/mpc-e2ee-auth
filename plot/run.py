import os
import numpy as np
import matplotlib.pyplot as plt

# -----------------------------
# IEEE / ACM style
# -----------------------------
plt.rcParams["font.family"] = "serif"
plt.rcParams["hatch.linewidth"] = 0.45


# -----------------------------
# Data
# -----------------------------
groups = ["Authn", "SRAuthn", "Benchmark"]
components = [
    "SetupSender",
    "SRatchet",
    "Encrypt",
    "CredGeneration"
]

data = np.array([
    [0.643, 0.040, 0.028, 0.069],
    [0.647, 0.042, 0.025, 0.013],
    [1.590, 0.113, 0.081, 0.140],
])


# -----------------------------
# Colors + hatch
# -----------------------------
colors = [
    "#8FBAD9",   # blue
    "#F4C27A",   # orange
    "#A8D5BA",   # green
    "#C9B6E4",   # purple
]

patterns = [
    "///",
    "---",
    "...",
    "xxx",
]


# -----------------------------
# Figure
# -----------------------------
fig, (ax1, ax2) = plt.subplots(
    2,
    1,
    figsize=(7, 2.8),
    sharex=True,
    gridspec_kw={
        "height_ratios": [0.45, 0.55],
        "hspace": 0.16,
    }
)


x = np.arange(len(groups)) * 0.55


# ==================================================
# Top: SetupSender
# ==================================================
bars = ax1.bar(
    x,
    data[:,0],
    width=0.15,
    color=colors[0],
    hatch=patterns[0],
    edgecolor="0.35",
    linewidth=0.4,
)


ax1.set_ylabel(
    "Latency (s)",
    fontsize=10,
)

ax1.set_ylim(
    0,
    1.9
)

ax1.set_title(
    "(a) SetupSender",
    loc="left",
    fontsize=9,
    pad=2
)


ax1.tick_params(
    labelsize=8
)


ax1.grid(
    axis="y",
    linestyle=":",
    linewidth=0.5,
    alpha=0.5
)

ax1.set_axisbelow(True)


ax1.spines["top"].set_visible(False)
ax1.spines["right"].set_visible(False)



# ==================================================
# Bottom: Other Components
# ==================================================
width = 0.12

for i, name in enumerate(components[1:]):

    offset = (i-1)*width

    ax2.bar(
        x+offset,
        data[:,i+1],
        width=width,
        label=name,
        color=colors[i+1],
        hatch=patterns[i+1],
        edgecolor="0.35",
        linewidth=0.4,
    )


ax2.set_ylabel(
    "Latency (s)",
    fontsize=10,
)


ax2.set_xticks(x)

ax2.set_xticklabels(
    groups,
    fontsize=9
)


ax2.tick_params(
    labelsize=8
)


ax2.set_ylim(
    0,
    0.18
)


ax2.set_title(
    "(b) Other Components",
    loc="left",
    fontsize=9,
    pad=2
)


ax2.grid(
    axis="y",
    linestyle=":",
    linewidth=0.5,
    alpha=0.5
)

ax2.set_axisbelow(True)


ax2.spines["top"].set_visible(False)
ax2.spines["right"].set_visible(False)



# -----------------------------
# Legend
# -----------------------------
handles = []

for i,c in enumerate(components):

    handles.append(
        plt.Rectangle(
            (0,0),
            1,
            1,
            facecolor=colors[i],
            hatch=patterns[i],
            edgecolor="0.35",
            linewidth=0.4,
        )
    )


fig.legend(
    handles,
    components,
    loc="upper center",
    bbox_to_anchor=(0.5,1.04),
    ncol=4,
    fontsize=8,
    frameon=False,
)


# -----------------------------
# Save
# -----------------------------
plt.tight_layout(
    rect=[0,0,1,0.92]
)


plt.savefig(
    "latency_breakdown.pdf",
    bbox_inches="tight"
)


plt.savefig(
    "latency_breakdown.png",
    dpi=600,
    bbox_inches="tight"
)


plt.close()


print(os.path.abspath("latency_breakdown.pdf"))