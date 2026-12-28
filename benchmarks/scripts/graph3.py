#!/usr/bin/env python3
"""Graphique 3 : consommation de Tetragon par type de charge (un point par essai, trait = médiane)."""
import csv
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RES = "benchmarks/results"


def read(path):
    cpu, mem = [], []
    with open(path) as f:
        for r in csv.DictReader(f):
            if int(r["essai"]) == 0:
                continue
            cpu.append(float(r["cpu_coeurs"]))
            mem.append(float(r["memoire_mo"]))
    return cpu, mem


series = [("Charge web\n(nginx, 200 req/s)", read(RES + "/tetragon-resources-k6.csv")),
          ("Charge d'exécutions\n(≈ 1 500 exec/s sans agent)", read(RES + "/tetragon-resources-exec.csv"))]

fig, axes = plt.subplots(1, 2, figsize=(10, 4.8))
for ax, idx, title, unit, fmt in ((axes[0], 0, "CPU des deux agents", "cœur", "%.3f"),
                                  (axes[1], 1, "Mémoire des deux agents", "Mo", "%.0f")):
    for i, (name, vals) in enumerate(series):
        v = vals[idx]
        xs = [i + (j - (len(v) - 1) / 2) * 0.04 for j in range(len(v))]
        ax.scatter(xs, v, color="#d62728", s=40, zorder=3)
        m = statistics.median(v)
        ax.hlines(m, i - 0.25, i + 0.25, color="black", linewidth=2, zorder=4)
        ax.text(i + 0.28, m, (fmt % m) + " " + unit, va="center", fontsize=9)
    ax.set_xticks(range(len(series)))
    ax.set_xticklabels([s[0] for s in series], fontsize=9)
    ax.set_xlim(-0.5, 1.9)
    ax.set_ylim(bottom=0)
    ax.set_title(title)
    ax.grid(axis="y", alpha=0.3)
fig.suptitle("Tetragon sans règle : un point par essai (10 essais), trait noir = médiane")
fig.tight_layout()
fig.savefig("benchmarks/graphs/graphe-3-consommation-tetragon.png", dpi=150)
print("graphe 3 ecrit")
