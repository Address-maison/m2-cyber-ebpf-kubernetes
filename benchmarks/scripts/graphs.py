#!/usr/bin/env python3
"""Graphiques de la campagne retenue (essai 0 = rodage exclu)."""
import csv
import glob
import json
import os
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RAW = "benchmarks/results/raw"
RES = "benchmarks/results"
OUT = "benchmarks/graphs"
os.makedirs(OUT, exist_ok=True)

ORDER = ["baseline-s1", "baseline-s2", "tetragon-s1", "tetragon-s2"]
COL = {"baseline-s1": "#1f77b4", "baseline-s2": "#6baed6",
       "tetragon-s1": "#d62728", "tetragon-s2": "#ff9896"}
LAB = {"baseline-s1": "Sans agent (série 1)", "baseline-s2": "Sans agent (série 2)",
       "tetragon-s1": "Tetragon (série 1)", "tetragon-s2": "Tetragon (série 2)"}


def load(prefix=""):
    data = {}
    for cfg in ORDER:
        for p in sorted(glob.glob("%s/*_%s%s_run*.json" % (RAW, prefix, cfg))):
            run = int(os.path.basename(p)[:-5].split("_")[2][3:])
            if run == 0:
                continue
            with open(p) as f:
                data.setdefault(cfg, {})[run] = json.load(f)
    return data


def strip(ax, data, key, title, log=False):
    for i, cfg in enumerate(ORDER):
        vals = [data[cfg][r][key] for r in sorted(data.get(cfg, {}))]
        if not vals:
            continue
        xs = [i + (j - (len(vals) - 1) / 2) * 0.07 for j in range(len(vals))]
        ax.scatter(xs, vals, color=COL[cfg], s=45, zorder=3)
        ax.hlines(statistics.median(vals), i - 0.32, i + 0.32, color="black", linewidth=2, zorder=4)
    ax.set_xticks(range(len(ORDER)))
    ax.set_xticklabels([LAB[c].replace(" (", "\n(") for c in ORDER], fontsize=8)
    ax.set_title(title)
    ax.set_ylabel("ms")
    if log:
        ax.set_yscale("log")
    else:
        ax.set_ylim(bottom=0)
    ax.grid(axis="y", alpha=0.3)


# Graphique 1 : latence sous charge web
k6 = load()
if k6:
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.8))
    strip(axes[0], k6, "lat_p95_ms", "Latence p95")
    strip(axes[1], k6, "lat_p99_ms", "Latence p99")
    strip(axes[2], k6, "lat_max_ms", "Latence maximale (échelle log)", log=True)
    fig.suptitle("nginx, 200 requêtes/s pendant 60 s : un point par essai, trait noir = médiane")
    fig.tight_layout()
    fig.savefig(OUT + "/graphe-1-latence-k6.png", dpi=150)
    plt.close(fig)
    print("graphe 1 ecrit")
else:
    print("graphe 1 : aucune donnee k6")

# Graphique 2 : debit d'executions, essai par essai
ex = load("exec-")
if ex:
    fig, ax = plt.subplots(figsize=(8, 4.8))
    for cfg in ORDER:
        runs = sorted(ex.get(cfg, {}))
        ax.plot(runs, [ex[cfg][r]["execs_per_s"] for r in runs], marker="o", color=COL[cfg], label=LAB[cfg])
    base = [ex[c][r]["execs_per_s"] for c in ("baseline-s1", "baseline-s2") for r in ex.get(c, {})]
    if base:
        med = statistics.median(base)
        ax.axhline(med, color="gray", linestyle="--", linewidth=1)
        ax.text(1, med * 1.02, "médiane sans agent : %.0f" % med, color="gray", fontsize=8)
    ax.set_xlabel("numéro d'essai dans la série (rodage exclu)")
    ax.set_ylabel("exécutions de programmes par seconde")
    ax.set_title("Charge d'exécutions : 2 boucles, 1 cœur maximum, 60 s")
    ax.set_xticks([1, 2, 3, 4, 5])
    ax.set_ylim(bottom=0)
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT + "/graphe-2-executions.png", dpi=150)
    plt.close(fig)
    print("graphe 2 ecrit")
else:
    print("graphe 2 : aucune donnee d'executions")


# Graphique 3 : consommation de Tetragon
def read_res(path):
    if not os.path.exists(path):
        return None
    cpu, mem = [], []
    with open(path) as f:
        for r in csv.DictReader(f):
            try:
                if int(r["essai"]) == 0:
                    continue
                cpu.append(float(r["cpu_coeurs"]))
                mem.append(float(r["memoire_mo"]))
            except (ValueError, KeyError):
                continue
    return cpu, mem


res = {"Charge web (nginx)": read_res(RES + "/tetragon-resources-k6.csv"),
       "Charge d'exécutions": read_res(RES + "/tetragon-resources-exec.csv")}
res = {k: v for k, v in res.items() if v and v[0]}
if res:
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.8))
    for ax, idx, title, unit in ((axes[0], 0, "CPU des deux agents", "cœurs (échelle log)"),
                                 (axes[1], 1, "Mémoire des deux agents", "Mo (échelle log)")):
        names = list(res)
        for i, n in enumerate(names):
            v = res[n][idx]
            m = statistics.median(v)
            ax.bar(i, m, color="#ff9896" if i == 0 else "#d62728", width=0.5)
            ax.errorbar(i, m, yerr=[[m - min(v)], [max(v) - m]], color="black", capsize=6)
            ax.text(i + 0.3, m, "%.3g" % m, va="center", fontsize=9)
        ax.set_xticks(range(len(names)))
        ax.set_xticklabels(names)
        ax.set_yscale("log")
        ax.set_ylabel(unit)
        ax.set_title(title)
        ax.grid(axis="y", alpha=0.3)
    fig.suptitle("Tetragon sans règle : médiane et étendue (min à max) sur 10 essais")
    fig.tight_layout()
    fig.savefig(OUT + "/graphe-3-consommation-tetragon.png", dpi=150)
    plt.close(fig)
    print("graphe 3 ecrit")
else:
    print("graphe 3 : fichiers de consommation introuvables")
