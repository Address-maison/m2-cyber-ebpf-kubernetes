#!/usr/bin/env python3
"""Agrège les résultats k6 : moyenne et écart-type par configuration (essai 0 = rodage exclu)."""
import csv
import glob
import json
import os
import statistics
from collections import defaultdict

RAW = "benchmarks/results/raw"
OUT = "benchmarks/results/summary.csv"
FIELDS = ["reqs_per_s", "lat_avg_ms", "lat_med_ms", "lat_p95_ms",
          "lat_p99_ms", "lat_max_ms", "dropped_measure", "failed_rate"]

by_config = defaultdict(dict)  # config -> {numero_essai: donnees} (le plus récent gagne)
for path in sorted(glob.glob(os.path.join(RAW, "*.json"))):
    name = os.path.basename(path)[:-5]
    parts = name.split("_")
    if len(parts) != 3 or not parts[2].startswith("run"):
        continue
    config, run = parts[1], int(parts[2][3:])
    if config == "test" or config.startswith("exec-"):
        continue
    try:
        with open(path) as f:
            by_config[config][run] = json.loads(f.read())
    except ValueError:
        print("JSON illisible, ignoré :", name)

print("== Détail par essai (l'essai 0 est le rodage, exclu de la moyenne) ==")
print("%-14s %5s %9s %8s %8s %9s %8s %7s" % (
    "config", "essai", "req/s", "p95 ms", "p99 ms", "max ms", "perdues", "échecs"))
for config in sorted(by_config):
    for run, d in sorted(by_config[config].items()):
        print("%-14s %5d %9.1f %8.2f %8.2f %9.1f %8d %7.3f" % (
            config, run, d["reqs_per_s"], d["lat_p95_ms"], d["lat_p99_ms"],
            d["lat_max_ms"], d["dropped_measure"], d["failed_rate"]))

rows = []
for config in sorted(by_config):
    kept = [d for r, d in sorted(by_config[config].items()) if r != 0]
    n = len(kept)
    if n == 0:
        continue
    row = {"config": config, "n": n}
    for k in FIELDS:
        vals = [d[k] for d in kept]
        row[k + "_mean"] = statistics.mean(vals)
        row[k + "_std"] = statistics.stdev(vals) if n > 1 else 0.0
    rows.append(row)

print()
print("== Moyenne et écart-type (essais 1 et suivants) ==")
print("%-14s %2s %16s %16s %16s %16s" % (
    "config", "n", "req/s", "p95 ms", "p99 ms", "max ms"))
for r in rows:
    print("%-14s %2d %9.1f ± %-5.1f %9.2f ± %-5.2f %9.2f ± %-5.2f %9.1f ± %-5.1f" % (
        r["config"], r["n"],
        r["reqs_per_s_mean"], r["reqs_per_s_std"],
        r["lat_p95_ms_mean"], r["lat_p95_ms_std"],
        r["lat_p99_ms_mean"], r["lat_p99_ms_std"],
        r["lat_max_ms_mean"], r["lat_max_ms_std"]))

if rows:
    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print()
    print("CSV écrit :", OUT)

print()
print("== Médiane des essais 1 et suivants (plus robuste aux pics) ==")
print("%-14s %2s %10s %10s %10s" % ("config", "n", "p95 ms", "p99 ms", "max ms"))
for config in sorted(by_config):
    kept = [d for r, d in sorted(by_config[config].items()) if r != 0]
    if not kept:
        continue
    print("%-14s %2d %10.2f %10.2f %10.1f" % (
        config, len(kept),
        statistics.median([d["lat_p95_ms"] for d in kept]),
        statistics.median([d["lat_p99_ms"] for d in kept]),
        statistics.median([d["lat_max_ms"] for d in kept])))
