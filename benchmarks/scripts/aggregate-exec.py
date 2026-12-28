#!/usr/bin/env python3
"""Synthese de la charge d'executions : executions par seconde par serie (essai 0 exclu)."""
import glob, json, os, statistics

series = {}
for p in sorted(glob.glob("benchmarks/results/raw/*_exec-*_run*.json")):
    stamp, cfg, run = os.path.basename(p)[:-5].split("_")
    if cfg == "exec-test" or int(run[3:]) == 0:
        continue
    series.setdefault(cfg, {})[int(run[3:])] = json.load(open(p))["execs_per_s"]

print("%-18s %2s %10s %10s %10s" % ("serie", "n", "mediane", "min", "max"))
for cfg in sorted(series):
    v = list(series[cfg].values())
    print("%-18s %2d %10.0f %10.0f %10.0f" % (cfg, len(v), statistics.median(v), min(v), max(v)))


def vals(prefix):
    return [x for c in series if c.startswith(prefix) for x in series[c].values()]


b, t = vals("exec-baseline"), vals("exec-tetragon")
if b and t:
    mb, mt = statistics.median(b), statistics.median(t)
    print()
    print("Mediane sans agent : %.0f exec/s ; avec Tetragon : %.0f exec/s ; ecart : %+.1f %%" % (mb, mt, (mt - mb) / mb * 100))
