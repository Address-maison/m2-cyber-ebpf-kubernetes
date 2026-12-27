#!/usr/bin/env python3
"""CPU et memoire de Tetragon pendant chaque essai (via Prometheus)."""
import csv, glob, json, os, subprocess, sys, urllib.parse
from datetime import datetime

PROM = "/api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-prometheus:9090/proxy/api/v1/query"
SEL = 'namespace="kube-system",pod=~"tetragon-[a-z0-9]{5}",container="tetragon"'
CPU = 'avg_over_time(sum(rate(container_cpu_usage_seconds_total{%s}[1m]))[100s:15s])' % SEL
MEM = 'max_over_time(sum(container_memory_working_set_bytes{%s})[100s:15s])' % SEL


def query(q, t):
    url = PROM + "?" + urllib.parse.urlencode({"query": q, "time": t})
    out = subprocess.run(["kubectl", "get", "--raw", url], capture_output=True, text=True)
    try:
        res = json.loads(out.stdout)["data"]["result"]
        return float(res[0]["value"][1]) if res else None
    except Exception:
        return None


rows = []
print("%-14s %5s %12s %12s" % ("config", "essai", "CPU (coeurs)", "memoire (Mo)"))
for cfg in sys.argv[1:]:
    for path in sorted(glob.glob("benchmarks/results/raw/*_%s_run*.json" % cfg)):
        stamp, c, run = os.path.basename(path)[:-5].split("_")
        t = datetime.strptime(stamp, "%Y%m%d-%H%M%S").timestamp() + 110
        cpu, mem = query(CPU, t), query(MEM, t)
        rows.append([cfg, int(run[3:]), cpu, mem and mem / 1048576])
        print("%-14s %5s %12s %12s" % (
            cfg, run[3:],
            "n/d" if cpu is None else "%.4f" % cpu,
            "n/d" if mem is None else "%.0f" % (mem / 1048576)))

with open("benchmarks/results/tetragon-resources.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["config", "essai", "cpu_coeurs", "memoire_mo"])
    w.writerows(rows)
print("CSV ecrit : benchmarks/results/tetragon-resources.csv")
