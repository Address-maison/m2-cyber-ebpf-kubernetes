#!/usr/bin/env python3
"""Compare la consommation de Tetragon avec et sans dedoublonnage des series (max par pod)."""
import glob, json, os, subprocess, sys, urllib.parse
from datetime import datetime

PROM = "/api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-prometheus:9090/proxy/api/v1/query"
SEL = 'namespace="kube-system",pod=~"tetragon-[a-z0-9]{5}",container="tetragon"'
Q = {
    "series": 'count(container_cpu_usage_seconds_total{%s})' % SEL,
    "cpu_brut": 'avg_over_time(sum(rate(container_cpu_usage_seconds_total{%s}[1m]))[100s:15s])' % SEL,
    "cpu_dedup": 'avg_over_time(sum(max by (pod)(rate(container_cpu_usage_seconds_total{%s}[1m])))[100s:15s])' % SEL,
    "mem_brut": 'max_over_time(sum(container_memory_working_set_bytes{%s})[100s:15s])' % SEL,
    "mem_dedup": 'max_over_time(sum(max by (pod)(container_memory_working_set_bytes{%s}))[100s:15s])' % SEL,
}


def query(q, t):
    url = PROM + "?" + urllib.parse.urlencode({"query": q, "time": t})
    out = subprocess.run(["kubectl", "get", "--raw", url], capture_output=True, text=True)
    try:
        res = json.loads(out.stdout)["data"]["result"]
        return float(res[0]["value"][1]) if res else None
    except Exception:
        return None


def fmt(v, k):
    if v is None:
        return "n/d"
    if k.startswith("mem"):
        return "%.0f" % (v / 1048576)
    return "%.0f" % v if k == "series" else "%.4f" % v


print("%-22s %5s %7s %9s %10s %9s %10s" % ("config", "essai", "series", "cpu brut", "cpu dedup", "mem brut", "mem dedup"))
for cfg in sys.argv[1:]:
    for path in sorted(glob.glob("benchmarks/results/raw/*_%s_run*.json" % cfg)):
        stamp, c, run = os.path.basename(path)[:-5].split("_")
        t = datetime.strptime(stamp, "%Y%m%d-%H%M%S").timestamp() + 110
        v = {k: query(q, t) for k, q in Q.items()}
        print("%-22s %5s %7s %9s %10s %9s %10s" % (
            cfg, run[3:], fmt(v["series"], "series"), fmt(v["cpu_brut"], "cpu"), fmt(v["cpu_dedup"], "cpu"),
            fmt(v["mem_brut"], "mem"), fmt(v["mem_dedup"], "mem")))
