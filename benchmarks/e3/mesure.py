"""Mesures par phase, Python 3.10+ standard. Lancer à la racine du dépôt."""
import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
PHASES = ("reference", "tetragon", "falco")


def kubectl(*args, stdin=None):
    cmd = ["kubectl", "--context=kind-e3-lab", *args]
    return subprocess.run(cmd, check=True, input=stdin, text=True,
                          stdout=subprocess.PIPE, timeout=160).stdout.strip()


def check_lab():
    if kubectl("get", "namespace", "demo", "-o", "jsonpath={.metadata.labels.lab}") != "e3":
        raise RuntimeError("Utiliser le cluster kind e3-lab dédié.")
    kubectl("wait", "-n", "demo", "pod/client-e3", "pod/vuln-app-e3",
            "--for=condition=Ready", "--timeout=30s")


def validate(phase):
    pods = json.loads(kubectl("get", "pods", "-A", "-o", "json"))["items"]
    agents = []
    for pod in pods:
        for c in pod["spec"]["containers"]:
            if c["name"] in ("tetragon", "falco"):
                agents.append((c["name"], pod["spec"].get("nodeName")))
                statuses = pod["status"].get("containerStatuses", [])
                if not statuses or not all(s["ready"] for s in statuses):
                    raise RuntimeError("Agent non prêt")
    nodes = json.loads(kubectl("get", "nodes", "-o", "json"))["items"]
    names = sorted(n["metadata"]["name"] for n in nodes)
    expected = [] if phase == "reference" else [(phase, n) for n in names]
    if sorted(agents) != expected or len(names) != 2:
        raise RuntimeError(f"Phase {phase} incompatible avec {agents} sur {names}")
    return names


def snapshot(nodes, phase):
    result = {}
    for node in nodes:
        data = json.loads(kubectl("get", "--raw", f"/api/v1/nodes/{node}/proxy/stats/summary"))
        for pod in data["pods"]:
            name = pod["podRef"]["name"]
            if name == "vuln-app-e3":
                group = "app"
            elif phase != "reference" and any(c["name"] == phase for c in pod["containers"]):
                group = "agent"
            else:
                continue
            for container in pod["containers"]:
                cpu = container["cpu"]
                key = (group, node, name, container["name"], container["startTime"])
                result[key] = (datetime.fromisoformat(cpu["time"].replace("Z", "+00:00")),
                               cpu["usageCoreNanoSeconds"], container["memory"]["workingSetBytes"])
    if not any(k[0] == "app" for k in result):
        raise RuntimeError("Mesures application absentes")
    if phase != "reference" and {k[1] for k in result if k[0] == "agent"} != set(nodes):
        raise RuntimeError("Mesures des agents incomplètes")
    return result


def resources(first, last):
    if first.keys() != last.keys():
        raise RuntimeError("Conteneur manquant ou redémarré pendant le test")
    values = dict(app_mcpu=0., app_mib=0., agent_mcpu=0., agent_mib=0.)
    for key, (t0, cpu0, mem0) in first.items():
        t1, cpu1, mem1 = last[key]
        seconds = (t1 - t0).total_seconds()
        if seconds <= 0 or cpu1 < cpu0 or min(mem0, mem1) <= 0:
            raise RuntimeError(f"Compteurs kubelet incomplets pour {key}")
        group = key[0]
        values[group + "_mcpu"] += (cpu1 - cpu0) / seconds / 1e6
        values[group + "_mib"] += (mem0 + mem1) / 2 / 2**20
    return values


def charge(seconds):
    return json.loads(kubectl("exec", "-i", "-n", "demo", "client-e3", "--",
                              "python", "-", str(seconds), stdin=(HERE / "client.py").read_text()))


def measure(phase, out, seconds, repeats):
    check_lab()
    nodes = validate(phase)
    out.mkdir(exist_ok=True, parents=True)
    file = out / (phase + ".csv")
    if file.exists():
        raise FileExistsError(f"Choisir un nouveau répertoire de résultats ({file})")
    if charge(5)["errors"]:
        raise RuntimeError("Erreurs pendant la chauffe")
    with file.open("x", encoding="utf-8", newline="") as stream:
        for run in range(1, repeats + 1):
            t = datetime.now(timezone.utc).isoformat(timespec="seconds")
            first = snapshot(nodes, phase)
            row = dict(phase=phase, run=run, utc=t, **charge(seconds))
            last = snapshot(nodes, phase)
            validate(phase)
            row.update(resources(first, last))
            row = {k: round(v, 5) if isinstance(v, float) else v for k, v in row.items()}
            if run == 1:
                writer = csv.DictWriter(stream, fieldnames=row, lineterminator="\n")
                writer.writeheader()
            writer.writerow(row)
            stream.flush()
            print(row, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("out", type=Path)
    parser.add_argument("--seconds", type=int, default=20, choices=range(15, 121), metavar="15..120")
    parser.add_argument("--repeats", type=int, default=5, choices=range(5, 31), metavar="5..30")
    args = parser.parse_args()
    measure(args.phase, args.out, args.seconds, args.repeats)
