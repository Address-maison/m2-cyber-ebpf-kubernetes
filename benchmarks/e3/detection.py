"""Tests non destructifs. Aucun argument ni contenu sensible n'est exporté."""
import argparse
from datetime import datetime, timezone
import json
import time

from mesure import check_lab, kubectl, validate


TARGET = "vuln-app-e3"
CONTROL = "client-e3"
CASES = [
    ("shell applicatif sh", TARGET, ["/bin/sh", "-c", ":"], None),
    ("Bash hors cible", CONTROL, ["/bin/bash", "-c", ":"], None),
    ("programme ordinaire", TARGET, ["/usr/bin/true"], None),
    ("Bash sur la cible", TARGET, ["/bin/bash", "-c", ":"], "E3 Bash"),
    ("ouverture du témoin", TARGET, ["python", "-c", "open('/tmp/e3-temoin').close()"], "E3 Fichier"),
    ("programme local sous tmp", TARGET, ["/tmp/e3-true"], "E3 Temporaire"),
]


def agent_pod(phase):
    node = kubectl("get", "pod", TARGET, "-n", "demo", "-o", "jsonpath={.spec.nodeName}")
    data = json.loads(kubectl("get", "pods", "-A", "--field-selector", "spec.nodeName=" + node,
                              "-o", "json"))
    for pod in data["items"]:
        if any(c["name"] == phase for c in pod["spec"]["containers"]):
            return pod["metadata"]["namespace"], pod["metadata"]["name"]
    raise RuntimeError("Agent du worker absent")


def posts(ns, pod):
    table = kubectl("exec", "-n", ns, pod, "-c", "tetragon", "--", "tetra", "tp", "list")
    for line in table.splitlines():
        fields = line.split()
        if "e3-detection" in fields and "enabled" in fields and "demo" in fields:
            return int(fields[-3])
    raise RuntimeError("Politique e3-detection non active")


def alerts(ns, pod, since):
    lines = kubectl("logs", "-n", ns, pod, "-c", "falco", "--since-time=" + since)
    result = []
    for line in lines.splitlines():
        if line.startswith("{"):
            event = json.loads(line)
            if event.get("rule", "").startswith("E3 "):
                result.append((event["rule"], event["output_fields"].get("k8s.pod.name")))
    return result


def main(phase):
    check_lab()
    validate(phase)
    ns, pod = agent_pod(phase)
    kubectl("exec", "-n", "demo", TARGET, "--", "python", "-c",
            "import shutil; shutil.copy('/usr/bin/true','/tmp/e3-true')")
    try:
        for label, target, command, expected in CASES:
            since = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
            if phase == "tetragon":
                before = posts(ns, pod)
            kubectl("exec", "-n", "demo", target, "--", *command)
            time.sleep(2)
            if phase == "tetragon":
                observed = posts(ns, pod) - before
                ok = observed == int(expected is not None)
                details = f"variation NPOST={observed}"
            else:
                found = alerts(ns, pod, since)
                ok = found == ([(expected, TARGET)] if expected else [])
                details = f"alertes={found}"
            print(f"{since}  {label}  {details}  {'OK' if ok else 'ÉCHEC'}", flush=True)
            if not ok:
                raise RuntimeError("Résultat inattendu pour " + label)
    finally:
        kubectl("exec", "-n", "demo", TARGET, "--", "python", "-c",
                "import os; os.unlink('/tmp/e3-true')")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("tetragon", "falco"))
    main(parser.parse_args().phase)
