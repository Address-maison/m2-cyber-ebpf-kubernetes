"""Vérifie les deux sens sans dépendre du DNS ni confondre panne et filtrage."""
import json
import time

from mesure import kubectl, check_lab

TEST = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1):
        print('ouvert')
except TimeoutError:
    print('expiration')
"""


def probe(origin, target, port):
    ip = kubectl("get", "pod", target, "-n", "demo", "-o", "jsonpath={.status.podIP}")
    return kubectl("exec", "-n", "demo", origin, "--", "python", "-c", TEST, ip, str(port))


def verify(stage, expected):
    for _ in range(5):
        ingress = probe("client-e3", "vuln-app-e3", 5000)
        egress = probe("vuln-app-e3", "client-e3", 8081)
        if ingress == egress == expected:
            print(f"{stage} : entrée={ingress}, sortie={egress}", flush=True)
            return
        time.sleep(1)
    raise RuntimeError(f"{stage} : entrée={ingress}, sortie={egress}, attendu={expected}")


def main():
    check_lab()
    pod = json.loads(kubectl("get", "pod", "-n", "demo", "vuln-app-e3", "-o", "json"))
    if "e3-quarantaine" in pod["metadata"]["labels"]:
        raise RuntimeError("Le pod est déjà marqué")
    verify("Avant", "ouvert")
    kubectl("create", "-f", "remediation/quarantaine.yaml")
    try:
        kubectl("label", "pod", "-n", "demo", "vuln-app-e3", "e3-quarantaine=oui")
        try:
            verify("Quarantaine", "expiration")
        finally:
            kubectl("label", "pod", "-n", "demo", "vuln-app-e3", "e3-quarantaine-")
    finally:
        kubectl("delete", "-f", "remediation/quarantaine.yaml")
        verify("Rétablissement", "ouvert")


if __name__ == "__main__":
    main()
