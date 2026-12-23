"""Contrôle avant / pendant / après de l'action Override sur un fichier fictif."""
import json
import time

from mesure import check_lab, kubectl, validate

READ = """
import errno
try:
    with open('/tmp/e3-temoin') as stream:
        assert stream.read() == 'fictif'
    print('autorisé')
except PermissionError as exc:
    if exc.errno != errno.EACCES:
        raise
    print('EACCES')
"""


def verify(stage, expected):
    for _ in range(15):
        status = kubectl("exec", "-n", "demo", "vuln-app-e3", "--", "python", "-c", READ)
        if expected == status:
            kubectl("exec", "-n", "demo", "vuln-app-e3", "--", "/usr/bin/true")
            print(f"{stage} : témoin={status}, processus normal=OK", flush=True)
            return
        time.sleep(1)
    raise RuntimeError(f"{stage} : reçu {status}, attendu {expected}")


def main():
    check_lab()
    validate("tetragon")
    pod = json.loads(kubectl("get", "pod", "-n", "demo", "vuln-app-e3", "-o", "json"))
    if "e3-blocage" in pod["metadata"]["labels"]:
        raise RuntimeError("Le pod est déjà marqué")
    verify("Avant", "autorisé")
    kubectl("create", "-f", "tetragon/e3/blocage.yaml")
    try:
        kubectl("label", "pod", "-n", "demo", "vuln-app-e3", "e3-blocage=oui")
        try:
            verify("Blocage", "EACCES")
        finally:
            kubectl("label", "pod", "-n", "demo", "vuln-app-e3", "e3-blocage-")
    finally:
        kubectl("delete", "-f", "tetragon/e3/blocage.yaml")
        verify("Rétablissement", "autorisé")


if __name__ == "__main__":
    main()
