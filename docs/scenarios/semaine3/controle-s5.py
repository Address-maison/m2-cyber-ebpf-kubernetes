"""Semaine 3, E3. Simulation à l'admission sans déploiement des témoins."""
import json
import subprocess
from datetime import datetime, timezone

CTX = "kind-semaine3-e3"
NS = "controle-s5"


def kube(*args):
    return subprocess.check_output(["kubectl", "--context", CTX, *args],
                                   timeout=60, text=True).strip()


def essai(mode):
    # Aucun volume, aucune commande, image fictive et planification suspendue.
    security = {"capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True}
    if mode == "conforme":
        security["allowPrivilegeEscalation"] = False
    elif mode == "mode privilégié":
        security["privileged"] = True
    else:
        raise ValueError(mode)
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "temoin-s5"},
           "spec": {"automountServiceAccountToken": False,
                    "schedulingGates": [{"name": "example.org/controle-seul"}],
                    "securityContext": {"runAsNonRoot": True,
                                        "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "temoin", "image": "example.invalid/temoin:simulation",
                                    "securityContext": security}]}}
    result = subprocess.run(["kubectl", "--context", CTX, "-n", NS, "create",
                             "--dry-run=server", "-o", "name", "-f", "-"],
                            input=json.dumps(pod), capture_output=True, text=True, timeout=30)
    if mode == "conforme":
        if result.returncode or result.stdout.strip() != "pod/temoin-s5":
            raise RuntimeError("Échec du témoin conforme : " + result.stderr)
        print("Témoin conforme accepté en simulation.")
    else:
        if result.returncode == 0 or 'violates PodSecurity "restricted:v1.32"' not in result.stderr \
                or "securityContext.privileged=true" not in result.stderr:
            raise RuntimeError("Refus attendu non démontré : " + result.stderr)
        print("Refus confirmé par le serveur :", result.stderr.strip())


def main():
    if kube("config", "current-context") != CTX:
        raise RuntimeError("Ce test exige le cluster local semaine3-e3")
    if kube("get", "namespace", NS, "--ignore-not-found", "-o", "name"):
        raise RuntimeError("Le namespace de contrôle existe déjà. Arrêt sans modification.")
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), CTX)
    spec = json.loads(kube("get", "deployment", "vuln-app", "-n", "demo", "-o", "json"))
    template = spec["spec"]["template"]["spec"]
    print("Cible d'Astou, mode privilégié demandé :",
          any(c.get("securityContext", {}).get("privileged", False) for c in template["containers"]))
    print("Cible d'Astou, volume hostPath déclaré :",
          any("hostPath" in v for v in template.get("volumes", [])))
    kube("create", "namespace", NS)
    try:
        kube("label", "namespace", NS, "pod-security.kubernetes.io/enforce=restricted",
             "pod-security.kubernetes.io/enforce-version=v1.32")
        print("Namespace de contrôle :", NS, "| profil restricted:v1.32 | dry-run serveur")
        essai("conforme")
        essai("mode privilégié")
        if kube("get", "pods", "-n", NS, "-o", "name"):
            raise RuntimeError("Pod inattendu dans le namespace de contrôle")
        print("Pods enregistrés après les deux demandes : 0.")
    finally:
        kube("delete", "namespace", NS, "--wait=false")
    print("Aucune évasion exécutée. Aucun événement noyau du témoin à attribuer à Tetragon.")


if __name__ == "__main__":
    main()
