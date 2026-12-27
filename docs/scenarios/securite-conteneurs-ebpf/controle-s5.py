"""Contrôle d’admission Kubernetes sans déploiement des témoins."""
import json
import subprocess
from datetime import datetime, timezone

CTX = "kind-securite-ebpf"
NS = "controle-s5"


def kube(*args):
    return subprocess.check_output(["kubectl", "--context", CTX, *args],
                                   timeout=60, text=True).strip()


def cible():
    """Lire uniquement la déclaration Kubernetes de la réplique du lab."""
    data = json.loads(kube("get", "pods", "-n", "demo", "-l", "app=vuln-app", "-o", "json"))
    if len(data["items"]) != 1:
        raise RuntimeError("Une seule réplique de la cible est attendue")
    pod = data["items"][0]
    containers = pod["spec"]["containers"]
    if (len(containers) != 1 or containers[0]["image"] != "vuln-app:0.1"
            or pod["status"]["phase"] != "Running"
            or not any(c["type"] == "Ready" and c["status"] == "True"
                       for c in pod["status"].get("conditions", []))):
        raise RuntimeError("Cible inattendue ou indisponible")
    return pod


def essai(cas, motif=None):
    # Objets inertes réservés au dry-run. Aucune commande ni aucun volume monté.
    security = {"capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True,
                "allowPrivilegeEscalation": False}
    nom = "temoin-s5-" + cas
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": nom},
           "spec": {"automountServiceAccountToken": False,
                    "schedulingGates": [{"name": "example.org/controle-seul"}],
                    "securityContext": {"runAsNonRoot": True,
                                        "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "temoin", "image": "example.invalid/temoin:simulation",
                                    "securityContext": security}]}}
    if cas == "privileges":
        del security["allowPrivilegeEscalation"]
        security["privileged"] = True
    elif cas == "processus":
        pod["spec"]["hostPID"] = True
    elif cas in ("repertoire", "socket"):
        # Chemins fictifs, sans accès au nœud ni au moteur Docker.
        typ = {"repertoire": "Directory", "socket": "Socket"}[cas]
        pod["spec"]["volumes"] = [{"name": "fictif-" + cas,
                                   "hostPath": {"path": "/exemple-inexistant-s5/" + cas,
                                                "type": typ}}]
    elif cas != "conforme":
        raise ValueError(cas)
    print("Cas", cas, "— simulation côté serveur")
    result = subprocess.run(["kubectl", "--context", CTX, "-n", NS, "create",
                             "--dry-run=server", "-o", "name", "-f", "-"],
                            input=json.dumps(pod), capture_output=True, text=True, timeout=30)
    if cas == "conforme":
        if result.returncode or result.stdout.strip() != "pod/" + nom:
            raise RuntimeError("Échec du témoin conforme : " + result.stderr)
        print("Témoin conforme accepté en simulation.")
    else:
        attendus = ("Forbidden", nom, 'violates PodSecurity "restricted:v1.32"', motif)
        if result.returncode == 0 or not all(m in result.stderr for m in attendus):
            raise RuntimeError("Refus attendu non démontré : " + result.stderr)
        print("Refus confirmé par le serveur :", result.stderr.strip())


def main():
    if kube("config", "current-context") != CTX:
        raise RuntimeError("Ce test exige le cluster local securite-ebpf")
    if kube("get", "namespace", NS, "--ignore-not-found", "-o", "name"):
        raise RuntimeError("Le namespace de contrôle existe déjà. Arrêt sans modification.")
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), CTX)
    avant = cible()
    template = avant["spec"]
    print("Pod prêt au départ, demo/" + avant["metadata"]["name"])
    print("Application de démonstration, mode privilégié demandé :",
          any(c.get("securityContext", {}).get("privileged", False) for c in template["containers"]))
    print("Application de démonstration, volume hostPath déclaré :",
          any("hostPath" in v for v in template.get("volumes", [])))
    print("Partage des processus de l’hôte demandé :", template.get("hostPID", False))
    print("Point de montage nommé docker.sock déclaré :",
          any(m["mountPath"].rstrip("/").endswith("/docker.sock")
              for c in template["containers"] for m in c.get("volumeMounts", [])))
    kube("create", "namespace", NS)
    try:
        kube("label", "namespace", NS, "pod-security.kubernetes.io/enforce=restricted",
             "pod-security.kubernetes.io/enforce-version=v1.32")
        print("Namespace de contrôle :", NS, "| profil restricted:v1.32 | dry-run serveur")
        essai("conforme")
        essai("privileges", "securityContext.privileged=true")
        essai("repertoire", "hostPath")
        essai("processus", "hostPID=true")
        essai("socket", "hostPath")
        if kube("get", "pods", "-n", NS, "-o", "name"):
            raise RuntimeError("Pod inattendu dans le namespace de contrôle")
        print("Pods enregistrés après les cinq demandes : 0.")
    finally:
        kube("delete", "namespace", NS, "--wait=true", "--timeout=45s")
    print("Namespace de contrôle supprimé.")
    apres = cible()
    if avant["metadata"]["uid"] != apres["metadata"]["uid"] or template != apres["spec"]:
        raise RuntimeError("Le pod cible ou sa spécification a changé pendant le test")
    print("Même pod cible prêt en fin de test, spécification inchangée.")
    print("Bilan : 1 témoin accepté et 4 refus attendus en simulation. Aucune évasion exécutée.")
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"))


if __name__ == "__main__":
    main()
